import * as core from '@actions/core';
import * as path from 'path';
import * as fs from 'fs';
import { execFileSync } from 'child_process';
import { QScannerRunner } from './common/qscanner/QScannerRunner';
import { ThresholdEvaluator, createThresholdConfig } from './common/thresholds/ThresholdEvaluator';
import { uploadSarifToGitHub } from './common/sarif/uploader';
import { IssueCreator, createIssueConfig } from './common/issues/IssueCreator';
import {
  RepoScanOptions,
  QScannerConfig,
  QScannerExitCode,
  QScannerResult,
  VulnerabilitySummary,
  SarifReport,
} from './common/types';

function sleep(seconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, seconds * 1000));
}

interface GitScanScope {
  gitRoot: string;
  excludeDirs: string[];
  excludeFiles: string[];
}

/**
 * QScanner 5.2+ only accepts the root of a git repository as a code scan target.
 * For a scan path inside a repository, return the repository root together with
 * the excludes (relative to that root) that limit the scan to the scan path.
 * Returns null when the scan path is not inside a git repository.
 */
function resolveGitScanScope(scanPath: string): GitScanScope | null {
  const target = path.resolve(scanPath);
  let gitRoot = target;
  while (!fs.existsSync(path.join(gitRoot, '.git'))) {
    const parent = path.dirname(gitRoot);
    if (parent === gitRoot) {
      return null;
    }
    gitRoot = parent;
  }

  const excludeDirs: string[] = [];
  const excludeFiles: string[] = [];
  const segments = path.relative(gitRoot, target).split(path.sep).filter(Boolean);

  let current = gitRoot;
  for (const segment of segments) {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      if (entry.name === segment || entry.name === '.git') {
        continue;
      }
      const relative = path.relative(gitRoot, path.join(current, entry.name)).split(path.sep).join('/');
      if (entry.isDirectory()) {
        excludeDirs.push(relative);
      } else {
        excludeFiles.push(relative);
      }
    }
    current = path.join(current, segment);
  }

  return { gitRoot, excludeDirs, excludeFiles };
}

/**
 * Branch to check a detached HEAD out on: the branch itself for a branch ref, otherwise the ref
 * without "refs/" (pull/<number>/merge for a pull request, tags/<name> for a tag).
 */
function branchForDetachedHead(ref: string, sha: string): string {
  if (ref.startsWith('refs/heads/')) {
    return ref.slice('refs/heads/'.length);
  }
  if (ref.startsWith('refs/')) {
    return ref.slice('refs/'.length);
  }
  return `detached/${sha.slice(0, 12)}`;
}

/**
 * QScanner 5.2+ identifies a code scan by repository URL, branch and commit, and Qualys never
 * returns the vulnerability report for a detached HEAD: every poll is HTTP 404 until the scan
 * gives up with exit code 40. actions/checkout leaves a pull request's merge commit and a pushed
 * tag detached, so check a detached HEAD out on a branch named after the workflow's ref.
 */
function ensureBranchCheckout(gitRoot: string): void {
  const git = (...args: string[]): string =>
    execFileSync('git', args, { cwd: gitRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  try {
    git('symbolic-ref', '-q', 'HEAD');
    return;
  } catch {
    // Detached HEAD: symbolic-ref exits non-zero.
  }
  let branch = '';
  try {
    const sha = git('rev-parse', 'HEAD');
    branch = branchForDetachedHead(process.env.GITHUB_REF || '', sha);
    git('checkout', '--quiet', '-B', branch);
    core.info(`HEAD was detached at ${sha.slice(0, 12)}; checked it out as branch ${branch}, which QScanner 5.2+ needs for the vulnerability report.`);
  } catch (error) {
    core.warning(
      `HEAD is detached and could not be checked out as branch ${branch || '(unknown)'}: `
      + `${error instanceof Error ? error.message : error}. Qualys may not return the vulnerability report.`
    );
  }
}

async function runScanWithRetry(
  runner: QScannerRunner,
  scanOptions: RepoScanOptions,
  maxAttempts: number,
  delaySeconds: number,
): Promise<QScannerResult> {
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    if (attempt > 1) {
      core.info('');
      core.info(`Waiting ${delaySeconds}s before retry...`);
      await sleep(delaySeconds);
    }

    core.info(`Starting code scan (attempt ${attempt}/${maxAttempts})...`);
    const result = await runner.scanRepo(scanOptions);

    if (result.exitCode !== QScannerExitCode.FAILED_TO_GET_VULN_REPORT
        && result.exitCode !== QScannerExitCode.FAILED_TO_GET_POLICY_EVALUATION_RESULT) {
      return result;
    }

    if (attempt < maxAttempts) {
      core.warning(
        `Vulnerability report not available (exit code ${result.exitCode}). `
        + `Retrying full scan (${attempt}/${maxAttempts})...`
      );
    } else {
      core.error(
        `Vulnerability report not available after ${maxAttempts} attempts. `
        + `Qualys cloud may still be processing the scan results.`
      );
      return result;
    }
  }

  // Unreachable, but TypeScript needs it
  throw new Error('Unexpected: retry loop exited without returning');
}

async function run(): Promise<void> {
  try {
    const accessToken = core.getInput('qualys_access_token', { required: true });
    const pod = core.getInput('qualys_pod', { required: true });
    const scanMode = core.getInput('scan_mode') || '';
    const scanPath = core.getInput('scan_path') || process.env.GITHUB_WORKSPACE || '.';
    const excludeDirs = core.getInput('exclude_dirs');
    const excludeFiles = core.getInput('exclude_files');
    const usePolicyEvaluation = core.getBooleanInput('use_policy_evaluation');
    const policyTags = core.getInput('policy_tags');
    const maxCritical = core.getInput('max_critical') || '0';
    const maxHigh = core.getInput('max_high') || '0';
    const maxMedium = core.getInput('max_medium') || '-1';
    const maxLow = core.getInput('max_low') || '-1';
    const scanSecrets = core.getBooleanInput('scan_secrets');
    const offlineScan = core.getBooleanInput('offline_scan');
    const generateSbom = core.getBooleanInput('generate_sbom');
    const sbomFormat = core.getInput('sbom_format') || 'spdx';
    const scanTimeout = parseInt(core.getInput('scan_timeout') || '300', 10);
    const uploadSarif = core.getBooleanInput('upload_sarif');
    const continueOnError = core.getBooleanInput('continue_on_error');
    const createIssues = core.getBooleanInput('create_issues');
    const issueMinSeverity = core.getInput('issue_min_severity') || '4';
    const issueLabels = core.getInput('issue_labels') || '';
    const issueAssignees = core.getInput('issue_assignees') || '';
    const maxNetworkRetries = parseInt(core.getInput('max_network_retries') || '5', 10);
    const networkRetryWaitMin = parseInt(core.getInput('network_retry_wait_min') || '10', 10);
    const networkRetryWaitMax = parseInt(core.getInput('network_retry_wait_max') || '15', 10);
    const reportFetchRetries = parseInt(core.getInput('report_fetch_retries') || '3', 10);
    const reportFetchDelay = parseInt(core.getInput('report_fetch_delay') || '60', 10);
    const debug = core.getBooleanInput('debug');

    core.setSecret(accessToken);

    core.info('='.repeat(60));
    core.info('Qualys Code Scan (SCA)');
    core.info('='.repeat(60));
    core.info(`Scan Path: ${scanPath}`);
    const scanScope = resolveGitScanScope(scanPath);
    if (!scanScope) {
      core.warning(
        `Scan path ${scanPath} is not inside a git repository. QScanner 5.2+ only scans git `
        + 'repositories and will fail with exit code 10. Check out the repository (actions/checkout) first.'
      );
    } else if (scanScope.gitRoot !== path.resolve(scanPath)) {
      core.info(
        `Scan path is inside the git repository at ${scanScope.gitRoot}. QScanner 5.2+ only accepts a `
        + `repository root, so the root is scanned with ${scanScope.excludeDirs.length} directories and `
        + `${scanScope.excludeFiles.length} files outside the scan path excluded.`
      );
    }
    if (scanScope) {
      ensureBranchCheckout(scanScope.gitRoot);
    }
    core.info(`POD: ${pod}`);
    if (excludeDirs) core.info(`Exclude Dirs: ${excludeDirs}`);
    if (excludeFiles) core.info(`Exclude Files: ${excludeFiles}`);
    core.info(`Policy Evaluation: ${usePolicyEvaluation}`);
    if (!usePolicyEvaluation) {
      core.info(`Thresholds - Critical: ${maxCritical}, High: ${maxHigh}, Medium: ${maxMedium}, Low: ${maxLow}`);
    }
    core.info(`Offline Scan: ${offlineScan}`);
    if (scanMode) core.info(`Scan Mode: ${scanMode}`);
    core.info(`Generate SBOM: ${generateSbom}`);
    core.info('='.repeat(60));

    const config: QScannerConfig = {
      authMethod: 'access-token',
      accessToken,
      pod: pod.toUpperCase(),
    };

    const runner = new QScannerRunner(config);
    await runner.setup();

    const scanTypes: ('pkg' | 'secret')[] = ['pkg'];
    if (scanSecrets) {
      scanTypes.push('secret');
    }

    const formats: ('json' | 'spdx' | 'spdx-tlv' | 'cyclonedx')[] = ['json'];
    if (generateSbom) {
      if (sbomFormat === 'both') {
        formats.push('spdx', 'spdx-tlv', 'cyclonedx');
      } else if (sbomFormat === 'cyclonedx') {
        formats.push('cyclonedx');
      } else {
        // QScanner 5.2 does not write SPDX JSON for code scans; tag-value is still produced
        formats.push('spdx', 'spdx-tlv');
      }
    }

    const validModes = ['inventory-only', 'scan-only', 'get-report', 'evaluate-policy'];
    const explicitMode = scanMode && validModes.includes(scanMode)
      ? scanMode as RepoScanOptions['mode']
      : null;
    const defaultReportMode: RepoScanOptions['mode'] = usePolicyEvaluation ? 'evaluate-policy' : 'get-report';

    const splitList = (value: string): string[] => value.split(',').map((v) => v.trim()).filter(Boolean);
    const mergedExcludeDirs = [...splitList(excludeDirs), ...(scanScope?.excludeDirs ?? [])];
    const mergedExcludeFiles = [...splitList(excludeFiles), ...(scanScope?.excludeFiles ?? [])];

    const baseScanOptions: Omit<RepoScanOptions, 'mode'> = {
      scanPath: scanScope ? scanScope.gitRoot : path.resolve(scanPath),
      excludeDirs: mergedExcludeDirs.length > 0 ? mergedExcludeDirs : undefined,
      excludeFiles: mergedExcludeFiles.length > 0 ? mergedExcludeFiles : undefined,
      scanTypes,
      format: formats,
      reportFormat: ['sarif', 'json'],
      policyTags: policyTags ? policyTags.split(',').map((t) => t.trim()).filter(Boolean) : undefined,
      timeout: scanTimeout,
      offlineScan,
      logLevel: (debug || core.isDebug()) ? 'debug' : 'info',
      showPerfStat: debug || core.isDebug(),
      maxNetworkRetries,
      networkRetryWaitMin,
      networkRetryWaitMax,
    };

    let result: QScannerResult;

    if (explicitMode) {
      // Explicit mode: run exactly what was requested
      const scanOptions: RepoScanOptions = { ...baseScanOptions, mode: explicitMode };
      const skipReportFetch = explicitMode === 'inventory-only' || explicitMode === 'scan-only';
      const maxAttempts = skipReportFetch ? 1 : reportFetchRetries + 1;
      result = await runScanWithRetry(runner, scanOptions, maxAttempts, reportFetchDelay);
    } else {
      // Default: inventory-only first (primes backend), then get-report/evaluate-policy
      core.info('');
      core.info('Phase 1: Uploading inventory to Qualys...');
      const inventoryOptions: RepoScanOptions = { ...baseScanOptions, mode: 'inventory-only' };
      const inventoryResult = await runner.scanRepo(inventoryOptions);

      if (inventoryResult.exitCode === QScannerExitCode.SUCCESS) {
        core.info('Inventory uploaded successfully. Waiting 10s for backend processing...');
        await sleep(10);
      } else {
        core.warning(`Inventory upload exited with code ${inventoryResult.exitCode}, proceeding to report fetch...`);
      }

      core.info('');
      core.info('Phase 2: Fetching vulnerability report...');
      const reportOptions: RepoScanOptions = { ...baseScanOptions, mode: defaultReportMode };
      const maxAttempts = reportFetchRetries + 1;
      result = await runScanWithRetry(runner, reportOptions, maxAttempts, reportFetchDelay);
    }

    const skipReportFetch = explicitMode === 'inventory-only' || explicitMode === 'scan-only';

    let summary: VulnerabilitySummary = {
      total: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      informational: 0,
    };

    let sarifPath: string | undefined;
    let sbomPath: string | undefined;
    let sarifReport: SarifReport | undefined;
    const reportFetchFailed = !skipReportFetch
      && (result.exitCode === QScannerExitCode.FAILED_TO_GET_VULN_REPORT
        || result.exitCode === QScannerExitCode.FAILED_TO_GET_POLICY_EVALUATION_RESULT);

    if (result.reportFile && fs.existsSync(result.reportFile)) {
      sarifPath = result.reportFile;
      const parsed = runner.parseSarifReport(result.reportFile);
      summary = parsed.summary;
      sarifReport = parsed.report;
    }

    if (generateSbom && fs.existsSync(result.outputDir)) {
      const files = fs.readdirSync(result.outputDir);
      // QScanner names SBOMs *-ScanResult.spdx.json.xz and *-ScanResult.cdx.json.xz
      const sbomFiles = files.filter(
        (f) => f.includes('.spdx.') || f.includes('.cdx.') || f.includes('cyclonedx')
      );
      if (sbomFiles.length > 0) {
        sbomPath = path.join(result.outputDir, sbomFiles[0]);
      } else if (result.success) {
        core.warning(
          `SBOM generation was requested (sbom_format: ${sbomFormat}) but QScanner produced no SBOM file. `
          + 'Check the QScanner output above.'
        );
      }
    }

    core.info('');
    core.info('='.repeat(60));
    core.info('Scan Results Summary');
    core.info('='.repeat(60));
    if (reportFetchFailed) {
      core.warning('Vulnerability report could not be retrieved from Qualys cloud');
    }
    core.info(`Total Vulnerabilities: ${summary.total}`);
    core.info(`  Critical: ${summary.critical}`);
    core.info(`  High:     ${summary.high}`);
    core.info(`  Medium:   ${summary.medium}`);
    core.info(`  Low:      ${summary.low}`);
    core.info(`  Info:     ${summary.informational}`);
    core.info('='.repeat(60));

    core.setOutput('vulnerability_count', summary.total.toString());
    core.setOutput('critical_count', summary.critical.toString());
    core.setOutput('high_count', summary.high.toString());
    core.setOutput('medium_count', summary.medium.toString());
    core.setOutput('low_count', summary.low.toString());
    core.setOutput('policy_result', result.policyResult);

    if (sarifPath) {
      core.setOutput('sarif_path', sarifPath);
    }

    if (result.scanResultFile) {
      core.setOutput('json_path', result.scanResultFile);
    }

    if (sbomPath) {
      core.setOutput('sbom_path', sbomPath);
    }

    const githubToken = process.env.GITHUB_TOKEN;

    if (uploadSarif && sarifPath && githubToken) {
      try {
        await uploadSarifToGitHub(sarifPath, githubToken);
      } catch (error) {
        core.warning(`Failed to upload SARIF: ${error instanceof Error ? error.message : error}`);
      }
    }

    let issuesCreated = 0;
    if (createIssues && sarifReport && githubToken) {
      const issueConfig = createIssueConfig({
        createIssues: true,
        minSeverity: issueMinSeverity,
        labels: issueLabels,
        assignees: issueAssignees,
      });
      const issueCreator = new IssueCreator(githubToken, issueConfig);
      const issues = await issueCreator.createIssuesFromSarif(sarifReport, 'code');
      issuesCreated = issues.length;
      core.info(`Created ${issuesCreated} GitHub issues for vulnerabilities`);
    }
    core.setOutput('issues_created', issuesCreated.toString());

    let passed = true;
    let failureReason = '';

    const scannerErrored = result.exitCode !== QScannerExitCode.SUCCESS
      && result.exitCode !== QScannerExitCode.POLICY_EVALUATION_DENY
      && result.exitCode !== QScannerExitCode.POLICY_EVALUATION_AUDIT;

    if (reportFetchFailed) {
      passed = false;
      failureReason = `Failed to retrieve vulnerability report from Qualys cloud (exit code ${result.exitCode})`;
    } else if (scannerErrored) {
      // Without this a scanner failure yields no report, zero findings and a false pass
      passed = false;
      failureReason = `QScanner failed with exit code ${result.exitCode}; no scan results were produced`;
    } else if (usePolicyEvaluation) {
      if (result.exitCode === QScannerExitCode.POLICY_EVALUATION_DENY) {
        passed = false;
        failureReason = 'Policy evaluation result: DENY';
      } else if (result.exitCode === QScannerExitCode.POLICY_EVALUATION_AUDIT) {
        core.warning('Policy evaluation result: AUDIT');
      }
    } else {
      const thresholdConfig = createThresholdConfig({
        maxCritical,
        maxHigh,
        maxMedium,
        maxLow,
      });
      const evaluator = new ThresholdEvaluator(thresholdConfig);
      const evalResult = evaluator.evaluate(summary);
      passed = evalResult.passed;
      if (!passed) {
        failureReason = evalResult.failureReasons.join('; ');
      }
    }

    core.setOutput('scan_passed', passed.toString());

    if (!passed) {
      core.info('');
      core.error(`Scan FAILED: ${failureReason}`);
      if (!continueOnError) {
        core.setFailed(failureReason);
      }
    } else {
      core.info('');
      core.info('Scan PASSED');
    }

    runner.cleanup();
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    core.setFailed(`Action failed: ${message}`);
  }
}

run();
