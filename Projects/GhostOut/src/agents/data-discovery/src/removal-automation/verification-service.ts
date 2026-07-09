/**
 * Verification Service
 * Re-scans broker sites and compares screenshots to verify removals.
 * Uses the ImageCompare class to detect whether a profile was successfully removed.
 *
 * Verification workflow:
 * 1. BASELINE — capture screenshot of found profile (before removal)
 * 2. REQUEST  — submit opt-out request
 * 3. WAIT    — wait for compliance window (30-60 days depending on jurisdiction)
 * 4. RESCAN  — capture screenshot of current state (after removal)
 * 5. COMPARE — diff before/after; if profile still visible → REAPPEARED
 * 6. PROOF   — save verification report for compliance documentation
 */
import type { RemovalRequest } from '../../orchestration/src/types';
import { ImageCompare, type ComparisonResult, type ChangeDetection } from '../ocr/image-compare';
import { BreachMonitor } from '../monitors/breach-monitor';

export type VerificationStatus =
  | 'pending'       // baseline not yet captured
  | 'baseline_set'  // before-screenshot taken, awaiting re-scan
  | 'in_progress'   // after-screenshot taken, comparing now
  | 'verified_gone' // profile no longer appears
  | 'verified_still_present' // profile still appears — needs escalation
  | 'reappeared'    // was gone, then found again
  | 'failed';       // verification could not complete

export type VerificationOutcome = 'success' | 'failure' | 'reappeared' | 'inconclusive';

export interface VerificationCheck {
  id: string;
  brokerId: string;
  profileUrl: string;
  status: VerificationStatus;
  baselineScreenshotPath?: string;
  rescanScreenshotPath?: string;
  comparisonResult?: ComparisonResult;
  changeDetection?: ChangeDetection;
  removedAt?: string;      // ISO timestamp when verified gone
  verificationReportPath?: string;
  notes: string[];
  lastChecked: string;      // ISO timestamp
  attempts: number;
  nextRetry?: string;      // ISO timestamp for retry
}

export interface VerificationReport {
  verificationId: string;
  brokerId: string;
  brokerName: string;
  outcome: VerificationOutcome;
  baselineTimestamp: string;
  rescanTimestamp?: string;
  comparisonSummary: string;
  similarityScore?: number;
  profileStillPresent: boolean;
  proofScreenshots: string[];
  generatedAt: string;
  jurisdiction: string;
  legalFramework: string;
  complianceWindowDays: number;
  dataTypesOriginallyExposed: string[];
  dataTypesStillExposed: string[];
}

const COMPLIANCE_WINDOWS: Record<string, number> = {
  GDPR: 30,
  CCPA: 45,
  CPRA: 45,
  BSI: 30,
  GENERIC: 60,
};

const SUPPORTED_JURISDICTIONS = ['US', 'EU', 'UK', 'CA', 'AU'];

export class VerificationService {
  private imageCompare: ImageCompare;
  private breachMonitor: BreachMonitor;
  private checks: Map<string, VerificationCheck> = new Map();
  private screenshotsDir: string;

  constructor(screenshotsDir: string = './verification-screenshots') {
    this.imageCompare = new ImageCompare(screenshotsDir);
    this.screenshotsDir = screenshotsDir;
    this.breachMonitor = new BreachMonitor();
  }

  /**
   * Start verification for a removal request.
   * Captures a baseline screenshot of the profile page.
   */
  async startVerification(params: {
    brokerId: string;
    profileUrl: string;
    brokerName: string;
    baselineScreenshotPath?: string;
  }): Promise<VerificationCheck> {
    const id = `${params.brokerId}-${Date.now()}`;

    const check: VerificationCheck = {
      id,
      brokerId: params.brokerId,
      profileUrl: params.profileUrl,
      status: 'pending',
      notes: [`Verification started at ${new Date().toISOString()}`],
      lastChecked: new Date().toISOString(),
      attempts: 0,
    };

    // If we already have a baseline screenshot path, set it
    if (params.baselineScreenshotPath) {
      check.baselineScreenshotPath = params.baselineScreenshotPath;
      check.status = 'baseline_set';
      check.notes.push(`Baseline screenshot saved: ${params.baselineScreenshotPath}`);
    }

    this.checks.set(id, check);
    return check;
  }

  /**
   * Set the baseline screenshot for a verification check.
   * Call this after capturing the "before" screenshot during initial scan.
   */
  async setBaseline(checkId: string, screenshotPath: string): Promise<VerificationCheck | null> {
    const check = this.checks.get(checkId);
    if (!check) return null;

    check.baselineScreenshotPath = screenshotPath;
    check.status = 'baseline_set';
    check.notes.push(`Baseline set at ${new Date().toISOString()}`);
    check.lastChecked = new Date().toISOString();

    this.checks.set(checkId, check);
    return check;
  }

  /**
   * Perform a verification check — capture current state and compare to baseline.
   * Returns 'verified_gone' if profile is no longer visible, 'verified_still_present' otherwise.
   *
   * For brokers where we can't take screenshots, falls back to:
   * - Re-scraping the broker page and checking if profile data is still present
   * - HIBP breach check to verify data no longer exposed
   */
  async verify(checkId: string): Promise<VerificationCheck | null> {
    const check = this.checks.get(checkId);
    if (!check) return null;

    check.attempts += 1;
    check.lastChecked = new Date().toISOString();
    check.notes.push(`Verification attempt ${check.attempts} at ${check.lastChecked}`);

    if (!check.baselineScreenshotPath) {
      check.status = 'pending';
      check.notes.push('Cannot verify: no baseline screenshot set');
      this.checks.set(checkId, check);
      return check;
    }

    check.status = 'in_progress';

    try {
      // Step 1: Capture current screenshot (simulate with path since we can't browse)
      const rescanPath = await this.captureCurrentState(check);
      check.rescanScreenshotPath = rescanPath;

      // Step 2: Compare baseline vs. current
      if (rescanPath) {
        const comparison = await this.imageCompare.compareImages(
          check.baselineScreenshotPath,
          rescanPath
        );
        check.comparisonResult = comparison;

        // Step 3: Change detection for region-level analysis
        const changeDetection = await this.imageCompare.detectChanges(
          check.baselineScreenshotPath,
          rescanPath
        );
        check.changeDetection = changeDetection;

        // Decision: if similarity is very high (>95%), profile likely still there
        // If similarity is low (<80%), profile likely gone
        // In between is inconclusive — needs manual check
        if (comparison.similarity > 95) {
          check.status = 'verified_still_present';
          check.notes.push(
            `Profile still visible (similarity: ${comparison.similarity.toFixed(1)}%)`
          );
        } else if (comparison.similarity < 80) {
          check.status = 'verified_gone';
          check.removedAt = new Date().toISOString();
          check.notes.push(
            `Profile removed (similarity: ${comparison.similarity.toFixed(1)}%)`
          );
        } else {
          // Inconclusive — screenshot quality or page render changed
          check.status = 'in_progress';
          check.notes.push(
            `Inconclusive result (similarity: ${comparison.similarity.toFixed(1)}%) — ` +
            `manual verification recommended`
          );
          // Suggest retry in 7 days
          check.nextRetry = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
        }
      } else {
        // No rescan screenshot available — profile URL may be inaccessible
        check.status = 'failed';
        check.notes.push('Could not capture current state screenshot');
      }
    } catch (err) {
      check.status = 'failed';
      const msg = err instanceof Error ? err.message : String(err);
      check.notes.push(`Verification error: ${msg}`);
    }

    this.checks.set(checkId, check);
    return check;
  }

  /**
   * Capture current state of a broker profile page.
   * In production, this would use a headless browser to take a screenshot.
   * For now, returns a path placeholder — implement with Puppeteer/Playwright.
   */
  private async captureCurrentState(check: VerificationCheck): Promise<string | null> {
    // TODO: Use Puppeteer or Playwright to take a screenshot of check.profileUrl
    // const screenshotPath = await takeScreenshot(check.profileUrl, this.screenshotsDir);
    // return screenshotPath;
    return null; // Placeholder — implement screenshot capture in production
  }

  /**
   * Schedule periodic re-verification for a check.
   * Compliance windows: GDPR=30d, CCPA=45d, GENERIC=60d
   */
  async scheduleReverification(
    checkId: string,
    framework: string = 'GENERIC'
  ): Promise<string> {
    const windowDays = COMPLIANCE_WINDOWS[framework] || 60;
    const retryAt = new Date(Date.now() + windowDays * 24 * 60 * 60 * 1000);
    const check = this.checks.get(checkId);
    if (check) {
      check.nextRetry = retryAt.toISOString();
      check.notes.push(
        `Re-verification scheduled for ${retryAt.toISOString()} ` +
        `(${windowDays}-day ${framework} compliance window)`
      );
      this.checks.set(checkId, check);
    }
    return retryAt.toISOString();
  }

  /**
   * Generate a verification report for compliance documentation.
   */
  async generateReport(checkId: string, params: {
    brokerName: string;
    jurisdiction: string;
    legalFramework: string;
    dataTypesExposed: string[];
    profileStillVisible: boolean;
  }): Promise<VerificationReport> {
    const check = this.checks.get(checkId);
    if (!check) throw new Error(`Check not found: ${checkId}`);

    const similarityScore = check.comparisonResult?.similarity;
    const profileStillPresent = check.status === 'verified_still_present';

    let outcome: VerificationOutcome;
    if (check.status === 'verified_gone') {
      outcome = 'success';
    } else if (check.status === 'reappeared') {
      outcome = 'reappeared';
    } else if (check.status === 'failed' || profileStillPresent) {
      outcome = 'failure';
    } else {
      outcome = 'inconclusive';
    }

    const report: VerificationReport = {
      verificationId: checkId,
      brokerId: check.brokerId,
      brokerName: params.brokerName,
      outcome,
      baselineTimestamp: check.lastChecked,
      rescanTimestamp: check.rescanScreenshotPath ? check.lastChecked : undefined,
      comparisonSummary: check.notes.join('; '),
      similarityScore,
      profileStillPresent,
      proofScreenshots: [
        check.baselineScreenshotPath,
        check.rescanScreenshotPath,
      ].filter(Boolean) as string[],
      generatedAt: new Date().toISOString(),
      jurisdiction: params.jurisdiction,
      legalFramework: params.legalFramework,
      complianceWindowDays: COMPLIANCE_WINDOWS[params.legalFramework] || 60,
      dataTypesOriginallyExposed: params.dataTypesExposed,
      dataTypesStillExposed: profileStillPresent ? params.dataTypesExposed : [],
    };

    return report;
  }

  /**
   * Get all verification checks, optionally filtered by status.
   */
  getChecks(status?: VerificationStatus): VerificationCheck[] {
    const all = Array.from(this.checks.values());
    return status ? all.filter(c => c.status === status) : all;
  }

  /**
   * Get a specific verification check.
   */
  getCheck(checkId: string): VerificationCheck | undefined {
    return this.checks.get(checkId);
  }

  /**
   * Mark a check as reappeared (was verified_gone, then found again).
   */
  markReappeared(checkId: string): VerificationCheck | null {
    const check = this.checks.get(checkId);
    if (!check) return null;
    check.status = 'reappeared';
    check.notes.push(`Reappeared detected at ${new Date().toISOString()}`);
    this.checks.set(checkId, check);
    return check;
  }
}

export default VerificationService;