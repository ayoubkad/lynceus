// Pure bounded repair tracker for M6C patch-validation iterations
// (docs/Architecture.md v3.1 §7.3, O6, X-06).
//
// ZERO direct I/O, ZERO ambient clocks, ZERO Math.random (ESLint F-A + F-17 enforced).

export const DEFAULT_MAX_REPAIR_FEEDBACK_CHARS = 1_024;
export const MAX_ALLOWED_REPAIR_ATTEMPTS = 2;

export type RepairProposalCheck =
  | { readonly accepted: true }
  | { readonly accepted: false; readonly reason: "DuplicatePatchProposal" | "RepairBudgetExhausted" };

export interface RepairAttemptEntry {
  readonly attempt_index: number;
  readonly patch_digest: string | null;
  readonly status: "Succeeded" | "Failed" | "DuplicateRejected";
  readonly failure_code: string | null;
  readonly failure_summary: string | null;
}

/**
 * Tracks bounded patch repair iterations (`0..=max_repair_attempts` retries after initial attempt),
 * rejects duplicate patch proposals immediately without consuming another sandbox run, and
 * produces bounded redacted feedback for the next `PatchGenerator` call.
 */
export class RepairTracker {
  public readonly maxRepairAttempts: number;
  public readonly maxFeedbackChars: number;
  private readonly seenDigests = new Set<string>();
  private readonly entries: RepairAttemptEntry[] = [];
  private attempts = 0;
  private lastFailureCode: string | null = null;
  private lastFailureSummary: string | null = null;
  private didSucceed = false;

  constructor(
    maxRepairAttempts: number,
    maxFeedbackChars: number = DEFAULT_MAX_REPAIR_FEEDBACK_CHARS,
  ) {
    if (
      !Number.isSafeInteger(maxRepairAttempts) ||
      maxRepairAttempts < 0 ||
      maxRepairAttempts > MAX_ALLOWED_REPAIR_ATTEMPTS
    ) {
      throw new RangeError(
        `max_repair_attempts must be an integer in [0, ${MAX_ALLOWED_REPAIR_ATTEMPTS}]`,
      );
    }
    if (!Number.isSafeInteger(maxFeedbackChars) || maxFeedbackChars < 16 || maxFeedbackChars > 8_192) {
      throw new RangeError("maxFeedbackChars must be an integer in [16, 8192]");
    }
    this.maxRepairAttempts = maxRepairAttempts;
    this.maxFeedbackChars = maxFeedbackChars;
  }

  public get attemptsUsed(): number {
    return this.attempts;
  }

  public get succeeded(): boolean {
    return this.didSucceed;
  }

  public get history(): readonly RepairAttemptEntry[] {
    return this.entries;
  }

  public canAttempt(): boolean {
    return !this.didSucceed && this.attempts <= this.maxRepairAttempts;
  }

  public checkProposal(patchDigest: string): RepairProposalCheck {
    if (!this.canAttempt()) {
      return { accepted: false, reason: "RepairBudgetExhausted" };
    }
    if (this.seenDigests.has(patchDigest)) {
      this.entries.push({
        attempt_index: this.attempts,
        patch_digest: patchDigest,
        status: "DuplicateRejected",
        failure_code: "DuplicatePatchProposal",
        failure_summary: "Identical patch diff was already tried and failed.",
      });
      this.attempts += 1;
      this.lastFailureCode = "DuplicatePatchProposal";
      this.lastFailureSummary =
        "Proposed patch diff is byte-identical to a prior failed attempt; propose a different minimal fix.";
      return { accepted: false, reason: "DuplicatePatchProposal" };
    }
    return { accepted: true };
  }

  public recordFailure(
    patchDigest: string | null,
    failureCode: string,
    boundedRedactedSummary: string,
  ): void {
    if (patchDigest !== null) {
      this.seenDigests.add(patchDigest);
    }
    const cleanCode = failureCode.trim().slice(0, 64) || "PatchValidationFailed";
    const cleanSummary = boundedRedactedSummary.trim().slice(0, this.maxFeedbackChars);
    this.entries.push({
      attempt_index: this.attempts,
      patch_digest: patchDigest,
      status: "Failed",
      failure_code: cleanCode,
      failure_summary: cleanSummary,
    });
    this.attempts += 1;
    this.lastFailureCode = cleanCode;
    this.lastFailureSummary = cleanSummary;
  }

  public recordSuccess(patchDigest: string): void {
    this.seenDigests.add(patchDigest);
    this.entries.push({
      attempt_index: this.attempts,
      patch_digest: patchDigest,
      status: "Succeeded",
      failure_code: null,
      failure_summary: null,
    });
    this.attempts += 1;
    this.didSucceed = true;
    this.lastFailureCode = null;
    this.lastFailureSummary = null;
  }

  public formatRepairFeedback(): string | undefined {
    if (this.lastFailureCode === null) {
      return undefined;
    }
    const prefix = `${this.lastFailureCode}: `;
    if (prefix.length >= this.maxFeedbackChars) {
      return prefix.slice(0, this.maxFeedbackChars);
    }
    const remaining = this.maxFeedbackChars - prefix.length;
    const body = (this.lastFailureSummary ?? "").slice(0, remaining);
    return `${prefix}${body}`;
  }
}
