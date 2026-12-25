// SPDX-License-Identifier: AGPL-3.0-only

/** The AI approver's part in a run request (`ai_approver` on an approval). */
export interface AiApproverState {
  state: "queued" | "running" | "approved" | "rejected" | "escalated";
  reason: string;
  token: string;
}

/** One line: decided by, deciding, or escalated by the AI approver, with the reason. */
export function aiApproverText(ai: AiApproverState | null | undefined): string | null {
  if (!ai) return null;
  switch (ai.state) {
    case "approved":
    case "rejected":
      return `Decided by AI approver (${ai.state}): ${ai.reason}`;
    case "escalated":
      return `Escalated by AI approver: ${ai.reason}`;
    default:
      return "Waiting for the AI approver";
  }
}

export function AiApproverLabel({ ai }: { ai: AiApproverState | null | undefined }) {
  const text = aiApproverText(ai);
  if (!text) return null;
  return (
    <p className="m-0 rounded border border-[var(--line-subtle)] bg-[var(--bg-subtle)] px-2 py-1 text-xs text-[var(--text-secondary)]" data-testid="ai-approver-label">
      {text}
      {ai && ai.state !== "queued" && ai.state !== "running" && (
        <>
          {" "}·{" "}
          <a className="text-[var(--accent)] hover:underline" href="#settings/aiapprover">AI approver</a>
        </>
      )}
    </p>
  );
}
