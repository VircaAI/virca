// SPDX-License-Identifier: AGPL-3.0-only

import { sessionHas } from "../../lib/session";

/** The refusal VSERV gives when AI (LLM) is turned off in VIRCA. */
export function isAiOff(text: string | null | undefined): boolean {
  return Boolean(text && text.includes("ai disabled: AI is turned off in VIRCA"));
}

/**
 * Says AI (LLM) is off in VIRCA and that MCP clients are not affected. People who may turn it on
 * get a link to Settings → VPILOT instances; others are asked to ask an admin (no link).
 */
export function AiOffHint({ className }: { className?: string }) {
  return (
    <span className={className} data-testid="ai-off-hint">
      AI (LLM) is turned off in VIRCA; MCP clients with a token are not affected.{" "}
      {sessionHas("vpilot.manage") ? (
        <a className="font-medium underline" href="#settings/vpilots">Turn it on in Settings → VPILOT instances</a>
      ) : (
        <>Ask an admin to turn it on (Settings → VPILOT instances).</>
      )}
    </span>
  );
}

/** `text` as is, or the AI-off hint when it is that refusal. */
export function TextOrAiOff({ text }: { text: string }) {
  return isAiOff(text) ? <AiOffHint /> : <>{text}</>;
}
