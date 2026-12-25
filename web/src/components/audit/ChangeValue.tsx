// SPDX-License-Identifier: AGPL-3.0-only

/**
 * How a change record reads, in VSERV and in the VPILOT console alike (virca_proto::change):
 * old → new, "(not set)" when nothing existed before, and only "changed" for a secret.
 */
export function ChangeValue({ old, value, secret, testId }: { old?: string | null; value: string; secret?: boolean; testId?: string }) {
  if (secret) return <span className="text-xs text-[var(--text-muted)]" data-testid={testId}>changed (secret, value not shown)</span>;
  const show = (v: string) => (v.length > 300 ? `${v.slice(0, 300)}…` : v);
  return (
    <span className="font-mono text-xs [overflow-wrap:anywhere]" data-testid={testId}>
      {old === null || old === undefined ? <span className="text-[var(--text-muted)]">(not set)</span> : show(old || "(empty)")} →{" "}
      {show(value || "(empty)")}
    </span>
  );
}
