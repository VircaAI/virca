// SPDX-License-Identifier: AGPL-3.0-only

import { Badge } from "../../components/ui/Badge";
/** "1 at a time": how many runs of this flow may run at once (@concurrency). */
export function ConcurrencyBadge({ n }: { n: number }) {
  return (
    <span title={`At most ${n} run${n === 1 ? "" : "s"} of this flow at once (@concurrency); another start is refused while it is full`}>
      <Badge tone="neutral">{n} at a time</Badge>
    </span>
  );
}

export function DurableBadge() {
  return (
    <span title="Survives a VSERV restart: resumed from its journal">
      <Badge tone="info">durable</Badge>
    </span>
  );
}
