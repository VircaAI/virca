// SPDX-License-Identifier: AGPL-3.0-only

import { Badge } from "../../components/ui/Badge";
export function DurableBadge() {
  return (
    <span title="Survives a VSERV restart: resumed from its journal">
      <Badge tone="info">durable</Badge>
    </span>
  );
}
