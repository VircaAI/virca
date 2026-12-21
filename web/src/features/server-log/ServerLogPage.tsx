// SPDX-License-Identifier: AGPL-3.0-only

import { PageLayout } from "../../components/layout/PageLayout";
import { EmptyState } from "../../components/ui/Card";
import type { RoutePageProps } from "../../router/routes";
import { LogViewer } from "./LogViewer";

export function ServerLogPage({ me }: RoutePageProps) {
  if (!me.permissions.includes("log.read")) return <PageLayout archetype="fluid"><EmptyState title="Access denied" /></PageLayout>;
  return (
    <PageLayout archetype="fluid">
      <LogViewer
        endpoint="/api/server-log"
        title="Server Log"
        description={
          <>
            VSERV's own log (vserv.log.&lt;date&gt; in log.dir): connections, VGENT traffic, errors and internal work.
            Newest lines first; Older goes on into earlier days. Times are shown in your browser's time zone. Host
            agents are in <a href="#vgent-log">VGENT Log</a>; ActionBook, ActionFlow and report output is in{" "}
            <a href="#action-logs">Action Logs</a>.
          </>
        }
      />
    </PageLayout>
  );
}
