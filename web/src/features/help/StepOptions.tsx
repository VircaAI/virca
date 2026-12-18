// SPDX-License-Identifier: AGPL-3.0-only

export function StepOptions({ flow }: { flow: boolean }) {
  return (
    <section className="help-guide">
      <h3>STEP options</h3>
      <pre className="p-3 rounded-md overflow-auto bg-[var(--bg-surface-2)]">{`STEP "reload" (lock = "nginx:" + params.site, wait = 60, timeout = 120) {
  ...
} rollback {
  ...
}
STEP "patch" (lock = "pkg", nowait = true) { ... }
STEP "migrate" (timeout = 300) { ... }`}</pre>
      <div className="overflow-auto">
        <table className="virca-table">
          <thead>
            <tr>
              <th>Option</th>
              <th>Value</th>
              <th>Meaning</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td className="whitespace-nowrap">
                <code>lock</code>
              </td>
              <td>string</td>
              <td>
                Allow one STEP at a time per lock name. Include a target parameter to let unrelated targets run
                together.
              </td>
            </tr>
            <tr>
              <td className="whitespace-nowrap">
                <code>wait</code>
              </td>
              <td>0–86400 seconds</td>
              <td>Wait for the lock in arrival order. The default is 300 seconds.</td>
            </tr>
            <tr>
              <td className="whitespace-nowrap">
                <code>nowait</code>
              </td>
              <td>true</td>
              <td>
                Fail immediately with <code>lock_busy</code> when another run holds the lock.
              </td>
            </tr>
            <tr>
              <td className="whitespace-nowrap">
                <code>timeout</code>
              </td>
              <td>0 &lt; seconds ≤ 86400</td>
              <td>
                The timer starts when the STEP takes the lock or, without a lock, when the STEP starts. At{" "}
                <code>step_timeout</code>,{" "}
                {flow
                  ? "the flow stops waiting. Books already started keep running."
                  : "the running command is killed."}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <ul>
        <li>
          Use <code>=</code> or <code>:</code> between options and values. Empty <code>()</code> means no options. Both
          wait modes require a lock. Timeouts use seconds and <code>sleep(ms)</code> takes milliseconds.
        </li>
        <li>
          {flow
            ? "Locks cover every flow on this VSERV. On replay after a restart, a durable flow reacquires the lock and restarts its timer."
            : "All book runs on the same host share locks. Other hosts run independently."}
        </li>
        <li>Failure to acquire the lock skips the body and its own rollback. Earlier steps still roll back.</li>
        <li>
          The STEP holds its lock through its own rollback and always releases it when finished. Rollback runs outside
          the STEP timeout. The overall <code>@timeout</code> still applies.
        </li>
      </ul>
    </section>
  );
}
