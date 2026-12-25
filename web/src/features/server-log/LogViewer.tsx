// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { ChevronLeft, ChevronRight, ChevronsLeft } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { api, appPath } from "../../api/client";
import type { ServerLogPage as Page } from "../../api/types";
import { Button } from "../../components/ui/Button";
import { Card, CardBody, CardHeader, CardTitle } from "../../components/ui/Card";
import { FieldError, Input, Label, Select } from "../../components/ui/Input";
import { when } from "../../lib/format";

const levels = [
  ["", "Any"],
  ["error", "ERROR"],
  ["warn", "WARN and above"],
  ["info", "INFO and above"],
  ["debug", "DEBUG and above"],
];

const tone: Record<string, string> = {
  ERROR: "text-[var(--danger)] font-semibold",
  WARN: "text-[var(--warn)] font-semibold",
  INFO: "text-[var(--ok)]",
};

const initial = { q: "", level: "" };
/** A cursor at the end of a day file: its newest page. */
const dayEnd = (day: string) => `${day}:9007199254740991`;
/** Lines kept on screen while following. */
const FOLLOW_KEEP = 500;

/** A program log (VSERV's, one VGENT's or VPILOT's): newest lines first, text and level filters, a day
 * picker, Older pages back into earlier days. `endpoint` answers with a ServerLogPage; `follow`, when
 * given, is a Server-Sent Events endpoint of new lines (one JSON line per event) for Follow. */
export function LogViewer({ endpoint, title, description, follow }: {
  endpoint: string;
  title: ReactNode;
  description: ReactNode;
  follow?: string;
}) {
  const [form, setForm] = useState(initial);
  const [filters, setFilters] = useState(initial);
  // Cursors of the pages shown so far; "" is the newest page.
  const [stack, setStack] = useState([""]);
  const [shown, setShown] = useState(endpoint);
  if (shown !== endpoint) {
    // Another log starts at its newest page.
    setShown(endpoint);
    setStack([""]);
  }
  const cursor = stack[stack.length - 1];
  const params = new URLSearchParams(cursor ? { ...filters, cursor } : filters);
  const query = useQuery({
    queryKey: ["program-log", endpoint, params.toString()],
    queryFn: () => api.get<Page>(`${endpoint}?${params}`),
    retry: false,
  });
  function search(next = form) {
    const trimmed = { ...next, q: next.q.trim() };
    setForm(next);
    if (!cursor && new URLSearchParams(trimmed).toString() === new URLSearchParams(filters).toString()) void query.refetch();
    setFilters(trimmed);
    setStack([""]);
  }
  const [following, setFollowing] = useState(false);
  const [live, setLive] = useState<Page["lines"]>([]);
  const [liveError, setLiveError] = useState("");
  useEffect(() => {
    if (!following || !follow || typeof EventSource === "undefined") return;
    setLive([]);
    setLiveError("");
    const src = new EventSource(appPath(`${follow}?${new URLSearchParams(filters)}`), { withCredentials: true });
    src.onmessage = (e) => {
      try {
        const line = JSON.parse(e.data) as Page["lines"][number];
        setLive((prev) => [line, ...prev].slice(0, FOLLOW_KEEP));
      } catch {
        // Not a line: ignore.
      }
    };
    src.addEventListener("end", () => {
      src.close();
      setFollowing(false);
    });
    src.onerror = () => {
      src.close();
      setLiveError("Following stopped: the log stream closed.");
      setFollowing(false);
    };
    return () => src.close();
  }, [following, follow, filters]);
  const { data } = query;
  const lines = following ? [...live, ...(data?.lines ?? [])] : (data?.lines ?? []);
  const day = cursor.endsWith(":9007199254740991") ? cursor.split(":")[0] : "";
  const older = data?.has_more ? data.next_cursor : null;
  const pager = data && (
    <div className="flex items-center gap-1 whitespace-nowrap">
      <Button size="sm" variant="ghost" aria-label="Newest" disabled={stack.length === 1} onClick={() => setStack([""])}>
        <ChevronsLeft className="h-3.5 w-3.5" />
      </Button>
      <Button size="sm" variant="ghost" aria-label="Newer" disabled={stack.length === 1} onClick={() => setStack(stack.slice(0, -1))}>
        <ChevronLeft className="h-3.5 w-3.5" /> Newer
      </Button>
      <span>Page {stack.length}</span>
      <Button size="sm" variant="ghost" aria-label="Older" disabled={older == null} onClick={() => older != null && setStack([...stack, older])}>
        Older <ChevronRight className="h-3.5 w-3.5" />
      </Button>
    </div>
  );
  return (
    <Card className="min-w-0">
      <CardHeader>
        <div>
          <CardTitle>{title}</CardTitle>
          <p className="mt-1 text-xs text-[var(--text-muted)] m-0">{description}</p>
        </div>
      </CardHeader>
      <CardBody className="space-y-4">
        <form
          className="flex flex-wrap items-end gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            search();
          }}
        >
          <div className="flex-1 min-w-48">
            <Label htmlFor="q">Text</Label>
            <Input id="q" value={form.q} placeholder="error, host name, target…" maxLength={1000} onChange={(e) => setForm({ ...form, q: e.target.value })} />
          </div>
          <div>
            <Label htmlFor="level">Level</Label>
            <Select id="level" value={form.level} onChange={(e) => search({ ...form, level: e.target.value })}>
              {levels.map(([id, name]) => (
                <option key={id} value={id}>
                  {name}
                </option>
              ))}
            </Select>
          </div>
          {data && data.files.length > 0 && (
            <div>
              <Label htmlFor="day">Day</Label>
              <Select id="day" value={day} onChange={(e) => setStack(e.target.value ? [dayEnd(e.target.value)] : [""])}>
                <option value="">Newest</option>
                {data.files.map((f) => (
                  <option key={f} value={f}>
                    {f}
                  </option>
                ))}
              </Select>
            </div>
          )}
          <Button type="submit" variant="primary">
            Search
          </Button>
          {follow && (
            <Button
              variant={following ? "danger" : "secondary"}
              aria-pressed={following}
              onClick={() => {
                if (!following) setStack([""]);
                setFollowing(!following);
              }}
            >
              {following ? "Stop following" : "Follow"}
            </Button>
          )}
        </form>
        <FieldError message={query.error?.message || liveError} />
        {following && <span role="status">Following new lines…</span>}
        {query.isFetching && <span role="status">Reading…</span>}
        <div className="flex flex-wrap items-center gap-2 text-xs text-[var(--ink-2)]">
          {data && (
            <span className="mr-auto">
              {lines.length} {lines.length === 1 ? "line" : "lines"}
              {lines.length > 0 && ` · ${lines[0].file}${lines.at(-1)!.file !== lines[0].file ? ` – ${lines.at(-1)!.file}` : ""}`}
              {" · "}
              {data.files.length} day {data.files.length === 1 ? "file" : "files"} kept
              {data.partial && " · stopped at the read limit, Older continues"}
            </span>
          )}
          {pager}
        </div>
        {data && (
          <div className="overflow-x-auto">
            <table className="virca-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Level</th>
                  <th>Target</th>
                  <th>Text</th>
                </tr>
              </thead>
              <tbody>
                {lines.map((l, i) => (
                  <tr key={i}>
                    <td className="whitespace-nowrap">{l.time_ms ? when(l.time_ms) : ""}</td>
                    <td className={tone[l.level] ?? "text-[var(--text-muted)]"}>{l.level}</td>
                    <td className="whitespace-nowrap">{l.target}</td>
                    <td className="font-mono text-xs break-all">{l.text}</td>
                  </tr>
                ))}
                {!lines.length && (
                  <tr>
                    <td colSpan={4}>Nothing found.</td>
                  </tr>
                )}
              </tbody>
            </table>
            {pager && <div className="flex justify-end border-t border-[var(--border-default)] px-3 py-2 text-xs">{pager}</div>}
          </div>
        )}
      </CardBody>
    </Card>
  );
}
