// SPDX-License-Identifier: AGPL-3.0-only

// Response types generated from the Rust handlers (see ./generated/index.ts).
export type {
  FlowRunStarted,
  GroupRunStarted,
  IncidentList,
  IncidentSummary,
  LogHit,
  LogSearch,
  ServerLogLine,
  ServerLogPage,
  MeResponse,
  PendingApproval,
  SetupStatusResponse,
  StartResult,
  SyntaxFunction,
  SyntaxResponse,
} from "./generated";
export type { HostView as HostViewRecord, User as UserRecord } from "./generated";

export interface FeedEvent {
  id: number;
  kind: string;
  level: string;
  title: string;
  link: string;
  count: number;
  ms: number;
}

export interface FeedResponse {
  events: FeedEvent[];
  unread: number;
  read_upto: number;
  next_since: number;
}

export interface OverviewResponse {
  hosts: {
    total: number;
    accepted: number;
    active: number;
    pending: number;
    lib_issues: number;
    os_mismatch: number;
  };
  groups: {
    total: number;
    described: number;
  };
  functions: {
    files: number;
    deployed: number;
    in_review: number;
  };
  books: number;
  flows: {
    total: number;
    reviewed: number;
  };
  runs_24h: Record<string, number>;
  flow_runs_24h: number;
  recent_runs: Array<{
    br_exid: string;
    book: string;
    hostname: string;
    status: string;
    requester: string;
    created_ms: number;
  }>;
  waiting: {
    approvals_for_me: number;
    /** Pending flow review steps the viewer may decide. */
    flow_reviews_for_me?: number;
    deploy_requests_for_me: number;
    open_function_requests: number;
    fulfilled_function_requests: number;
  };
  people: {
    users: number;
    supervisors: number;
    ai_tokens: number;
    ai_operator_tokens: number;
    ai_supervisor_tokens: number;
  };
  ai_configured: boolean;
  /** The one AI switch (Settings → VPILOT instances). */
  ai_enabled?: boolean;
  /** What the caller runs without approval by role default (action groups may differ); "nothing" when none. */
  run_limit: string;
  me: {
    name: string;
    role: string;
    permissions: string[];
  };
}

export interface GroupHostEntry {
  id: string;
  hostname: string;
  os: string;
  lib_state: string;
  connected: boolean;
  tags: string[];
  os_mismatch: boolean;
}

export interface GroupFunctionEntry {
  action_group: string;
  name: string;
  os: string;
  version: number;
  deployed_by?: string;
  deployed_ms?: number;
}

export interface ActionGroupRecord {
  name: string;
  os: string;
  description: string;
  tags: string[];
  created_by: string;
  created_ms: number;
  updated_ms: number;
  hosts: GroupHostEntry[];
  functions: GroupFunctionEntry[];
  /** Roles with their own level for this group (edited on Roles and permissions). */
  role_limits?: { role: string; level: string }[];
}
