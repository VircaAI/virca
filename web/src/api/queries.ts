// SPDX-License-Identifier: AGPL-3.0-only

import { queryOptions } from "@tanstack/react-query";
import { api } from "./client";
import type { ActionGroupRecord, HostViewRecord } from "./types";

/**
 * Shared queries: every page that reads the same endpoint uses the same key and response type,
 * so the cache holds one shape per key and one invalidation refreshes them all.
 */
export const hostsQueryOptions = queryOptions({
  queryKey: ["fleet", "hosts"] as const,
  queryFn: () => api.get<HostViewRecord[]>("/api/hosts"),
});

export const actionGroupsQueryOptions = queryOptions({
  queryKey: ["fleet", "action-groups"] as const,
  queryFn: () => api.get<{ groups: ActionGroupRecord[] }>("/api/action-groups"),
});
