// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery, type QueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api } from "./client";

interface ChatLinkResponse {
  configured: boolean;
  slack_user: string | null;
  linked_ms: number | null;
}

export function useChatLink() {
  return useQuery({
    queryKey: ["account", "chat-link"],
    queryFn: () => api.get<ChatLinkResponse>("/api/me/chat-link"),
  });
}

export const CHAT = "/api/settings/chat";
export type Mode = "socket" | "http" | "off";
export const CHANNEL_EVENTS = ["approvals", "deploys", "proposals", "results"];

export interface ChannelRule {
  channel: string;
  name?: string;
  events: string[];
  groups: string[];
  tags: string[];
  min_severity?: string;
  roles: string[];
  decide_max?: string;
  notify_only: boolean;
}
export interface ChatSettings {
  mode: Mode;
  configured: boolean;
  bot_token_hint: string;
  app_token_hint: string;
  signing_secret_hint: string;
  api_base: string;
  web_url: string;
  agent_view: boolean;
  allow_email_match: boolean;
  app_home_decide_max: string;
  rules: ChannelRule[];
  events: string[];
  links: number;
}
export type ChatUpdate =
  | (Pick<ChatSettings, "mode" | "web_url" | "api_base" | "agent_view"> & {
      app_home_decide_max?: string;
      bot_token: string | null;
      app_token: string | null;
      signing_secret: string | null;
    })
  | { rules: ChannelRule[] }
  | { remove_secrets: true };

export interface ChatStatus {
  mode: Mode;
  configured: boolean;
  status: "connected" | "reconnecting" | "error" | "disconnected";
  team_id: string;
  team_name: string;
  bot_user_id: string;
  bot_name: string;
  last_ping_ms: number;
  last_error: string;
}
export interface Channel {
  id: string;
  name: string;
  is_private: boolean;
  is_member: boolean;
}
export interface Member {
  id: string;
  name: string;
  display_name: string;
  real_name: string;
  email: string;
  is_bot: boolean;
}
export interface SlackIdentity {
  slack_user: string;
  team_id: string;
  display_name: string;
  slack_email: string;
}
export interface LinkRequest extends SlackIdentity {
  note: string;
  requested_ms: number;
}
export interface SlackLink extends SlackIdentity {
  username: string;
  linked_by: string;
  linked_ms: number;
}

export function useSlackLinks() {
  return useQuery({ queryKey: ["slack", "links"], queryFn: () => api.get<{ links: SlackLink[] }>("/api/chat/links") });
}
export function refreshMapping(client: QueryClient) {
  return Promise.all(
    [
      ["slack"],
      ["governance", "users"],
      ["governance", "approvers"],
      ["account", "chat-link"],
      ["settings", "chat"],
    ].map((queryKey) => client.invalidateQueries({ queryKey })),
  );
}

// A forced refresh bypasses Slack's directory cache once. Keep the previous options on failure.
interface Directories {
  channels: Channel[];
  members: Member[];
}
export function useDirectory<K extends keyof Directories>(kind: K, enabled = true) {
  const [attempt, refresh] = useState(0);
  const [data, setData] = useState<Pick<Directories, K> & { fetched_ms: number }>();
  const [loading, setLoading] = useState(enabled);
  const [error, setError] = useState("");
  useEffect(() => {
    if (!enabled) {
      setData(undefined);
      setLoading(false);
      setError("");
      return;
    }
    const controller = new AbortController();
    const signal = controller.signal;
    setLoading(true);
    setError("");
    api
      .get<Pick<Directories, K> & { fetched_ms: number }>(CHAT + "/" + kind + (attempt ? "?refresh=1" : ""), { signal })
      .then((result) => {
        if (!signal.aborted) setData(result);
      })
      .catch((e) => {
        if (!signal.aborted) setError(e.message);
      })
      .finally(() => {
        if (!signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [kind, enabled, attempt]);
  return { data, loading, error, refresh: () => refresh((n) => n + 1) };
}
