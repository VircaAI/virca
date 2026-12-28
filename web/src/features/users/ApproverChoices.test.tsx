// SPDX-License-Identifier: AGPL-3.0-only

import { describe, expect, it } from "vitest";
import { computeApproverChoices, roleDecides, type RoleDef, type UserRecord } from "./ApproverDialog";

function role(name: string, permissions: string[], extra: Partial<RoleDef> = {}): RoleDef {
  return { name, description: "", permissions, builtin: false, holders: [], ...extra };
}

function user(username: string, r: string): UserRecord {
  return { username, role: r, disabled: false, locked_until_ms: 0, created_ms: 0, expires_ms: 0, invited: false };
}

describe("approver choices match the server", () => {
  const approves = role("approves", ["view", "run.approve"]);
  const levelled = role("levelled", ["view"], { group_limits: [{ action_group: "web", level: "major" }] });
  const both = role("both", ["view", "run.approve"], { run_max: "major" });

  it("judges a holder across its roles: run.approve from one and a level from another", () => {
    const roles = [approves, levelled, both];
    expect(roleDecides("approves,levelled", roles)).toBe(true);
    expect(roleDecides("approves", roles)).toBe(false);
    expect(roleDecides("levelled", roles)).toBe(false);
    const names = computeApproverChoices([user("kim", "approves,levelled"), user("lee", "approves")], [], roles, false)
      .map((c) => c.name);
    expect(names).toEqual(["kim"]);
  });

  it("skips turned-off roles, for holders and for role entries", () => {
    const off = { ...both, enabled: false, off: true };
    const roles = [off, approves];
    expect(roleDecides("both", roles)).toBe(false);
    expect(roleDecides("both,approves", roles)).toBe(false);
    const names = computeApproverChoices([user("kim", "both")], [], roles, true).map((c) => c.name);
    expect(names).toEqual([]);
  });
});
