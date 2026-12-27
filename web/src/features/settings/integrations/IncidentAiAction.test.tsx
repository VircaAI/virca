// SPDX-License-Identifier: AGPL-3.0-only

import { cleanup } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { aiActionYaml, flowActionYaml } from "./IncidentRulesPage";


afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("incident AI action", () => {
  it("writes the AI action with its Run as and no severity of its own", () => {
    expect(aiActionYaml("Fix the disk", "ops_ai")).toBe('    - ai: {guide: "Fix the disk", run_as: ops_ai}');
    expect(flowActionYaml("disk_triage", "ops_ai")).toBe("    - flow: {name: disk_triage, run_as: ops_ai}");
  });
});
