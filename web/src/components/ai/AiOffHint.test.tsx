// SPDX-License-Identifier: AGPL-3.0-only

import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { setSessionPermissions } from "../../lib/session";
import { FieldError } from "../ui/Input";

const OFF = "ai disabled: AI is turned off in VIRCA (Settings → VPILOT instances)";

afterEach(() => {
  cleanup();
  setSessionPermissions([]);
});

describe("AI-off hint", () => {
  it("links admins to Settings → VPILOT instances and says MCP is not affected", () => {
    setSessionPermissions(["vpilot.manage"]);
    render(<FieldError message={OFF} />);
    expect(screen.getByRole("alert")).toHaveTextContent("MCP clients with a token are not affected");
    expect(screen.getByRole("link", { name: "Turn it on in Settings → VPILOT instances" })).toHaveAttribute("href", "#settings/vpilots");
  });

  it("asks others to ask an admin, with no link", () => {
    setSessionPermissions(["view"]);
    render(<FieldError message={OFF} />);
    expect(screen.getByRole("alert")).toHaveTextContent("Ask an admin to turn it on");
    expect(screen.queryByRole("link")).toBeNull();
  });

  it("leaves other errors as they are", () => {
    render(<FieldError message="something else" />);
    expect(screen.getByRole("alert")).toHaveTextContent("something else");
  });
});
