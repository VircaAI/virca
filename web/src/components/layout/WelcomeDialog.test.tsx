// SPDX-License-Identifier: AGPL-3.0-only

import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import { requestWelcome, WelcomeDialog } from "./WelcomeDialog";

describe("WelcomeDialog", () => {
  beforeEach(() => {
    localStorage.removeItem("virca.welcome.hidden");
    requestWelcome();
  });

  it("shows after a sign-in, not on a reload", () => {
    const first = render(<WelcomeDialog />);
    expect(screen.getByText("Welcome to VIRCA")).toBeTruthy();
    fireEvent.click(screen.getByText("Get started"));
    expect(screen.queryByText("Welcome to VIRCA")).toBeNull();
    first.unmount();
    const reload = render(<WelcomeDialog />);
    expect(screen.queryByText("Welcome to VIRCA")).toBeNull();
    reload.unmount();
    requestWelcome();
    render(<WelcomeDialog />);
    expect(screen.getByText("Welcome to VIRCA")).toBeTruthy();
    expect(localStorage.getItem("virca.welcome.hidden")).toBeNull();
  });

  it("never shows again once the box is checked", () => {
    render(<WelcomeDialog />);
    fireEvent.click(screen.getByLabelText("Don't show again"));
    fireEvent.click(screen.getByText("Get started"));
    expect(localStorage.getItem("virca.welcome.hidden")).toBe("1");
  });
});
