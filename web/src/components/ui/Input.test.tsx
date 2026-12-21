// SPDX-License-Identifier: AGPL-3.0-only

import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Input, Select } from "./Input";

describe("field width", () => {
  it("is full width by default and yields to a caller width", () => {
    render(
      <>
        <Input aria-label="a" />
        <Input aria-label="b" className="w-56" />
        <Select aria-label="c" className="flex-1" />
      </>,
    );
    expect(screen.getByLabelText("a").className).toMatch(/(^|\s)w-full(\s|$)/);
    expect(screen.getByLabelText("b").className).not.toMatch(/(^|\s)w-full(\s|$)/);
    expect(screen.getByLabelText("c").className).not.toMatch(/(^|\s)w-full(\s|$)/);
  });
});
