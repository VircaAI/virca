// SPDX-License-Identifier: AGPL-3.0-only

import { afterEach, describe, expect, it } from "vitest";
import { nodeHref, nodeIndex, vservHref, vservRoot } from "./vserv";

function at(path: string) {
  const base = document.createElement("base");
  base.href = path;
  document.head.replaceChildren(base);
}

afterEach(() => document.head.replaceChildren());

describe("console addresses under VSERV", () => {
  it.each([
    ["/pilot/", "/", 0],
    ["/pilot/2/", "/", 2],
    ["/virca/pilot/", "/virca/", 0],
    ["/virca/pilot/1/", "/virca/", 1],
  ])("at %s VSERV is %s and the VPILOT is #%i", (path, root, index) => {
    at(path);
    expect(vservRoot()).toBe(root);
    expect(nodeIndex()).toBe(index);
    expect(vservHref("#ask/3")).toBe(`${root}#ask/3`);
    expect(nodeHref(0)).toBe(`${root}pilot/`);
    expect(nodeHref(3)).toBe(`${root}pilot/3/`);
  });
});
