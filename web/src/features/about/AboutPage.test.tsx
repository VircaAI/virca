// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../api/types";
import { parseHash } from "../../router/hashRouter";
import { type AboutResponse, AboutPage } from "./AboutPage";

const ME = { username: "admin", role: "admin", roles: ["admin"], permissions: [], csrf: "tok" } as unknown as MeResponse;

const ABOUT: AboutResponse = {
  product: "VIRCA",
  vserv: { version: "0.1.0", platform: "linux/x86_64" },
  vgent_versions: {},
  copyright: "Copyright (c) 2026 Whatap Global Inc.",
  license: "AGPL-3.0-only",
  license_text: "AGPL-3.0-only, or a commercial license from Whatap Global Inc.",
  library_license: "Apache-2.0",
  homepage: "https://virca.ai",
  source: "https://git.example.com/ops/virca-fork",
  source_rev: "abc1234",
  legal: ["LICENSE", "COMMERCIAL.md", "NOTICE", "Apache-2.0.txt", "THIRD_PARTY_NOTICES"],
};

function renderAbout() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <AboutPage me={ME} route={parseHash("#settings/about")} />
    </QueryClientProvider>,
  );
}

describe("AboutPage", () => {
  const fetchMock = vi.fn<typeof fetch>();
  beforeEach(() => {
    vi.stubGlobal("fetch", fetchMock);
    fetchMock.mockReset();
    fetchMock.mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/about") {
        return new Response(JSON.stringify(ABOUT), { headers: { "content-type": "application/json" } });
      }
      if (url === "/legal/THIRD_PARTY_NOTICES") {
        return new Response("THIRD-PARTY SOFTWARE NOTICES\n\nSIL OPEN FONT LICENSE Version 1.1", {
          headers: { "content-type": "text/plain; charset=utf-8" },
        });
      }
      return new Response("not found", { status: 404 });
    });
  });
  afterEach(() => vi.unstubAllGlobals());

  it("shows the Corresponding Source URL and the revision of this build", async () => {
    renderAbout();
    const link = await screen.findByRole("link", { name: /git\.example\.com\/ops\/virca-fork/ });
    expect(link).toHaveAttribute("href", ABOUT.source);
    expect(screen.getByText("abc1234")).toBeInTheDocument();
  });

  it("omits the revision when the build recorded none", async () => {
    fetchMock.mockImplementation(async () =>
      new Response(JSON.stringify({ ...ABOUT, source_rev: null }), { headers: { "content-type": "application/json" } }),
    );
    renderAbout();
    await screen.findByRole("link", { name: /git\.example\.com\/ops\/virca-fork/ });
    expect(screen.queryByText(/revision/)).toBeNull();
  });

  it("summarizes licensing as COMMERCIAL.md does", async () => {
    renderAbout();
    const section = (await screen.findByText("Licensing")).closest("section") as HTMLElement;
    const text = section.textContent ?? "";
    expect(text).toMatch(/modified version reachable over a network must offer its Corresponding Source/);
    expect(text).toMatch(/section 6 for binary copies, section 13 for modified network services/);
    expect(text).toMatch(/library\/ is Apache-2\.0/);
    expect(text).not.toMatch(/is free\b/);
  });

  it("links and shows THIRD_PARTY_NOTICES from /legal", async () => {
    renderAbout();
    const link = await screen.findByRole("link", { name: /THIRD_PARTY_NOTICES/ });
    expect(link).toHaveAttribute("href", "/legal/THIRD_PARTY_NOTICES");
    const row = link.closest("div") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: "View" }));
    expect(await screen.findByText(/SIL OPEN FONT LICENSE Version 1\.1/)).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith("/legal/THIRD_PARTY_NOTICES", expect.anything());
  });
});
