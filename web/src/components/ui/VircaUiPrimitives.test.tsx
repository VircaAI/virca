// SPDX-License-Identifier: AGPL-3.0-only

import { useState, type ReactNode } from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { resolveThemeTokens } from "@astryxdesign/core/theme";
import { parseColor, type RGBA } from "@astryxdesign/core/utils";
import { Theme, vircaTheme as theme } from "@virca/ui/theme";
import {
  DisclosurePanel, KvGrid, MetricStrip, StatusTag, SurfaceSection,
  VircaButton, VircaDialog, VircaSegmented, VircaTabs, VircaTextInput, type VircaTabsProps,
} from "@virca/ui/components";
import { TabContent, Tabs } from "./Tabs";

if (false) {
  // @ts-expect-error Sections own their layout.
  <SurfaceSection className="custom">Body</SurfaceSection>;
  // @ts-expect-error Metrics own their typography.
  <MetricStrip items={[]} style={{}} />;
  // @ts-expect-error Status and severity are mutually exclusive.
  <StatusTag tone="ok" severity="critical" />;
  // @ts-expect-error Icon-only buttons require an accessible label.
  <VircaButton isIconOnly icon={<svg />}>Save</VircaButton>;
  // @ts-expect-error Rich content requires an accessible label.
  <VircaButton><strong>Save</strong></VircaButton>;
  // @ts-expect-error No style overrides.
  <VircaButton style={{}}>Save</VircaButton>;
  // @ts-expect-error No input control overrides.
  <VircaTextInput label="Name" value="" controlClassName="custom" />;
  // @ts-expect-error No StyleX overrides.
  <VircaTabs items={[]} value="" onChange={() => {}} xstyle={{}} />;
  // @ts-expect-error A tablist tab must name the panel it controls.
  <VircaTabs role="tablist" items={[{ value: "a", label: "A" }]} value="a" onChange={() => {}} />;
  // @ts-expect-error The public props type refuses the same tablist.
  const broken: VircaTabsProps = { role: "tablist", value: "a", onChange: () => {}, items: [{ value: "a", label: "A" }] };
  <VircaTabs {...broken} />;
  const maybeTablist = "tablist" as "navigation" | "tablist";
  // @ts-expect-error A role that may be "tablist" needs panel ids too.
  <VircaTabs role={maybeTablist} value="a" onChange={() => {}} items={[{ value: "a", label: "A" }]} />;
  const wideRole: string = "tablist";
  // @ts-expect-error An unchecked string role could be "tablist".
  <VircaTabs role={wideRole} value="a" onChange={() => {}} items={[{ value: "a", label: "A" }]} />;
  <VircaTabs role="tablist" items={[{ value: "a", label: "A", panelId: "panel-a" }]} value="a" onChange={() => {}} />;
  <VircaTabs role={maybeTablist} items={[{ value: "a", label: "A", panelId: "panel-a" }]} value="a" onChange={() => {}} />;
  <VircaTabs items={[{ value: "a", label: "A" }]} value="a" onChange={() => {}} />;
  <VircaTabs role="navigation" items={[{ value: "a", label: "A" }]} value="a" onChange={() => {}} />;
  const plain: VircaTabsProps = { role: "navigation", value: "a", onChange: () => {}, items: [{ value: "a", label: "A" }] };
  <VircaTabs {...plain} />;
}

// jsdom cannot parse Astryx @scope rules. Only skip runtime CSS injection here.
const vircaTheme = { ...theme, __built: true as const };

function mount(children: ReactNode) {
  return render(<Theme theme={vircaTheme} mode="light">{children}</Theme>);
}

function over(layer: RGBA, base: RGBA): RGBA {
  expect(base.a).toBe(1);
  const blend = (top: number, bottom: number) => top * layer.a + bottom * (1 - layer.a);
  return { r: blend(layer.r, base.r), g: blend(layer.g, base.g), b: blend(layer.b, base.b), a: 1 };
}

function luminance({ r, g, b }: RGBA) {
  const [red, green, blue] = [r, g, b].map((channel) => {
    const c = channel / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
}

describe("VIRCA button hover contrast", () => {
  it.each(["light", "dark"] as const)("keeps the %s hover overlay translucent and text legible", (mode) => {
    const tokens = resolveThemeTokens(vircaTheme, { mode });
    const color = (name: string) => {
      const value = parseColor(tokens[name]);
      if (!value) throw new Error(`Invalid color for ${name}`);
      return value;
    };
    const hover = color("--color-overlay-hover");
    expect(hover.a).toBeGreaterThan(0);
    expect(hover.a).toBeLessThan(1);

    function checkContrast(variant: string, background: RGBA, text: RGBA) {
      const fill = over(hover, background);
      const a = luminance(fill);
      const b = luminance(over(text, fill));
      expect((Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05), variant).toBeGreaterThanOrEqual(4.5);
    }
    checkContrast("primary", color("--color-accent"), color("--color-on-accent"));
    checkContrast("destructive", color("--color-error"), color("--color-on-error"));
    for (const surface of ["--color-background-surface", "--color-background-body"]) {
      const base = color(surface);
      for (const ink of ["--color-text-primary", "--color-text-secondary"]) {
        checkContrast(`secondary ${ink} on ${surface}`, over(color("--color-neutral"), base), color(ink));
        checkContrast(`ghost ${ink} on ${surface}`, base, color(ink));
      }
    }
  });
});

describe("VIRCA primitives", () => {
  it("groups sections, interactive metrics and key-value cells", () => {
    const inspect = vi.fn();
    mount(
      <SurfaceSection title="Hosts" subtitle="Today" badge="Live" action="Refresh" tone="warn" testId="hosts">
        <MetricStrip columns={2} size="compact" items={[
          { label: "Active", value: 45, detail: "Online", tone: "ok" },
          { label: "Failed", value: 2, tone: "major", onClick: inspect },
        ]} />
        <KvGrid items={[{ label: "CPU", value: "30%" }, { label: "RAM", value: "2 GB", tone: "ok" }]} />
      </SurfaceSection>,
    );
    expect(screen.getByTestId("hosts")).toHaveAttribute("data-divider", "true");
    expect(screen.getByTestId("hosts")).toHaveAttribute("data-tone", "warn");
    expect(screen.getByText("Online")).toBeVisible();
    const button = screen.getByRole("button", { name: "Failed 2" });
    expect(button).toHaveAttribute("type", "button");
    fireEvent.click(button);
    expect(inspect).toHaveBeenCalledOnce();
    expect(screen.getByTestId("kv-grid").children).toHaveLength(2);
    expect(screen.getByText("2 GB")).toHaveAttribute("data-tone", "ok");
  });

  it("reserves O4 shapes for risk pills", () => {
    mount(<>
      <StatusTag tone="ok" testId="active">45 active</StatusTag>
      <StatusTag severity="warning" label="Review" />
      <StatusTag severity="critical" compact>Stop</StatusTag>
    </>);
    expect(screen.getByTestId("active").querySelector('[aria-hidden="true"]')).toBeInTheDocument();
    expect(screen.getByText("Review").querySelector("svg")).toHaveAttribute("data-glyph", "triangle-outlined");
    expect(screen.getByText("Stop").querySelector("svg")).toHaveAttribute("data-glyph", "octagon-filled");
  });

  it("uses native disclosure", () => {
    mount(<DisclosurePanel title="History" summaryMeta="1" defaultOpen testId="history">Entry</DisclosurePanel>);
    expect(screen.getByTestId("history")).toHaveAttribute("open");
    fireEvent.click(screen.getByText("History"));
    expect(screen.getByTestId("history")).not.toHaveAttribute("open");
  });
});

describe("VIRCA Astryx adapters", () => {
  it("adapts text, explicit labels and all variants", () => {
    const click = vi.fn();
    mount(<>
      <VircaButton variant="primary" onClick={click}>Save</VircaButton>
      <VircaButton variant="secondary" disabled onClick={click}>Cancel</VircaButton>
      <VircaButton variant="ghost" isIconOnly icon={<svg />} label="Close" />
      <VircaButton variant="danger" label="Remove host"><strong>Remove</strong></VircaButton>
      <VircaButton variant="danger-solid">Delete</VircaButton>
      <VircaButton variant="warn">{0}</VircaButton>
    </>);
    expect(screen.getAllByRole("button").map((button) => button.dataset.variant))
      .toEqual(["primary", "secondary", "ghost", "secondary", "destructive", "secondary"]);
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(click).toHaveBeenCalledOnce();
    for (const name of ["Close", "Remove host", "0"]) expect(screen.getByRole("button", { name })).toBeVisible();
  });

  it("passes the input value and change event", () => {
    const change = vi.fn();
    mount(<VircaTextInput label="Name" value="" onChange={change} htmlName="host" testId="host" />);
    const input = screen.getByRole("textbox", { name: "Name" });
    expect(input).toBe(screen.getByTestId("host"));
    fireEvent.change(input, { target: { value: "alpha" } });
    expect(change).toHaveBeenCalledWith("alpha", expect.objectContaining({ target: input }));
  });

  it("labels a native dialog and exposes its body and footer", async () => {
    // jsdom lacks the native modal methods.
    const prototype = HTMLDialogElement.prototype;
    const previous = Object.getOwnPropertyDescriptors(prototype);
    Object.assign(prototype, {
      showModal(this: HTMLDialogElement) { this.open = true; },
      close(this: HTMLDialogElement) { this.open = false; },
    });
    try {
      const change = vi.fn();
      const view = mount(
        <VircaDialog open title="Details" description="Host data" onOpenChange={change} footer="Actions">
          Contents
        </VircaDialog>,
      );
      const dialog = await screen.findByRole("dialog", { name: "Details" });
      expect(dialog).toHaveAccessibleDescription("Host data");
      expect(dialog).toHaveTextContent("Contents");
      expect(dialog).toHaveTextContent("Actions");
      fireEvent.click(screen.getByRole("button"));
      expect(change).toHaveBeenCalledWith(false);
      view.unmount();
    } finally {
      for (const key of ["showModal", "close"] as const) {
        if (previous[key]) Object.defineProperty(prototype, key, previous[key]);
        else Reflect.deleteProperty(prototype, key);
      }
    }
  });

  it("keeps actions outside the scrollable body of a height-limited dialog", async () => {
    const save = vi.fn();
    mount(
      <VircaDialog open title="Profile" maxHeight="85vh" onOpenChange={vi.fn()}
        footer={<VircaButton onClick={save}>Save profile</VircaButton>}>
        {Array.from({ length: 50 }, (_, i) => <p key={i}>Field {i + 1}</p>)}
      </VircaDialog>,
    );
    const dialog = await screen.findByRole("dialog", { name: "Profile" });
    // jsdom has no layout engine. Astryx exposes its internal-scroll mode on the layout.
    const layout = dialog.querySelector(".astryx-layout");
    expect(layout).toHaveAttribute("data-height", "fill");
    const body = dialog.querySelector(".astryx-layout-content");
    const action = screen.getByRole("button", { name: "Save profile" });
    expect(body).toContainElement(screen.getByText("Field 50"));
    expect(body).not.toContainElement(action);
    expect(dialog.querySelector(".astryx-layout-footer")).toContainElement(action);
    fireEvent.click(action);
    expect(save).toHaveBeenCalledOnce();
  });

  it("points every tab at a panel that exists, before and after switching", () => {
    function Harness() {
      const [value, setValue] = useState("a");
      return (
        <Tabs value={value} onValueChange={setValue} items={[{ value: "a", label: "All" }, { value: "b", label: "Active" }]}>
          <TabContent value="a">All hosts</TabContent>
          <TabContent value="b">Active hosts</TabContent>
        </Tabs>
      );
    }
    mount(<Harness />);
    const check = (active: string) => {
      for (const tab of screen.getAllByRole("tab")) {
        const panel = document.getElementById(tab.getAttribute("aria-controls") ?? "");
        expect(panel, tab.textContent ?? "").not.toBeNull();
        expect(panel).toHaveAttribute("role", "tabpanel");
        const selected = tab.getAttribute("aria-selected") === "true";
        expect(selected).toBe(tab.textContent?.includes(active));
        expect(panel!.hidden).toBe(!selected);
      }
    };
    check("All");
    fireEvent.click(screen.getByRole("tab", { name: "Active" }));
    check("Active");
    expect(screen.getByText("Active hosts")).toBeVisible();
    // The panel is not a tab stop and draws no focus ring; the tab buttons stay focusable.
    const panel = screen.getByRole("tabpanel", { name: "Active" });
    expect(panel).toHaveAttribute("tabindex", "-1");
    expect(panel).toHaveClass("outline-none");
    panel.focus();
    expect(document.activeElement).toBe(panel);
    expect(screen.getByRole("tab", { name: "Active" })).not.toHaveAttribute("tabindex", "-1");
  });

  it("forwards tab and segment selection", () => {
    const tabs = vi.fn();
    const segments = vi.fn();
    const items = [{ value: "a", label: "All", badge: 3, panelId: "all" }, { value: "b", label: "Active", panelId: "active" }];
    mount(<>
      <VircaTabs role="tablist" value="a" onChange={tabs} ariaLabel="Hosts" items={items} />
      <VircaSegmented value="a" onChange={segments} label="Filter" items={items} />
    </>);
    expect(screen.getByText("3")).toBeVisible();
    fireEvent.click(screen.getByRole("tab", { name: "Active" }));
    fireEvent.click(screen.getByRole("radio", { name: "Active" }));
    expect(tabs).toHaveBeenCalledWith("b");
    expect(segments).toHaveBeenCalledWith("b");
  });
});
