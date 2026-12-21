// SPDX-License-Identifier: AGPL-3.0-only

import { useRef, type HTMLAttributes, type ReactNode } from "react";
import { cn } from "../../lib/format";
import { DocsToc } from "./DocsToc";

export type PageLayoutProps = HTMLAttributes<HTMLDivElement> & (
  | { archetype: "workspace" | "fluid" | "dashboard" }
  | { archetype: "settings"; subNav?: ReactNode; density?: "form" | "table" }
  | { archetype: "docs"; subNav?: ReactNode; wide?: boolean; toc?: boolean; tocKey?: string }
);

const simpleLayouts = {
  workspace: "virca-layout-workspace h-full min-h-0 w-full",
  fluid: "virca-layout-fluid w-full min-w-0",
  dashboard: "virca-layout-dashboard w-full max-w-[var(--layout-dashboard)] mx-auto min-w-0",
};

export function PageLayout({ children, className, ...props }: PageLayoutProps) {
  const contentRef = useRef<HTMLDivElement>(null);
  if (props.archetype === "docs") {
    const { archetype, subNav, wide, toc = true, tocKey, ...rest } = props;
    return (
      <div {...rest} data-page-layout={archetype} data-docs-width={wide ? "wide" : "default"}
        data-has-subnav={!!subNav} className="virca-layout-docs">
        {subNav && <div data-docs-subnav="">{subNav}</div>}
        <div data-docs-surface="" className="virca-docs-surface">
          <div data-docs-pair="" className="virca-docs-pair">
            <div ref={contentRef} data-docs-content="" className={cn("virca-layout-docs-content", className)}>
              {children}
            </div>
            {toc && <DocsToc contentRef={contentRef} tocKey={tocKey} />}
          </div>
        </div>
      </div>
    );
  }
  if (props.archetype === "settings") {
    const { archetype, subNav, density = "form", ...rest } = props;
    return (
      <div {...rest} data-page-layout={archetype} data-settings-density={density} data-has-subnav={!!subNav}
        className={subNav ? "virca-layout-settings" : "virca-layout-settings-single"}>
        {subNav && <div data-settings-subnav="">{subNav}</div>}
        <div data-settings-content="" className={cn("min-w-0", className)}>{children}</div>
      </div>
    );
  }
  const { archetype, ...rest } = props;
  return <div {...rest} data-page-layout={archetype} className={cn(simpleLayouts[archetype], className)}>{children}</div>;
}
