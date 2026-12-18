// SPDX-License-Identifier: AGPL-3.0-only

import { useEffect, useState, type RefObject } from "react";

type Section = { heading: HTMLElement; label: string };

function readSections(content: HTMLElement): Section[] {
  const headings = content.querySelectorAll<HTMLElement>(":is(h2,h3):not([data-toc-ignore])");
  return Array.from(headings, (heading) => {
    const label = heading.textContent?.trim() ?? "";
    if (!heading.id) {
      const slug = label.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, "-").replace(/^-|-$/g, "") || "section";
      let id = slug;
      for (let i = 2; document.getElementById(id); i++) id = `${slug}-${i}`;
      heading.id = id;
    }
    return { heading, label };
  }).filter(({ label }) => label);
}

function offset(main: HTMLElement, sections: Section[], index: number) {
  const { heading } = sections[index];
  const distance = heading.getBoundingClientRect().top - main.getBoundingClientRect().top - 20;
  const max = main.scrollHeight - main.clientHeight;
  const remaining = sections.length - index - 1;
  if (!remaining || max <= 0) return distance;

  // Reserve one scroll step per later section when several headings cannot reach the top.
  const step = Math.min(48, max / (sections.length - 1));
  return Math.min(distance, max - remaining * step - main.scrollTop);
}

export function DocsToc({ contentRef, tocKey }: {
  contentRef: RefObject<HTMLDivElement | null>;
  tocKey?: string;
}) {
  const [sections, setSections] = useState<Section[]>([]);
  const [active, setActive] = useState("");

  useEffect(() => {
    const content = contentRef.current;
    if (!content) return;
    const main = content.closest("main");
    if (main) main.scrollTop = 0;
    let entries: Section[] = [];
    function sync() {
      if (!main || !entries.length) return;
      const bottom = main.scrollTop > 0 && main.scrollTop + main.clientHeight >= main.scrollHeight - 1;
      let current = entries[0];
      for (const [index, entry] of entries.entries()) {
        if (!bottom && offset(main, entries, index) > 1) break;
        current = entry;
      }
      setActive(current.heading.id);
    }

    const spy = typeof IntersectionObserver === "undefined" ? null : new IntersectionObserver(sync, { root: main });
    const scan = () => {
      entries = readSections(content);
      setSections(entries);
      spy?.disconnect();
      entries.forEach(({ heading }) => spy?.observe(heading));
      sync();
    };
    scan();
    const mutations = new MutationObserver(scan);
    mutations.observe(content, { childList: true, characterData: true, subtree: true });
    main?.addEventListener("scroll", sync, { passive: true });
    return () => {
      main?.removeEventListener("scroll", sync);
      spy?.disconnect();
      mutations.disconnect();
    };
  }, [contentRef, tocKey]);

  function jump(index: number) {
    const { heading } = sections[index];
    const main = heading.closest("main");
    if (!main) return;
    if (!heading.hasAttribute("tabindex")) heading.tabIndex = -1;
    heading.focus({ preventScroll: true });
    setActive(heading.id);
    main.scrollTo({
      top: main.scrollTop + offset(main, sections, index),
      behavior: window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth",
    });
  }

  if (!sections.length) return <div className="virca-docs-toc" aria-hidden="true" />;
  const nested = sections.some(({ heading }) => heading.tagName === "H2");
  return (
    <nav className="virca-docs-toc" data-docs-toc="rail" aria-label="On this page">
      <span className="mb-1 font-medium text-[var(--ink-2)]">On this page</span>
      {sections.map(({ heading, label }, index) => (
        <button
          key={heading.id}
          type="button"
          onClick={() => jump(index)}
          aria-current={active === heading.id ? "location" : undefined}
          className={nested && heading.tagName === "H3" ? "ml-3" : undefined}
        >
          {label}
        </button>
      ))}
    </nav>
  );
}
