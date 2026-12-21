// SPDX-License-Identifier: AGPL-3.0-only

import type { ReactNode } from "react";

// Keep model output as text nodes. No HTML, links, images, or language-specific renderers.
function inline(text: string) {
  return text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g).map((part, i) => {
    if (i % 2 === 0) return part;
    return part.startsWith("`")
      ? <code key={i} className="rounded bg-[var(--bg-subtle)] px-1">{part.slice(1, -1)}</code>
      : <strong key={i}>{part.slice(2, -2)}</strong>;
  });
}

export function Answer({ text }: { text: string }) {
  const lines = text.split(/\r?\n/);
  const blocks: ReactNode[] = [];
  for (let i = 0; i < lines.length;) {
    const start = i;
    const line = lines[i++];
    if (line.startsWith("```")) {
      while (i < lines.length && !lines[i].startsWith("```")) i++;
      blocks.push(
        <pre key={start} className="overflow-x-auto rounded bg-[var(--bg-subtle)] p-2 text-xs">
          <code>{lines.slice(start + 1, i).join("\n")}</code>
        </pre>,
      );
      i++;
      continue;
    }
    if (!line.trim()) continue;
    const heading = /^#{1,6}\s+(.+)/.exec(line);
    if (heading) {
      blocks.push(<h4 key={start} className="font-semibold">{inline(heading[1])}</h4>);
      continue;
    }
    const ordered = /^\s*(\d+)\.\s+/;
    const first = ordered.exec(line);
    const marker = first ? ordered : /^\s*[-*+]\s+/;
    if (first || marker.test(line)) {
      const List = first ? "ol" : "ul";
      const firstNumber = first ? Number(first[1]) : 1;
      while (i < lines.length && marker.test(lines[i])) i++;
      blocks.push(
        <List key={start} start={firstNumber === 1 ? undefined : firstNumber}
          className={first ? "list-decimal pl-5" : "list-disc pl-5"}>
          {lines.slice(start, i).map((item, j) => <li key={j}>{inline(item.replace(marker, ""))}</li>)}
        </List>,
      );
    } else {
      blocks.push(<p key={start} className="whitespace-pre-wrap">{inline(line)}</p>);
    }
  }
  return <div className="space-y-2 [overflow-wrap:anywhere]">{blocks}</div>;
}
