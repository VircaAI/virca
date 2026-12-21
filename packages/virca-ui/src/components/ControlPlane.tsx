// SPDX-License-Identifier: AGPL-3.0-only

import type { ReactNode } from "react";
import styles from "./ControlPlane.module.css";

export function SplitInboxLayout({
  queueHeader,
  queueList,
  detail,
  stickyBar,
  detailManaged = false,
}: {
  queueHeader: ReactNode;
  queueList: ReactNode;
  detail: ReactNode;
  stickyBar?: ReactNode;
  detailManaged?: boolean;
}) {
  return (
    <div className={styles.splitRoot} data-testid="split-inbox-layout">
      <section className={styles.queueCol} aria-label="Decision queue">
        <div className={styles.queueHeader}>{queueHeader}</div>
        <div className={styles.queueList}>{queueList}</div>
      </section>
      <section className={styles.detailCol} aria-label="Decision detail">
        {detailManaged ? (
          detail
        ) : (
          <>
            <div className={styles.detailScroll}>{detail}</div>
            {stickyBar}
          </>
        )}
      </section>
    </div>
  );
}

export function DetailPaneFrame({
  children,
  stickyBar,
  testId,
}: {
  children: ReactNode;
  stickyBar?: ReactNode;
  testId?: string;
}) {
  return (
    <div
      data-testid={testId}
      style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: 0, overflow: "hidden" }}
    >
      <div className={styles.detailScroll}>{children}</div>
      {stickyBar}
    </div>
  );
}

export function QueueItem({
  active,
  onClick,
  children,
  testId,
}: {
  active: boolean;
  onClick: () => void;
  children: ReactNode;
  testId?: string;
}) {
  return (
    <button
      type="button"
      aria-current={active ? "true" : undefined}
      onClick={onClick}
      data-testid={testId}
      data-active={active ? "true" : "false"}
      className={active ? `${styles.queueItem} ${styles.queueItemActive}` : styles.queueItem}
    >
      {children}
    </button>
  );
}

export function StickyActionBar({
  note,
  onNoteChange,
  notePlaceholder = "Audit note (optional) — recorded in signed execution log",
  actions,
}: {
  note?: string;
  onNoteChange?: (value: string) => void;
  notePlaceholder?: string;
  actions: ReactNode;
}) {
  return (
    <div className={styles.stickyBar} data-testid="sticky-action-bar">
      {onNoteChange && (
        <input
          type="text"
          value={note ?? ""}
          onChange={(e) => onNoteChange(e.target.value)}
          placeholder={notePlaceholder}
          aria-label="Audit note"
          className={styles.stickyInput}
        />
      )}
      <div style={{ display: "flex", alignItems: "center", gap: 8, marginLeft: onNoteChange ? 0 : "auto" }}>
        {actions}
      </div>
    </div>
  );
}

export interface KvItem {
  label: string;
  value: ReactNode;
  tone?: "default" | "ok" | "warn" | "major";
}

export function KvGrid({ items }: { items: KvItem[] }) {
  return (
    <div className={styles.kvGrid} data-testid="kv-grid">
      {items.map((item) => (
        <div key={item.label} className={styles.kvCell}>
          <span className={styles.kvLabel}>{item.label}</span>
          <div className={styles.kvValue} data-tone={item.tone}>
            {item.value}
          </div>
        </div>
      ))}
    </div>
  );
}

export interface StepperItem {
  order: number;
  label: string;
  status: "done" | "current" | "pending";
}

export function ApprovalStepper({ steps }: { steps: StepperItem[] }) {
  if (steps.length === 0) return null;
  return (
    <div className={styles.stepper} data-testid="approval-stepper">
      {steps.map((s, idx) => (
        <span key={`${s.order}-${s.label}`} style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
          <span
            className={[
              styles.stepPill,
              s.status === "current" ? styles.stepCurrent : "",
              s.status === "done" ? styles.stepDone : "",
            ]
              .filter(Boolean)
              .join(" ")}
          >
            <span>
              {s.order}. {s.label}
            </span>
          </span>
          {idx < steps.length - 1 && <span className={styles.stepArrow}>→</span>}
        </span>
      ))}
    </div>
  );
}

export { styles as controlPlaneStyles };
