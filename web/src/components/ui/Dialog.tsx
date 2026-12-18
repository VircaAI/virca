// SPDX-License-Identifier: AGPL-3.0-only

import { VircaDialog } from "@virca/ui/components";
import type { ReactNode } from "react";
import { Button } from "./Button";

export interface DialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description?: string;
  children: ReactNode;
  footer?: ReactNode;
  maxWidth?: string;
  busy?: boolean;
}

export function Dialog({
  open,
  onOpenChange,
  title,
  description,
  children,
  footer,
  maxWidth = "max-w-lg",
  busy = false,
}: DialogProps) {
  if (!open) return null;
  const widths: Record<string, string> = {
    "max-w-sm": "24rem", "max-w-md": "28rem", "max-w-lg": "32rem",
    "max-w-xl": "36rem", "max-w-2xl": "42rem", "max-w-3xl": "48rem",
  };
  return (
    <VircaDialog open={open} title={title} description={description}
      onOpenChange={(next) => { if (!busy) onOpenChange(next); }}
      width={`min(92vw, ${widths[maxWidth] ?? maxWidth})`} maxHeight="85vh"
      footer={footer && <div className="flex w-full justify-end gap-2">{footer}</div>}>
      {children}
    </VircaDialog>
  );
}

export function ConfirmDialog({
  open,
  onOpenChange,
  title,
  description,
  confirmLabel = "Confirm",
  confirmVariant = "danger",
  busy = false,
  onConfirm,
  children,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description?: string;
  confirmLabel?: string;
  confirmVariant?: "primary" | "danger";
  busy?: boolean;
  onConfirm: () => void | Promise<void>;
  children?: ReactNode;
}) {
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      busy={busy}
      title={title}
      description={description}
      footer={
        <>
          <Button variant="secondary" onClick={() => onOpenChange(false)} disabled={busy}>
            Cancel
          </Button>
          <Button variant={confirmVariant} onClick={() => void onConfirm()} disabled={busy}>
            {busy ? "Working..." : confirmLabel}
          </Button>
        </>
      }
    >
      {children}
    </Dialog>
  );
}
