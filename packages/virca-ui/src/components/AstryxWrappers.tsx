// SPDX-License-Identifier: AGPL-3.0-only

import { useId, useRef, useState, type AriaAttributes, type AriaRole, type PointerEvent, type ReactNode } from "react";
import { Button, type ButtonProps } from "@astryxdesign/core/Button";
import { TextInput, type TextInputProps } from "@astryxdesign/core/TextInput";
import { Dialog, DialogHeader, type DialogProps } from "@astryxdesign/core/Dialog";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { Tab, TabList, type TabListProps } from "@astryxdesign/core/TabList";
import { SegmentedControl, SegmentedControlItem, type SegmentedControlProps } from "@astryxdesign/core/SegmentedControl";
import styles from "./AstryxWrappers.module.css";

type Constrained = {
  className?: never;
  style?: never;
  xstyle?: never;
  testId?: string;
};

const variants = {
  primary: "primary",
  secondary: "secondary",
  ghost: "ghost",
  danger: "secondary",
  "danger-solid": "destructive",
  warn: "secondary",
} as const;

export type VircaButtonVariant = keyof typeof variants;
export type VircaButtonProps = Constrained & AriaAttributes & Pick<ButtonProps,
  | "size" | "type" | "onClick" | "clickAction" | "icon" | "endContent" | "tooltip"
  | "width" | "href" | "target" | "rel" | "name" | "value" | "form" | "id"
> & {
  variant?: VircaButtonVariant;
  title?: string;
  disabled?: boolean;
  loading?: boolean;
} & (
  | { label: string; children?: ReactNode; isIconOnly?: boolean }
  | { label?: string; children: string | number; isIconOnly?: false }
);

export function VircaButton({
  label, children, variant = "secondary", size = "md", disabled, loading, testId, ...props
}: VircaButtonProps) {
  const resolvedLabel = label ?? String(children);
  if (!resolvedLabel.trim()) throw new Error("VircaButton needs a non-empty label.");
  // Astryx uses aria-disabled. Preserve native form and tab-order semantics too.
  const buttonProps = { ...props, disabled };
  return (
    <Button {...buttonProps} label={resolvedLabel} size={size} variant={variants[variant]}
      isDisabled={disabled} isLoading={loading} data-testid={testId}
      className={styles.button} data-virca-variant={variant}>
      {children}
    </Button>
  );
}

export type VircaTextInputProps = Constrained & Pick<TextInputProps,
  | "label" | "isLabelHidden" | "value" | "onChange" | "type" | "placeholder"
  | "description" | "size" | "startIcon" | "status" | "hasClear" | "hasAutoFocus"
  | "htmlName" | "autoComplete" | "onEnter" | "onKeyDown" | "width" | "id"
> & {
  disabled?: boolean;
  readOnly?: boolean;
  required?: boolean;
  optional?: boolean;
  containerClassName?: never;
  controlClassName?: never;
  containerStyle?: never;
  controlStyle?: never;
  containerXstyle?: never;
  controlXstyle?: never;
};

export function VircaTextInput({
  disabled, readOnly, required, optional, testId, ...props
}: VircaTextInputProps) {
  return (
    <TextInput {...props} isDisabled={disabled} isReadOnly={readOnly}
      isRequired={required} isOptional={optional} data-testid={testId} />
  );
}

export type VircaDialogProps = Constrained & Pick<DialogProps,
  "width" | "maxHeight" | "purpose" | "variant" | "children"
> & {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: ReactNode;
  description?: ReactNode;
  footer?: ReactNode;
};

export function VircaDialog({
  open, onOpenChange, title, description, footer, width = 520, maxHeight,
  purpose = "info", variant = "standard", testId, children,
}: VircaDialogProps) {
  const descriptionId = useId();
  const titleId = useId();
  // Every popup can be resized by its corner handle: the size it is dragged to holds while it is open.
  const [size, setSize] = useState<{ w: number; h: number } | null>(null);
  const drag = useRef<{ x: number; y: number; w: number; h: number } | null>(null);
  const onHandleDown = (e: PointerEvent<HTMLSpanElement>) => {
    const box = e.currentTarget.closest("[role=dialog]")?.getBoundingClientRect();
    if (!box) return;
    e.preventDefault();
    e.currentTarget.setPointerCapture?.(e.pointerId);
    drag.current = { x: e.clientX, y: e.clientY, w: box.width, h: box.height };
  };
  const onHandleMove = (e: PointerEvent<HTMLSpanElement>) => {
    const d = drag.current;
    if (!d) return;
    // The dialog is centred: it grows on both sides, so twice the pointer's move keeps the corner under it.
    setSize({
      w: Math.max(320, Math.min(window.innerWidth - 16, d.w + 2 * (e.clientX - d.x))),
      h: Math.max(200, Math.min(window.innerHeight - 16, d.h + 2 * (e.clientY - d.y))),
    });
  };
  const onHandleUp = () => {
    drag.current = null;
  };
  // An explicit dialog role and name, so assistive technology (and tests) find it by its title.
  return (
    <Dialog isOpen={open} onOpenChange={onOpenChange} width={size ? `${size.w}px` : width}
      maxHeight={size ? `${size.h}px` : maxHeight}
      purpose={purpose} variant={variant} data-testid={testId} role="dialog" aria-modal="true"
      aria-labelledby={titleId}
      aria-describedby={description != null ? descriptionId : undefined}>
      <div className={styles.resizable} style={size ? { height: `${size.h}px` } : undefined}>
        <Layout
          header={<DialogHeader title={<span id={titleId}>{title}</span>} onOpenChange={onOpenChange}
            subtitle={description != null && <span id={descriptionId}>{description}</span>} />}
          footer={footer != null && <LayoutFooter>{footer}</LayoutFooter>}>
          <LayoutContent>{children}</LayoutContent>
        </Layout>
        <span className={styles.resizeHandle} role="separator" aria-orientation="horizontal"
          aria-label="Resize the dialog" title="Drag to resize"
          onPointerDown={onHandleDown} onPointerMove={onHandleMove} onPointerUp={onHandleUp}
          onPointerCancel={onHandleUp} />
      </div>
    </Dialog>
  );
}

export interface VircaTabItem {
  value: string;
  label: string;
  badge?: number | string;
  icon?: ReactNode;
  panelId?: string;
}

/** A tab in a `role="tablist"` strip: it must name the panel it controls. */
export interface VircaTabPanelItem extends VircaTabItem {
  panelId: string;
}

/** Keeps only the literal members of a string union (drops React's catch-all `string & {}`). */
type LiteralRole<T> = T extends unknown ? (string extends T ? never : T) : never;

/** Every ARIA role except "tablist", as literals, so "tablist" can never fall into this branch. */
export type VircaNonTablistRole = Exclude<LiteralRole<AriaRole>, "tablist">;
export type VircaTabsRole = "tablist" | VircaNonTablistRole;

type VircaTabsBaseProps = Constrained & Pick<TabListProps,
  "value" | "onChange" | "size" | "layout" | "hasDivider"
> & {
  ariaLabel?: string;
};

/**
 * `role="tablist"` asks for the WAI-ARIA tabs pattern, so every item must name its `panelId`. A
 * role that might be "tablist" (such as a `"navigation" | "tablist"` union) is refused too.
 */
export type VircaTabsProps =
  | (VircaTabsBaseProps & { role: "tablist"; items: readonly VircaTabPanelItem[] })
  | (VircaTabsBaseProps & { role?: VircaNonTablistRole; items: readonly VircaTabItem[] });

export function VircaTabs({ items, ariaLabel, testId, ...props }: VircaTabsProps) {
  return (
    <TabList {...props} aria-label={ariaLabel} data-testid={testId}>
      {items.map(({ value, label, icon, panelId, badge }) => (
        <Tab key={value} value={value} label={label} icon={icon} panelId={panelId}
          endContent={badge != null && <span className={styles.count}>{badge}</span>} />
      ))}
    </TabList>
  );
}

export interface VircaSegmentedItem {
  value: string;
  label: string;
  icon?: ReactNode;
  disabled?: boolean;
  isLabelHidden?: boolean;
}

export type VircaSegmentedProps = Constrained & Pick<SegmentedControlProps,
  "value" | "onChange" | "label" | "size" | "layout"
> & {
  items: readonly VircaSegmentedItem[];
  disabled?: boolean;
};

export function VircaSegmented({ items, disabled, testId, ...props }: VircaSegmentedProps) {
  return (
    <SegmentedControl {...props} isDisabled={disabled} data-testid={testId}>
      {items.map(({ value, label, icon, disabled, isLabelHidden }) => (
        <SegmentedControlItem key={value} value={value} label={label} icon={icon}
          isDisabled={disabled} isLabelHidden={isLabelHidden} />
      ))}
    </SegmentedControl>
  );
}
