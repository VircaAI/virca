// SPDX-License-Identifier: AGPL-3.0-only

import { useId, type AriaAttributes, type AriaRole, type ReactNode } from "react";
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
  // An explicit dialog role and name, so assistive technology (and tests) find it by its title.
  return (
    <Dialog isOpen={open} onOpenChange={onOpenChange} width={width} maxHeight={maxHeight}
      purpose={purpose} variant={variant} data-testid={testId} role="dialog" aria-modal="true"
      aria-labelledby={titleId}
      aria-describedby={description != null ? descriptionId : undefined}>
      <Layout
        header={<DialogHeader title={<span id={titleId}>{title}</span>} onOpenChange={onOpenChange}
          subtitle={description != null && <span id={descriptionId}>{description}</span>} />}
        footer={footer != null && <LayoutFooter>{footer}</LayoutFooter>}>
        <LayoutContent>{children}</LayoutContent>
      </Layout>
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
