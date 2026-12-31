// SPDX-License-Identifier: AGPL-3.0-only

import { defaultHighlightStyle, HighlightStyle } from "@codemirror/language";
import { color, oneDarkHighlightStyle } from "@codemirror/theme-one-dark";

/** The code editors' token colors, shared with read-only code (Help) so both look the same. */
export const lightHighlight = defaultHighlightStyle;

// Keep One Dark's token precedence and font styles. These three colors need
// extra contrast on the editor's active line as well as on its base surface.
export const darkMuted = "#a1aaba";
export const darkHighlight = HighlightStyle.define(oneDarkHighlightStyle.specs.map((spec) => {
  if (spec.color === color.stone) return { ...spec, color: darkMuted };
  if (spec.color === color.coral) return { ...spec, color: "#f68b95" };
  if (spec.color === color.violet) return { ...spec, color: "#d48be8" };
  return spec;
}));

/** One Dark's surface and text, for dark read-only code. */
export const darkCode = { background: color.background, text: color.ivory } as const;
