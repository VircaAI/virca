// SPDX-License-Identifier: AGPL-3.0-only

export function uniqueTags(tags: string[]) {
  return [...new Set(tags.map((tag) => tag.trim()).filter(Boolean))];
}
