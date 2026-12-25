// SPDX-License-Identifier: AGPL-3.0-only

/** The signed-in person's permissions, for small shared pieces that have no `me` prop. */
let permissions: readonly string[] = [];

export function setSessionPermissions(p: readonly string[]): void {
  permissions = p;
}

export function sessionHas(p: string): boolean {
  return permissions.includes(p);
}
