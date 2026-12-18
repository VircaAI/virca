// SPDX-License-Identifier: AGPL-3.0-only

declare module "*.module.css" {
  const classes: Readonly<Record<string, string>>;
  export default classes;
}
