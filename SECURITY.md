# Security policy

## Supported versions

| Version | Security fixes |
|---|---|
| Latest release | yes |
| Older releases | no |

Security fixes go into the latest release series. Upgrade to the latest release before you report, if you can.

## Reporting a vulnerability

Report privately. Do not open a public issue, pull request or discussion for a vulnerability.

- **GitHub private vulnerability reporting** (preferred): on [`VircaAI/virca`](https://github.com/VircaAI/virca), open **Security → Report a vulnerability**.
- **Email**: [ask@virca.ai](mailto:ask@virca.ai), with `SECURITY` in the subject. Use it if you cannot use GitHub, or if a private report gets no acknowledgement in time.

Include:

- the VIRCA version (`vserv version`, `vgent version`), operating system and architecture;
- the smallest steps or configuration that reproduce the problem, and what you expected instead;
- the impact as you understand it: who can exploit it, from where, and what they gain;
- logs that show it, with secrets removed.

Never paste live secrets: VIRCA tokens (`vmcp_`, `vask_`, `vsrc_`, `vevt_`), the first-admin setup code, passwords, session cookies, API keys, or files from `keys/`. Replace them with `<redacted>`. If a secret has already leaked, revoke or rotate it first, then tell us which kind it was.

## What happens next

| Step | Target |
|---|---|
| Acknowledgement | within 72 hours (a named backup covers holidays) |
| Initial triage: confirmed or not, severity, next steps | within 7 days |
| Coordinated disclosure | 90 days after the report by default |

All three are measured from when your report reaches us, on one clock. We keep you informed while we work on a fix. We may agree on a shorter embargo once a fixed release is out, or a longer one when a fix needs more time and you agree. If a vulnerability is being exploited in the wild, we may publish an advisory and a fix sooner.

- **Fixes.** We develop the fix in a private temporary fork attached to a GitHub Security Advisory. Pull requests in such a fork run no status checks and branch protection is not enforced on them, so a maintainer other than the fix's author runs the full checks on the exact patch commit in an isolated private environment and keeps the evidence before the fix is merged. If you send a patch, we merge it only after you confirm in writing that you have the right to contribute it. Right after the merge we run the checks on `main` again, then publish the release.
- **Advisory and CVE.** We publish a GitHub Security Advisory with the fixed release and request a CVE through GitHub for every vulnerability that affects a released version. We credit you in the advisory unless you ask us not to.
