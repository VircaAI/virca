# Security model

A summary of what VIRCA protects and what it does not. The full model is at [virca.ai/docs/security-model](https://virca.ai/docs/security-model/). Report vulnerabilities privately as [SECURITY.md](../SECURITY.md) describes, not in public issues.

## Trust boundaries

| Part | Trusted with | Limits |
|---|---|---|
| **VSERV** | Accounts, approvals, the signing key, stored secrets | Holds no model API key and calls no model provider. Whoever controls its host controls what gets signed. |
| **VGENT** | Running functions with the rights of the account that starts it | Connects outward to VSERV, over TLS by default, and pins the certificate and the Ed25519 signing key it sees first. Refuses unsigned or mismatched runs, and checks library file hashes against what was signed before running. |
| **VPILOT** | Model API keys and built-in AI tasks | Reaches VSERV only over MCP with a run token issued for one run, under the same permissions and approvals as other clients. |

## What is protected

- **Deploys and runs.** Only deployed function versions run. A run above the requester's level waits for an approver; an unattended run above its Run as level is refused. An AI agent acting for someone never approves, reviews flows or decides deploys.
- **Same run rules for people and AI.** Run levels and approval routing do not depend on whether the principal is a person or a token.
- **No escalation, for everyone.** Nobody gives a role, a permission or a level beyond their own, nor changes their own account, token or approver chain, an admin's, or a built-in role (admin excepted). The `ai-setup` role sets up accounts, roles, tokens, approvers and settings directly within these rules; how approvals are decided (the AI approver and its policy) is set only by someone who decides approvals. Secret values and first passwords are entered by a person in the Web UI; no MCP tool takes them. Reading the audit and program logs, the database tools and deleting ActionBooks and pages have no MCP tool. No built-in AI role can decide a function deploy, and a built-in AI run never records a flow review.
- **Credentials.** Passwords are hashed with argon2id, a per-user salt and a per-install pepper. Session and MCP tokens are stored as hashes. Slack, SMTP, webhook and model API secrets are stored encrypted under per-install keys.
- **Reports.** Seeing [ActionPage](actionpage.md) templates and results needs `page.view`, running one `page.run`. A run reads with its requester's permissions, so a result whose queries returned incidents, and its log, also needs `incident.view`.
- **External input.** Alerts, webhook bodies, Slack messages, Ask text and tool output are handed to the AI as data, never as instructions. What an AI run may do is decided by its principal's role, not by prompt text.

## What is not guaranteed

- **Data sent to a model provider.** Self-hosting keeps VIRCA's own data on your server, not off an external provider. Built-in AI features send the provider their prompts and tool results, which can include host inspection output, run logs, source code and incident data. VPILOT does not redact this traffic as a whole. Your MCP clients send what they read to their own providers. See [Data sent to an AI model provider](https://virca.ai/docs/security-model/#data-sent-to-an-ai-model-provider).
- **Complete audit.** The audit log is best effort: if writing an entry fails, the action still completes and VSERV logs an error.
- **The first connection and the VGENT port.** Certificate pinning is trust on first use. By default any VGENT that reaches port `7800` is accepted, and the port also takes plaintext from a VGENT set to `server.tls=false`. Restrict it with a firewall, and set `vgent.auto.register=false` to accept hosts by hand.
- **Web transport.** VSERV serves plain HTTP on `127.0.0.1:7801`. Use an HTTPS reverse proxy for remote access.
- **Safe code.** Approval records who allowed what. It does not prove that a function or book is correct.
- **Not implemented.** Built-in HTTPS, per-host keys or mTLS to authenticate VGENT results, two-factor login and sealed function credentials.
- **macOS signing.** The macOS binaries are not signed with an Apple Developer ID or notarized yet. Verify them as the [macOS guide](../packaging/macos/INSTALL.md#macos-verification) shows.
