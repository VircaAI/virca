# Getting started

## 1. Get the packages

Download the release packages, or build them. v0.2.0 publishes packages for Linux amd64, Linux arm64 and macOS arm64; the macOS ones are not notarized yet, so verify and allow them as the [macOS guide](../packaging/macos/INSTALL.md#v020-is-not-notarized-verify-first-then-allow) shows. Windows x64 has no v0.2.0 package: build it from source.

```sh
npm --prefix web ci && npm --prefix web run build           # Node.js 22: the Web UI vserv embeds
cargo build --release --locked                              # Rust 1.99.1 (rust-toolchain.toml) and protoc
packaging/macos/package.sh                                  # darwin-arm64 tar.gz
packaging/linux/build.sh && packaging/linux/package.sh      # linux amd64/arm64 (Docker), glibc 2.17+
packaging/windows/build.sh && packaging/windows/package.sh  # windows amd64 zip (Docker)
# output: target/packages/ (archives, <stem>.spdx.json SBOMs, SHA256SUMS)
```

A release `cargo build` needs the Web UI bundle (`web/dist`) and stops without it; `VSERV_ALLOW_PLACEHOLDER_WEB=1` builds a `vserv` that serves a "Web UI not built" page instead. The packaging scripts refuse a `vserv` whose embedded UI does not match the current `web/` and `packages/virca-ui` sources (`vserv version` prints `web-ui: embedded` and its `web-ui-stamp`).

Each package unpacks to a directory (`vserv/` or `vgent/`) that is the program's home.

## 2. Start VIRCA Action Server (VSERV)

On the server machine, with the verified release files in their own directory (here `~/virca-download`; use the file for your platform: `linux-amd64`, `linux-arm64` or `darwin-arm64`):

```sh
mkdir -p ~/virca && mkdir ~/virca/vserv && cd ~/virca &&
  tar xzf ~/virca-download/virca-vserv-0.2.0-linux-amd64.tar.gz    # fills the new ./vserv
vserv/bin/virca.sh setup      # optional: ports, folders, start at boot, first admin
vserv/bin/virca.sh start
curl -s http://127.0.0.1:7801/api/health
```

`mkdir` without `-p` makes the program's own directory and fails when it already exists, which stops the line before anything is unpacked: a fresh install never lands on an existing one (to upgrade, follow the Upgrade section of your platform guide).

`bin/virca.sh start` also starts VPILOT (`bin/vpilot`, on `127.0.0.1:7802`), which runs the AI work. VSERV registers it as `local` under Settings → VPILOT instances. To use AI, add a model key in the VPILOT console (`/pilot/`, linked from the Web UI).

`setup` asks its questions in the terminal, and Enter keeps the value shown. Skip it to run with the defaults; you can run it later.

Open `http://127.0.0.1:7801` and create the first admin with the one-time setup code. VSERV prints it only on its console when it starts with no account yet, never in its program log: `grep 'Setup code' vserv/logs/vserv.out` (the last line is the current one; `bin/virca.sh start` creates this file readable only by you), or the journal when systemd runs VSERV (`sudo journalctl -u vserv`, or `journalctl --user -u vserv`). `setup` can also create the admin, without a code. For remote access, put VSERV behind an HTTPS reverse proxy and set `http.secure_cookie=true` in `vserv/conf/vserv.conf`.

Nothing else is created at first start. Admin → Users then shows **Starter accounts**: the people `superman` (supervisor) and `operman` (operator), and the MCP tokens `ai_superman` (ai-supervisor, listed on the AI approver page with its switch off), `ai_operman` (ai-operator) and `ai_setman` (ai-setup). Untick any you do not want, give the people a password ("Use the same password for both" is there), and Create: the approver chain becomes operman → superman → admin, the token values are shown once to copy, and an account that already exists is skipped (`POST /api/starter-accounts`, admin only, audited as `starter.accounts`). Users, Roles and permissions and Approvals setup (with Approval lines and Approver chain under it) are in the sidebar under Admin.

## 3. Start VIRCA Action Agent (VGENT) on each host

```sh
mkdir -p ~/virca && mkdir ~/virca/vgent && cd ~/virca &&
  tar xzf ~/virca-download/virca-vgent-0.2.0-linux-amd64.tar.gz    # fills the new ./vgent
vgent/bin/virca.sh start --vserv SERVER:7800    # SERVER: the VSERV host's address
vgent/bin/virca.sh status
```

On the server itself VGENT goes next to VSERV, in its own new `~/virca/vgent`; the same line works there.

On Windows: `Expand-Archive` to `C:\virca`, `Unblock-File`, then
`powershell -ExecutionPolicy Bypass -File C:\virca\vgent\bin\virca.ps1 start -Vserv SERVER:7800`, with SERVER the VSERV host's address.

Hosts are accepted automatically by default (`vgent.auto.register=true` in `vserv/conf/vserv.conf`). Set it to `false` and restart VSERV to accept each new host by hand on the Hosts page.

Each VGENT trusts the TLS certificate it sees on its first connection and pins it. To rule out a wrong server on that first connection, compare the `TLS sha256` line VSERV prints at start with `server.tls.fingerprint` in `vgent/vgent.conf`, or set that value before the first start. The platform guides cover this and the firewall for port 7800.

## 4. Let your AI tool finish the setup

1. In the Web UI, open **Help → Getting started** and click **Create setup token**. This creates an `ai-setup` token for you.
2. Add it to your AI tool with the command shown (for Claude Code, `claude mcp add …`).
3. Type `/mcp__virca__setup`. The AI reads the checklist and walks you through hosts, groups, library functions, approvers, role levels per group, notifications and daily tokens. You approve deploys and confirm proposals in the Web UI.

![Help → Getting started with the setup token button](images/help.png)

## 5. Run as a service

`bin/virca.sh start` runs the program in the background as the current user, without root. It does not start the program again after a reboot or a crash. For that, hand the program to the service manager.

**VSERV**: run `vserv/bin/virca.sh setup` and choose how it runs. `setup` registers VSERV for you, and `start`, `stop`, `restart` and `status` then go through the service manager.

| Run mode | Platform | What it does |
|---|---|---|
| `nohup` | all | Background process. The default; not started at boot |
| `launchd` | macOS | Starts at login, restarts after a crash |
| `systemd-user` | Linux | Your user's systemd, no sudo. Restarts after a crash. Starts at boot once lingering is on; `setup` prints the one `loginctl enable-linger` command |
| `systemd` | Linux | A system unit, sudo once. Starts at boot, restarts after a crash |
| `task` | Windows | A scheduled task at logon |

For a scripted install, `--yes` takes the shown values for everything you do not give. On a new install it also creates the first admin, so either leave that to the Web UI or give the password in a file (its first line; never on the command line):

```sh
vserv/bin/virca.sh setup --yes --run-mode systemd-user --no-admin       # first admin later, in the Web UI with the setup code
vserv/bin/virca.sh setup --yes --run-mode systemd-user --admin admin --admin-password-file ./admin.pw
```

`bin/vserv setup --help` lists every option.

**VGENT**: `setup` is for VSERV. Register VGENT with the unit, plist or task in the platform guide, which also covers VSERV by hand:

- [macOS (launchd)](../packaging/macos/INSTALL.md)
- [Linux (systemd)](../packaging/linux/INSTALL.md)
- [Windows (scheduled task)](../packaging/windows/INSTALL.md)

## Ports and files

| | Default |
|---|---|
| VGENT → VSERV gRPC | `0.0.0.0:7800`: TLS, and plaintext for VGENTs set to `server.tls=false`; allow it in the firewall only from your hosts |
| Web UI, REST, MCP | `127.0.0.1:7801`, plain HTTP: put an HTTPS proxy in front for remote access |
| VPILOT (pilot API and console) | `127.0.0.1:7802`, TLS with a pinned certificate and a shared secret; only VSERV connects to it |
| Server settings | `vserv/conf/vserv.conf` (created on first run) |
| Host settings | `vgent/vgent.conf` (created on first run) |
| Server data and keys | `vserv/data/`, `vserv/keys/` (back up together) |

Account recovery without the Web UI: `vserv/bin/vserv admin reset-password <user>`.
