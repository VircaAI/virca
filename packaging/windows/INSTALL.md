# Installing VIRCA on Windows

This guide covers how to start VIRCA with `bin\virca.ps1`, where every file goes, and how to have a scheduled task start it at boot if you want that.

## Packages

| Package | Program | What it is |
|---|---|---|
| `virca-vserv-<ver>-windows-amd64.zip` | `vserv.exe`, `vpilot.exe` | VIRCA server: Web UI, API, MCP, database; VPILOT, in the same folder |
| `virca-vgent-<ver>-windows-amd64.zip` | `vgent.exe` | VGENT: runs approved functions on the host it is installed on |

Packages are for 64-bit x86 Windows (Windows 10 / Server 2016 and later). Windows on ARM is not packaged yet.

Install the server once. Install VGENT on every host you want VIRCA to work on. A common layout is a Linux server with VGENT on each Windows host; the server also runs on Windows.

## Build from source

Prebuilt Windows x64 binaries are not published yet. Build the packages from a checkout of the release tag on Linux or macOS with Docker, Rust (`rust-toolchain.toml`, used on the host by `package.sh` to generate notices and SBOMs), Node.js 22 (22.12 or later, 24, or 26+) and `zip`:

```sh
npm --prefix web ci && npm --prefix web run build    # the Web UI vserv embeds
cargo fetch --locked                                 # crate sources for notices and SBOMs
packaging/windows/build.sh && packaging/windows/package.sh
# output in target/packages/: virca-vserv-<ver>-windows-amd64.zip,
# virca-vgent-<ver>-windows-amd64.zip, matching <stem>.spdx.json SBOMs, and SHA256SUMS
```

On Windows itself, with Rust (`rust-toolchain.toml`), `protoc` and Node.js 22 (22.12 or later, 24, or 26+), build the Web UI bundle first and then build the binaries:

```powershell
npm --prefix web ci
npm --prefix web run build
cargo build --release --locked -p vserv -p vgent -p vpilot
```

This produces `target\release\vserv.exe`, `target\release\vgent.exe` and `target\release\vpilot.exe` (set `VSERV_ALLOW_PLACEHOLDER_WEB=1` only if you intentionally skip the Web UI). Put each binary in `bin\` next to `packaging\windows\virca.ps1`, in the layout under Files below. Each `.zip` from `package.sh` includes the license files and `doc\THIRD_PARTY_NOTICES`; the matching `.spdx.json` SBOM is written next to the `.zip` in `target/packages/`.

## Quick start

Unpack each package where you want it to live. The archive creates a folder named after the program (`vserv\` or `vgent\`), and that folder **is** the program's home: program, settings, data and logs all stay in it. Nothing is written elsewhere.

In PowerShell (no administrator needed):

```powershell
$Version = "X.Y.Z"   # the version of the packages you built
New-Item -ItemType Directory -Force C:\virca | Out-Null
Expand-Archive -LiteralPath "virca-vserv-$Version-windows-amd64.zip" -DestinationPath C:\virca      # creates C:\virca\vserv
Get-ChildItem -Recurse C:\virca\vserv | Unblock-File               # files from the internet are blocked
powershell -ExecutionPolicy Bypass -File C:\virca\vserv\bin\virca.ps1 setup   # optional: ports, folders, start at logon, first admin; offers to start
powershell -ExecutionPolicy Bypass -File C:\virca\vserv\bin\virca.ps1 start

Expand-Archive -LiteralPath "virca-vgent-$Version-windows-amd64.zip" -DestinationPath C:\virca      # creates C:\virca\vgent
Get-ChildItem -Recurse C:\virca\vgent | Unblock-File
```

Then start VGENT with the one line that matches where VSERV runs:

```powershell
powershell -ExecutionPolicy Bypass -File C:\virca\vgent\bin\virca.ps1 start                         # VSERV on this machine
```

```powershell
powershell -ExecutionPolicy Bypass -File C:\virca\vgent\bin\virca.ps1 start -Vserv 10.0.0.5:7800    # VSERV elsewhere: its address
```

Then open http://127.0.0.1:7801 on the server and create the first admin with the one-time setup code VSERV prints on its console at start (`Select-String "Setup code" C:\virca\vserv\logs\vserv.out`; `start` rewrites this file, and the code is never written to the program log); the host shows up under **Hosts**. A new VGENT is accepted as soon as it connects (`vgent.auto.register=true`, the default).

## bin\virca.ps1

```
bin\virca.ps1 start [-Vserv ADDR] [-Conf FILE]   start in the background (hidden window)
                                      -Conf: another config file, remembered for later starts
bin\virca.ps1 stop                    stop
bin\virca.ps1 restart [-Vserv ADDR] [-Conf FILE]
bin\virca.ps1 status                  running or not, PID, log files
bin\virca.ps1 start|stop|restart|status vserv|vpilot   only that program (vserv package; default: both)
bin\virca.ps1 setup [-Conf FILE] [options]   set up VSERV: ports, folders, how it runs, first admin
```

`setup` asks in a terminal (Enter keeps the value shown) and saves only what changed, after a backup (`conf/vserv.conf.bak.<time>`). Every question has an option for scripted installs; `--yes` takes the shown values, and `bin\\vserv.exe setup --help` lists the options. The run mode (`run.mode`) is `nohup` (default) or `task` (a scheduled task at logon); `start`, `stop`, `restart` and `status` then go through it.

Use `powershell -ExecutionPolicy Bypass -File ...` as above unless your policy allows local scripts.

- The program runs as **you**. Functions run with your rights. No administrator, no service, no registry, no firewall rules.
- It keeps running after the PowerShell window is closed, until you sign out.
- The PID is kept in `var\<prog>.pid`; `start` does nothing if that program is already running.
- `-Vserv` is for VGENT. The address is saved to `vgent.conf`, so it is needed only on the first start or to change the server.
- What the program prints before its own log starts goes to `logs\<prog>.out` and `logs\<prog>.err`.

It does **not** start VIRCA after a reboot or sign-out, or again after a crash. For that, use a scheduled task (below).

## Files

```
C:\virca\vserv\               home (where you unpacked it)
  bin\vserv.exe, bin\vpilot.exe, bin\virca.ps1   vpilot: VPILOT, runs AI work (started and stopped with vserv)
  conf\vpilot.conf            VPILOT settings, created on first start (pilot API address, secret)
  pilot-data\pilot.db         VPILOT's own SQLite database (AI settings and keys, usage, traces), apart from data\
  README.txt
  doc\                        INSTALL.md, LICENSE, COMMERCIAL.md, NOTICE, LICENSES\, VERSION
  conf\vserv.conf             created with defaults on first start (main settings, with comments)
  data\main.db               SQLite database: accounts, hosts, books, history
  keys\                       server signing and encryption keys - back up with data\
  logs\                       vserv.log.<date>, vserv.out, vserv.err
  run\vserv.pid
C:\virca\vgent\
  bin\vgent.exe, bin\virca.ps1
  README.txt
  doc\
  vgent.conf                  created on first start
  lib\                        deployed function files
  logs\
  run\vgent.pid
```

The package contains only `bin\` and `doc\`. Everything else is written by the program, so unpacking a new package over the folder never touches settings or data.

To back up the server, stop it and copy `data\`, `pilot-data\`, `keys\` and `conf\vpilot.conf` together. The database is useless without the keys. `conf\vpilot.conf` holds VPILOT's shared secret: if it is missing, VPILOT makes a new one while VSERV keeps the old one, so set the new secret on the local instance under **Settings → VPILOT instances**.

## Ports

| Port | Bound to (default) | Used by | Setting in `conf\vserv.conf` |
|---|---|---|---|
| 7801 | `127.0.0.1` | Web UI, REST API, MCP (`/mcp`) | `http.host`, `http.port` |
| 7800 | `0.0.0.0` | VGENTs connect here (gRPC over TLS) | `server.host`, `server.port` |
| 7802 | `127.0.0.1` | VPILOT pilot API and console: VSERV sends AI work (gRPC) and forwards the VPILOT console at `/pilot/` (HTTPS), both TLS with a shared secret | `listen` in `conf\vpilot.conf` |

- The Web UI is reachable from this machine only. To open it to others, put a TLS reverse proxy in front of `127.0.0.1:7801` and set `http.secure_cookie=true` so the login cookie is marked Secure. vserv does not serve TLS itself.
- The VGENT link (7800) is TLS by default; a VGENT set to `server.tls=false` uses plaintext on the same port (vserv logs each such connection). vserv makes its own certificate and each VGENT pins its fingerprint on first contact (`server.tls.fingerprint`). Run requests and function files are also signed with vserv's key (`server.sign.key`).
- Port 7800 listens on all interfaces so VGENTs on other machines can connect. vserv accepts plaintext on it from any VGENT set to `server.tls=false`, so allow it in Windows Firewall only from your VGENT hosts or their subnet (administrator):
  `New-NetFirewallRule -DisplayName "VIRCA vserv 7800" -Direction Inbound -Protocol TCP -LocalPort 7800 -RemoteAddress 10.0.0.0/24 -Action Allow`
  Keep `server.tls=false` to loopback or a private network. If every VGENT is on this server, set `server.host=127.0.0.1`.

### Hardening the VGENT link

- **Check the certificate out of band.** The first connection trusts the certificate that answers (trust on first use). vserv prints the fingerprint on its console at start (`TLS sha256`, in `logs\vserv.out`). Put it in each host's `vgent.conf` as `server.tls.fingerprint=<fingerprint>` before the first start, or compare it with the value VGENT pinned there.
- **Accept hosts by hand.** Set `vgent.auto.register=false` in `conf\vserv.conf` and restart vserv. A new VGENT then waits in **Hosts** until someone with `host.accept` accepts it in the Web UI; AI tokens cannot accept hosts.

### Serving the Web UI under a path

The Web UI uses relative URLs, so the same vserv works at the root of a host or under a path such as `https://ops.example.com/virca/`. An nginx example:

```nginx
location = /virca { return 301 /virca/; }
location /virca/ {
    proxy_pass http://127.0.0.1:7801/;          # the trailing slash strips /virca
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_cookie_path / /virca/;                # keep the login cookie to this path
    client_max_body_size 10m;
}
```

- The trailing slash in `/virca/` is required: the UI resolves `api/`, `legal/` and its assets against the page URL, and `https://host/virca` without it resolves them against `/`. The `location = /virca` line redirects people who leave it off.
- `proxy_pass` must also end in `/`, so vserv receives `/api/...`, not `/virca/api/...`.
- Set "VIRCA address" in Settings → Chat (Slack) to `https://ops.example.com/virca` so links in Slack and notifications include the path. MCP clients use `https://ops.example.com/virca/mcp`, and webhooks use `https://ops.example.com/virca/api/hook/...`; the Web UI shows these URLs with the path already in them.

## Functions on Windows

VGENT runs a function's command with **PowerShell** (`powershell -NoProfile -NonInteractive -Command ...`). The VIRCA library has `windows.yaml` variants for the OS functions (system, process, services, scheduled tasks, environment, certificates); `match_library` and `install_library` pick them for a Windows host. Keep Windows hosts in their own action group: a group holds one OS.

## Configuration

`conf\vserv.conf` and `vgent.conf` are the same as on other systems; see [Getting started](https://virca.ai/docs/getting-started/) for the Linux and macOS configuration reference. Edit the file, then `bin\virca.ps1 restart`.

## Upgrade

Windows cannot replace a running `.exe`, so stop first:

```powershell
$Version = "X.Y.Z"   # the new version
C:\virca\vserv\bin\virca.ps1 stop
Expand-Archive -Force -LiteralPath "virca-vserv-$Version-windows-amd64.zip" -DestinationPath C:\virca
Get-ChildItem -Recurse C:\virca\vserv | Unblock-File
C:\virca\vserv\bin\virca.ps1 start
```

Config, data and keys stay.

## Uninstall

```powershell
C:\virca\vserv\bin\virca.ps1 stop
Remove-Item -Recurse -Force C:\virca\vserv     # deletes accounts, history and keys; cannot be undone
```

If you registered a scheduled task, remove it first (below).

## Start at boot with a scheduled task

`bin\virca.ps1` keeps things simple; a scheduled task adds start at boot (with nobody signed in) and restart after a crash. vserv and vgent are console programs and do not speak the Windows service protocol, so a scheduled task is the built-in way (or NSSM / WinSW if you prefer a real service). Use one or the other for a program, not both: `bin\virca.ps1 stop` first.

In an elevated PowerShell:

```powershell
$h = "C:\virca\vserv"
$action = New-ScheduledTaskAction -Execute "$h\bin\vserv.exe" -WorkingDirectory $h
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 9999 `
  -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -StartWhenAvailable `
  -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName "VIRCA vserv" -Action $action -Trigger $trigger -Principal $principal -Settings $settings
Start-ScheduledTask -TaskName "VIRCA vserv"
```

```powershell
Stop-ScheduledTask -TaskName "VIRCA vserv"                          # stop (then end vserv.exe if still running)
Unregister-ScheduledTask -TaskName "VIRCA vserv" -Confirm:$false    # remove
```

- For VGENT use `vgent.exe` and the task name `VIRCA vgent`. Start it once with `bin\virca.ps1 start -Vserv ADDR` first (or add `-Argument "-s ADDR"` to the action) so the address is in `vgent.conf`.
- `SYSTEM` gives functions full rights; keep their severity honest. To run as another account, use `-UserId <account> -LogonType Password` (or change it in Task Scheduler); the account needs write access to the folder.
- `bin\virca.ps1 status` does not see a program the task started (no PID file); use Task Scheduler or `Get-Process vserv`.

## Command line

```powershell
C:\virca\vserv\bin\vserv.exe                       # foreground
C:\virca\vgent\bin\vgent.exe -s 127.0.0.1:7800
C:\virca\vserv\bin\vserv.exe admin reset-password admin
```

A program in a `bin\` folder uses the folder above it as its home (or `VSERV_HOME` / `VGENT_HOME` when set). Do not run a foreground copy while the background one is running with the same home and ports.

## Troubleshooting

| Symptom | Check |
|---|---|
| `virca.ps1 cannot be loaded ... running scripts is disabled` | Use `powershell -ExecutionPolicy Bypass -File ...` and `Unblock-File` as above |
| Web UI does not open | `bin\virca.ps1 status`; `logs\vserv.err`, `logs\vserv.out` and the newest program log |
| `start` says it did not start | It prints the last lines of `logs\<prog>.err` / `.out`; often a port in use or a bad `conf\vserv.conf` |
| "address already in use" | Another vserv holds 7800/7801: `Get-NetTCPConnection -LocalPort 7801 -State Listen` |
| VIRCA is gone after a reboot or sign-out | Expected with `bin\virca.ps1`; start it again or use a scheduled task |
| Host does not appear | `vgent\logs`; `server.address` in `vgent.conf`; port 7800 allowed on the server's firewall |
| Host cannot connect after the server was reinstalled ("not the pinned one") or refuses runs ("signing key differs") | Remove `server.tls.fingerprint` and `server.sign.key` from `vgent.conf` and restart vgent |
| Upgrade fails with "file in use" | Stop first: `bin\virca.ps1 stop` |
