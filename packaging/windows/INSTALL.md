# Installing VIRCA on Windows

This guide covers how to start VIRCA with `bin\virca.ps1`, where every file goes, and how to have a scheduled task start it at boot if you want that.

## Packages

| Package | Program | What it is |
|---|---|---|
| `virca-vserv-<ver>-windows-amd64.zip` | `vserv.exe` | VIRCA server: Web UI, API, MCP, database |
| `virca-vgent-<ver>-windows-amd64.zip` | `vgent.exe` | VGENT: runs approved functions on the host it is installed on |

Packages are for 64-bit x86 Windows (Windows 10 / Server 2016 and later). Windows on ARM is not packaged yet.

Install the server once. Install VGENT on every host you want VIRCA to work on. A common layout is a Linux server with VGENT on each Windows host; the server also runs on Windows.

## Quick start

Unpack each package where you want it to live. The archive creates a folder named after the program (`vserv\` or `vgent\`), and that folder **is** the program's home: program, settings, data and logs all stay in it. Nothing is written elsewhere.

In PowerShell (no administrator needed):

```powershell
New-Item -ItemType Directory -Force C:\virca | Out-Null
Expand-Archive virca-vserv-0.1.0-windows-amd64.zip C:\virca      # creates C:\virca\vserv
Get-ChildItem -Recurse C:\virca\vserv | Unblock-File               # files from the internet are blocked
powershell -ExecutionPolicy Bypass -File C:\virca\vserv\bin\virca.ps1 setup   # optional: ports, folders, start at logon, first admin; offers to start
powershell -ExecutionPolicy Bypass -File C:\virca\vserv\bin\virca.ps1 start

Expand-Archive virca-vgent-0.1.0-windows-amd64.zip C:\virca      # creates C:\virca\vgent
Get-ChildItem -Recurse C:\virca\vgent | Unblock-File
powershell -ExecutionPolicy Bypass -File C:\virca\vgent\bin\virca.ps1 start                         # server on this machine
powershell -ExecutionPolicy Bypass -File C:\virca\vgent\bin\virca.ps1 start -Vserv 10.0.0.5:7800    # server elsewhere
```

Then open http://127.0.0.1:7801 on the server and create the first admin with the one-time setup code VSERV prints on its console at start (`Select-String "Setup code" C:\virca\vserv\logs\vserv.out`; `start` rewrites this file, and the code is never written to the program log); the host shows up under **Hosts**. A new VGENT is accepted as soon as it connects (`vgent.auto.register=true`, the default).

## bin\virca.ps1

```
bin\virca.ps1 start [-Vserv ADDR] [-Conf FILE]   start in the background (hidden window)
                                      -Conf: another config file, remembered for later starts
bin\virca.ps1 stop                    stop
bin\virca.ps1 restart [-Vserv ADDR] [-Conf FILE]
bin\virca.ps1 status                  running or not, PID, log files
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
  bin\vserv.exe, bin\virca.ps1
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

To back up the server, stop it and copy `data\` and `keys\` together. The database is useless without the keys.

## Ports

| Port | Bound to (default) | Used by | Setting in `conf\vserv.conf` |
|---|---|---|---|
| 7801 | `127.0.0.1` | Web UI, REST API, MCP (`/mcp`) | `http.host`, `http.port` |
| 7800 | `0.0.0.0` | VGENTs connect here (gRPC over TLS) | `server.host`, `server.port` |

- VGENTs on other machines need port 7800 open on the server (administrator):
  `New-NetFirewallRule -DisplayName "VIRCA vserv 7800" -Direction Inbound -Protocol TCP -LocalPort 7800 -Action Allow`
- The Web UI is reachable from this machine only. To open it to others, put a TLS reverse proxy in front of `127.0.0.1:7801` and set `http.secure_cookie=true` so the login cookie is marked Secure. vserv does not serve TLS itself.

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

`conf\vserv.conf` and `vgent.conf` are the same as on other systems; see the Linux or macOS guide for the full tables. Edit the file, then `bin\virca.ps1 restart`.

## Upgrade

Windows cannot replace a running `.exe`, so stop first:

```powershell
C:\virca\vserv\bin\virca.ps1 stop
Expand-Archive -Force virca-vserv-0.2.0-windows-amd64.zip C:\virca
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
