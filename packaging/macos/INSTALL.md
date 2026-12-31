# Installing VIRCA on macOS

This guide covers how to start VIRCA with `bin/virca.sh`, where every file goes, and how to have launchd start it at login or boot if you want that.

## Packages

| Package | Program | What it is |
|---|---|---|
| `virca-vserv-<ver>-darwin-arm64.tar.gz` | `vserv`, `vpilot` | VIRCA server: Web UI, API, MCP, database; VPILOT, which runs AI work |
| `virca-vgent-<ver>-darwin-arm64.tar.gz` | `vgent` | VGENT: runs approved functions on the host it is installed on |

Packages are for Apple silicon (arm64) Macs only.

### macOS verification

The macOS binaries are not signed with an Apple Developer ID or notarized by Apple yet. A package downloaded with a browser is quarantined, and Gatekeeper blocks `vserv`, `vpilot` and `vgent` the first time they run. Verify the download first, then allow the programs.

You need [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/) and the [GitHub CLI](https://cli.github.com/) (`gh`). Run the steps in one shell: the later commands use the variables set here.

1. Download both packages, `SHA256SUMS` and `SHA256SUMS.sigstore.json` from [virca.ai/download](https://virca.ai/download/) into a new, empty directory, kept apart from where VIRCA will live. `mkdir` without `-p` fails if the directory already exists:

   ```sh
   VERSION=X.Y.Z
   printf '%s\n' "$VERSION" | grep -Eqx '^[0-9]+\.[0-9]+\.[0-9]+$' &&
   TAG="v$VERSION" &&
   SERVER_FILE="virca-vserv-$VERSION-darwin-arm64.tar.gz" &&
   AGENT_FILE="virca-vgent-$VERSION-darwin-arm64.tar.gz" &&
   DEST="$HOME/virca-download-$VERSION" &&
   mkdir "$DEST" && cd "$DEST" &&
   curl -O --fail "https://releases.virca.ai/$TAG/$SERVER_FILE" &&
   curl -O --fail "https://releases.virca.ai/$TAG/$AGENT_FILE" &&
   curl -O --fail "https://releases.virca.ai/$TAG/SHA256SUMS" &&
   curl -O --fail "https://releases.virca.ai/$TAG/SHA256SUMS.sigstore.json"
   ```

   Replace `X.Y.Z` with the release to install, without the `v`; nothing downloads until you do. To use [GitHub Releases](https://github.com/VircaAI/virca/releases) instead of the four `curl` lines, save the same files into `"$DEST"` from a browser, or run:

   ```sh
   gh release download "$TAG" -R VircaAI/virca -p "$SERVER_FILE" -p "$AGENT_FILE" -p 'SHA256SUMS*'
   ```

2. Check the signature on `SHA256SUMS`, that it lists both packages, their hashes, and their build provenance:

   ```sh
   cd "$DEST" &&
   test -f "$SERVER_FILE" &&
   test -f "$AGENT_FILE" &&
   cosign verify-blob --bundle SHA256SUMS.sigstore.json \
     --certificate-identity "https://github.com/VircaAI/virca/.github/workflows/release.yml@refs/tags/$TAG" \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS &&
   awk -v s="$SERVER_FILE" -v a="$AGENT_FILE" '$2 == s || $2 == a { print; n[$2]++ }
     END { exit !(n[s] == 1 && n[a] == 1) }' SHA256SUMS > SHA256SUMS.expected &&
   shasum -a 256 -c SHA256SUMS.expected &&
   gh attestation verify "$SERVER_FILE" --repo VircaAI/virca &&
   gh attestation verify "$AGENT_FILE" --repo VircaAI/virca &&
   echo "verified $TAG"
   ```

   Stop if any command fails. Unpack only after the last line prints `verified`.
3. Unpack the verified packages into a new install directory (Quick start below) and run the program once, for example `~/virca/vserv/bin/vserv version`. If macOS blocks it, open **System Settings → Privacy & Security**, click **Open Anyway** for that program, and confirm when you run it again ([Apple's guide](https://support.apple.com/en-us/102445)). Do the same for `vpilot` and `vgent`. This is the recommended way: it allows that one program and nothing else.
4. Only if you cannot use **Open Anyway** (for example over SSH), remove the quarantine flag from the verified program files themselves, naming each one:

   ```sh
   xattr -d com.apple.quarantine ~/virca/vserv/bin/vserv
   xattr -d com.apple.quarantine ~/virca/vserv/bin/vpilot
   xattr -d com.apple.quarantine ~/virca/vgent/bin/vgent
   ```

   Name each file. Never use `xattr -r` or `-c`, and never point it at your home directory or at an existing install directory: that would also clear the flag on files you did not verify.

Packages fetched with `gh release download` or `curl` are not quarantined, so Gatekeeper does not ask; verify them all the same.

In a new shell, set `VERSION`, `DEST`, `SERVER_FILE` and `AGENT_FILE` again before you use them below.

Install the server once. Install VGENT on every host you want VIRCA to work on, including the server's own Mac if you want to run functions there.

## Quick start

Unpack each package where you want it to live. The archive creates a directory named after the program (`vserv/` or `vgent/`), and that directory **is** the program's home: program, settings, data and logs all stay in it. Nothing is written elsewhere.

```sh
mkdir -p ~/virca && mkdir ~/virca/vserv && cd ~/virca &&
  tar xzf "$DEST/$SERVER_FILE"    # fills the new ./vserv
vserv/bin/virca.sh setup   # optional: ports, folders, start at login, first admin; offers to start
vserv/bin/virca.sh start

mkdir -p ~/virca && mkdir ~/virca/vgent && cd ~/virca &&
  tar xzf "$DEST/$AGENT_FILE"    # fills the new ./vgent
```

Then start VGENT with the one line that matches where VSERV runs:

```sh
vgent/bin/virca.sh start                          # VSERV on this Mac
```

```sh
vgent/bin/virca.sh start --vserv 10.0.0.5:7800    # VSERV elsewhere: its address
```

`mkdir` without `-p` makes each program's own directory and fails when it already exists, which stops the line before anything is unpacked: a fresh install never lands on an existing one (to upgrade, see Upgrade below). VSERV and VGENT on one host share `~/virca`, each in its own new directory.

Then open http://127.0.0.1:7801 and create the first admin with the one-time setup code. VSERV prints it only on its console when it starts with no account yet, never in its program log: `grep 'Setup code' vserv/logs/vserv.out` (the last line is the current one; launchd writes to the same file). The host shows up under **Hosts**. A new VGENT is accepted as soon as it connects (`vgent.auto.register=true`, the default). To accept each host by hand, set `vgent.auto.register=false` in `conf/vserv.conf` and restart vserv.

## bin/virca.sh

```
bin/virca.sh start [--vserv ADDR] [--conf FILE]   start in the background
                                      --conf: another config file, remembered for later starts
bin/virca.sh stop                     stop (TERM, then KILL after 15 s)
bin/virca.sh restart [--vserv ADDR] [--conf FILE]
bin/virca.sh status                   running or not, PID, log files
bin/virca.sh start|stop|restart|status vserv|vpilot   only that program (vserv package; default: both)
bin/virca.sh setup [--conf FILE] [options]   set up VSERV: ports, folders, how it runs, first admin
```

`setup` asks in a terminal (Enter keeps the value shown) and saves only what changed, after a backup (`conf/vserv.conf.bak.<time>`). Every question has an option for scripted installs; `--yes` takes the shown values, and `bin/vserv setup --help` lists the options. The run mode (`run.mode`) is `nohup` (default) or `launchd` (a LaunchAgent: starts at login, restarts after a crash); `start`, `stop`, `restart` and `status` then go through it.

- The program runs as **you**, with your `PATH`, so functions find `brew` and `docker` the same way your terminal does. No `sudo`.
- It runs under `nohup`, so closing the terminal or the SSH session does not stop it.
- The PID is kept in `var/<prog>.pid`; `start` does nothing if that program is already running.
- `--vserv` is for VGENT. The address is saved to `vgent.conf`, so it is needed only on the first start or to change the server.
- What the program prints on its console goes to `logs/<prog>.out`, including the setup code for the first admin. `start` creates this file readable only by you (mode 0600).

It does **not** start VIRCA again after a reboot or a crash. For that, use launchd (below).

## Files

```
vserv/                        VSERV_HOME (where you unpacked it, e.g. ~/virca/vserv)
  bin/vserv, bin/vpilot, bin/virca.sh   vpilot: VPILOT, runs AI work (started and stopped with vserv)
  README.txt
  doc/                        INSTALL.md, LICENSE, COMMERCIAL.md, NOTICE, LICENSES/, VERSION
  conf/vserv.conf             created with defaults on first start (main settings, with comments)
  data/main.db               SQLite database: accounts, hosts, books, history
  data/runlog.db              run logs while fresh (one row per line)
  data/actions/               archive/: older run logs (Parquet); flow/: flow journals; page/: page bodies
  keys/                       server signing and encryption keys - back up with data/
                              (pilot-*: VPILOT's API key encryption key and pilot API certificate)
  conf/vpilot.conf            VPILOT settings, created on first start (pilot API address, secret)
  pilot-data/pilot.db         VPILOT's own SQLite database (AI settings and keys, usage, traces), apart from data/
  logs/                       vserv.log.<date>, vserv.out, vpilot.log.<date>, vpilot.out
  var/vserv.pid, var/vpilot.pid
vgent/                        VGENT_HOME
  bin/vgent, bin/virca.sh
  README.txt
  doc/
  vgent.conf                  created on first start
  lib/                        deployed function files
  logs/                       vgent.log.<date>, vgent.out, runs/
  var/vgent.pid
```

The package contains only `bin/` and `doc/`. Everything else is written by the program, so unpacking a new package over the directory never touches settings or data.

To back up the server, stop it and copy `vserv/data`, `vserv/pilot-data`, `vserv/keys` and `vserv/conf/vpilot.conf` together. The database is useless without the keys: stored secrets are encrypted with `data.key` and passwords use `pepper`. `conf/vpilot.conf` holds VPILOT's shared secret: if it is missing, VPILOT makes a new one while VSERV keeps the old one, so set the new secret on the local instance under **Settings → VPILOT instances**.

## Ports

| Port | Bound to (default) | Used by | Setting in `conf/vserv.conf` |
|---|---|---|---|
| 7801 | `127.0.0.1` | Web UI, REST API, MCP (`/mcp`) | `http.host`, `http.port` |
| 7800 | `0.0.0.0` | VGENTs connect here (gRPC over TLS) | `server.host`, `server.port` |
| 7802 | `127.0.0.1` | VPILOT pilot API and console: VSERV sends AI work (gRPC) and forwards the VPILOT console at `/pilot/` (HTTPS), both TLS with a shared secret | `listen` in `conf/vpilot.conf` |

- VPILOT ships in the vserv package (`bin/vpilot`) and `bin/virca.sh` starts and stops it with vserv. VSERV finds it through `conf/vpilot.conf` in the same home (address and `pilot.secret`) and pins its certificate in its database on first contact (shown under **Settings → VPILOT instances**); nothing to copy. Admins see its status at `GET /api/pilot/status` and its pinned fingerprint at `GET /api/vpilots`. A VPILOT on another host: register it in the Web UI under **Settings → VPILOT instances** (its address and its `pilot.secret`), not in `vserv.conf`.
- The Web UI is reachable from this Mac only. To open it to others, set `http.host=0.0.0.0` (or one interface address) and put a TLS proxy in front (vserv does not serve TLS itself); then set `http.secure_cookie=true` so the login cookie is marked Secure.
- The VGENT link (7800) is TLS by default; a VGENT set to `server.tls=false` uses plaintext on the same port (vserv logs each such connection). vserv makes its own certificate and each VGENT pins its fingerprint on first contact (`server.tls.fingerprint`), so traffic is encrypted and a host cannot be talked into another server. Run requests and function files are also signed with vserv's key (`server.sign.key`).
- Port 7800 listens on all interfaces so VGENTs on other machines can connect; allow it in your network firewall only from your hosts. vserv accepts plaintext on this port from any VGENT set to `server.tls=false`, so keep `server.tls=false` to loopback or a private network. If every VGENT is on this Mac, set `server.host=127.0.0.1`.
- macOS may ask once whether `vserv` may accept incoming connections. Allow it if VGENTs run elsewhere.

### Hardening the VGENT link

- **Check the certificate out of band.** The first connection trusts the certificate that answers (trust on first use). vserv prints the fingerprint on its console at start (`TLS sha256`, in `logs/vserv.out`). Put it in each host's `vgent.conf` as `server.tls.fingerprint=<fingerprint>` before the first start, or compare it with the value VGENT pinned there.
- **Accept hosts by hand.** Set `vgent.auto.register=false` in `conf/vserv.conf` and restart vserv. A new VGENT then waits in **Hosts** until someone with `host.accept` accepts it in the Web UI; AI tokens cannot accept hosts.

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

## Configuration

### Server: `conf/vserv.conf`

Written with every setting and its default on first start. Edit it, then `bin/virca.sh restart`. Common changes:

| Setting | Default | Notes |
|---|---|---|
| `http.host`, `http.port` | `127.0.0.1`, `7801` | Web UI address |
| `server.host`, `server.port` | `0.0.0.0`, `7800` | VGENT address |
| `data.dir` | `./data` | Databases (`main.db`, `incidents.db`, `runlog.db`) and Parquet run logs. Relative to `VSERV_HOME`; `~/` and absolute paths work |
| `keys.dir` | `./keys` | Pepper, data key, VGENT TLS certificate. Back it up with `data.dir` |
| `log.dir` | `./logs` | `vserv.log.<date>` and `vserv.out` |
| `log.level` | `INFO` | |
| `log.color` | `true` | ANSI colors in the log file: level, target and field names stand out in `tail -f` or `less -R`. `false` for plain text (editors, grep). Same key in `vgent.conf`; Windows logs never have colors |
| `log.keep.days` | `14` | Days of `vserv.log.<date>` files kept; older ones are deleted at start and hourly. 0 keeps all |
| `http.secure_cookie` | off | Marks the login cookie Secure; use behind a TLS proxy |
| `auth.session.idle.minutes`, `auth.lockout.*`, `auth.password.*` | | Login policy |
| `auth.signed_out_path` | empty | Where the Web UI goes after sign-out, for an install with its own entry page, e.g. `/start`. Only a path on the same site (include the prefix behind a proxy that adds one); vserv does not start with any other value. Empty: the sign-in form |
| `vgent.tls.cert`, `vgent.tls.key` | empty | Certificate for the VGENT port. Empty: vserv makes a self-signed one in `keys/grpc.crt` / `keys/grpc.key`. Set both (paths relative to the home) to use your own |
| `vgent.keepalive.interval`, `vgent.keepalive.timeout`, `vgent.tcp.keepalive` | `15`, `10`, `30` | Seconds. Pings each VGENT and closes a connection that died silently, so the host shows offline sooner; 0 = off |
| `event.rate.per_sec` / `event.rate.burst` | `100` / `1000` | Events per second a source may send (the webhook answers 429 with Retry-After beyond); a source can override |
| `event.queue.max`, `event.body.max_kb` | `100000`, `1024` | Queue cap (webhook: 503 with Retry-After) and body size limit (413) for events, e.g. `/api/hook/event/<source>` |
| `event.commit.ms`, `event.retry.max`, `event.raw.keep.days` | `20`, `3`, `7` | Queue group commit, adapter retries before a dead event, days the raw bodies stay |
| `incident.tick.sec` | `60` | How often the incident processor runs (min 10 s); how alerts group is set by the grouping rules (Settings -> Incident rules) |
| `incident.session.gap.min`, `incident.session.max.hours` | `10`, `24` | A grouping rule's session (unless the rule sets its own `time`): it takes alerts of its key until quiet this long, and for at most this long |
| `incident.reopen.min`, `incident.fingerprint.by` | `60`, `source,name,host` | An incident closed automatically reopens when its key comes back within these minutes; the repeat key of one alert (sources and adapters can override) |
| `incident.open_level`, `incident.min_count`, `incident.tick.max`, `incident.keep.days` | `warning`, `1`, `50000`, `90` | When a bundle is an incident, events taken per tick, days incidents stay |
| `action.flow.max` | `4` | ActionFlows that response rules run at once |
| `action.ai.max` / `action.ai.timeout` | 2 / 900 | Built-in incident AI agents at once, seconds per handling |
| `action.ai.session.hours` | 24 | Within the hours an incident with the same name and key continues the AI agent's conversation |

AI itself (model profiles, API keys, routes, budgets) is set in the VPILOT console (`<VSERV address>/pilot/`, linked from the Web UI for `pilot.view`), not in this file; VPILOT (`bin/vpilot`, started with vserv) keeps them in `pilot-data/pilot.db` and calls the model API directly; VSERV holds no key, and no AI CLI is installed on the server. If VPILOT is not running, AI work waits or is refused with "ai unavailable" (`bin/virca.sh status vpilot`). Without an AI profile (or older shared `llm.*` settings an earlier version saved), new Ask requests are refused and incident AI actions fail with "ai not configured". A connection test or model list in VPILOT console → AI settings reaches the provider even before a profile is saved. What VSERV sends to a model provider, and how to keep it on your network: [Data sent to an AI model provider](https://virca.ai/docs/security-model/#data-sent-to-an-ai-model-provider).

Settings changed in the Web UI (mail, Slack, notification rules, roles) are stored in the database, not in this file.

Data retention (days finished book / flow / page runs and `audit_log` rows are kept, defaults 90 and 365, 0 keeps all) is not a vserv.conf key: set it in the Web UI at Settings › General › Data retention.

### VGENT: `vgent.conf`

Created on first start. It holds the host identity (`virca.id`), the server address and the server's signing key.

| Setting | Notes |
|---|---|
| `server.address` | Server `ip:port` (port 7800). `-s` / `--vserv` overwrites it |
| `virca.id` | This host's identity. Delete it and the host shows up as a new host |
| `server.sign.key` | Learned from the server on first contact. If you reinstall the server with new keys, remove this line so the host can trust the new server |
| `action.group`, `tag` | Set from the Web UI (Hosts) |
| `heartbeat.interval` | Seconds between heartbeats (default 5). Can be set per host from the Web UI; the server then writes it here |
| `server.tls` | `true` (default): TLS. `false`: plaintext gRPC, for private networks or tests (traffic is readable on the way). vserv takes both on the same port, so only this host changes; restart vgent after changing it |
| `server.tls.fingerprint` | SHA-256 of vserv's TLS certificate, pinned on the first connection; a different certificate is refused. vserv prints it at start (`TLS sha256`), so you can also set it before the first connection |
| `server.retry.interval` | Seconds between connection attempts while vserv is unreachable (default 5). The first 5 failures are logged, then one line a minute |
| `server.keepalive.interval`, `server.keepalive.timeout` | HTTP/2 ping every 15 s; no answer in 10 s closes the connection and starts reconnecting. Lower both where a dropped link must be noticed sooner; 0 turns pings off |
| `server.tcp.keepalive` | TCP keepalive idle seconds (default 30; 0 = off) |
| `log.keep.days` | Days of `vgent.log.<date>` files and book run logs (`logs/runs/book/`) kept (default 14; 0 keeps all) |
| `log.runs.max` | Most run logs kept, newest first (default 200; 0 = no limit) |
| `run.max.concurrent` | Most books running at once (default 128, maximum 512). One more is refused at once as failed `max_runs_exceeded` |

## Upgrade

Download and verify the new release as in [macOS verification](#macos-verification), then, in the same shell:

```sh
cd ~/virca
vserv/bin/virca.sh stop
tar xzf "$DEST/$SERVER_FILE"      # over the existing directory
vserv/bin/virca.sh start
```

`bin/` and `doc/` are replaced; config, data and keys stay.

## Uninstall

```sh
vserv/bin/virca.sh stop
rm -rf ~/virca/vserv          # deletes accounts, history and keys; cannot be undone
```

If you registered a launchd file, unload and delete it first (below).

## Start at login or boot with launchd

`bin/virca.sh` keeps things simple; launchd adds start at login (or boot) and restart after a crash. Use one or the other for a program, not both: `bin/virca.sh stop` before loading the launchd file.

User agent (runs while you are logged in), `~/Library/LaunchAgents/ai.virca.vserv.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>ai.virca.vserv</string>
  <key>ProgramArguments</key><array><string>/Users/you/virca/vserv/bin/vserv</string></array>
  <key>EnvironmentVariables</key><dict>
    <key>VSERV_HOME</key><string>/Users/you/virca/vserv</string>
    <key>PATH</key><string>/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
  </dict>
  <key>WorkingDirectory</key><string>/Users/you/virca/vserv</string>
  <key>Umask</key><integer>63</integer>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/Users/you/virca/vserv/logs/vserv.out</string>
  <key>StandardErrorPath</key><string>/Users/you/virca/vserv/logs/vserv.out</string>
</dict></plist>
```

`logs/vserv.out` holds the setup code for the first admin. `Umask` 63 (octal 077) makes launchd create it, and everything vserv writes, readable only by you, also at login or after a crash. A folder or file that already exists keeps its mode, so before the first load make the log folder private and, if VSERV ran before, protect its older output file:

```sh
(umask 077 && mkdir -p /Users/you/virca/vserv/logs)    # a private log folder when it is new
# Only if VSERV ran before: replaces a readable vserv.out with a private copy, and refuses a link
# or a folder you do not own. Fix what it reports before you go on.
/Users/you/virca/vserv/bin/virca.sh start && /Users/you/virca/vserv/bin/virca.sh stop
```

Then load it:

```sh
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/ai.virca.vserv.plist    # load and start
launchctl kickstart -k gui/$(id -u)/ai.virca.vserv                               # restart
launchctl bootout gui/$(id -u)/ai.virca.vserv                                    # stop and unload
```

- For VPILOT, which the VSERV launchd file does not start, add `ai.virca.vpilot` with `bin/vpilot`, `VPILOT_HOME=/Users/you/virca/vserv` (the VSERV directory) and `logs/vpilot.out`, and load both files.
- For VGENT use `ai.virca.vgent`, `bin/vgent` and `VGENT_HOME`. Start it once with `bin/virca.sh start --vserv ADDR` first (or add `<string>-s</string><string>ADDR</string>` to `ProgramArguments`) so the address is in `vgent.conf`.
- launchd gives programs only `/usr/bin:/bin:/usr/sbin:/sbin`. Put every directory your functions need in `PATH` (Homebrew, `/Applications/Docker.app/Contents/Resources/bin`).
- With `KeepAlive`, `kill` does not stop the program; use `launchctl bootout`. `bin/virca.sh status` does not see a program launchd started (no PID file); use `launchctl print gui/$(id -u)/ai.virca.vserv`.
- To run with nobody logged in, put the file in `/Library/LaunchDaemons/` with a `UserName` key and load it with `sudo launchctl bootstrap system ...`. Run it as a normal user, not root, unless your functions need root.

## Command line

```
vserv [run]                         start the server in the foreground (default)
vserv -c FILE                       use another config file
vserv version
vserv admin reset-password USER     reset a Web UI password without the Web UI
vgent  [run] [-s ADDR] [-c FILE]     start VGENT in the foreground
vgent  version
```

Without `VSERV_HOME` / `VGENT_HOME`, a program in a `bin/` directory uses the directory above it as its home. Do not run a foreground copy while the background one is running with the same home and ports.

## Building from source

Build the Web UI bundle first; a release build of `vserv` embeds it and stops when `web/dist` is missing:

```sh
npm --prefix web ci
npm --prefix web run build
cargo build --release --locked -p vserv -p vgent -p vpilot
packaging/macos/package.sh
```

`package.sh` refuses a `vserv` built without the Web UI, from older `web/` or `packages/virca-ui` sources, or for another version. `VSERV_ALLOW_PLACEHOLDER_WEB=1` builds a `vserv` that serves a "Web UI not built" page instead (for development only; it cannot be packaged).

## Troubleshooting

| Symptom | Check |
|---|---|
| Web UI does not open | `vserv/bin/virca.sh status`; the end of `vserv/logs/vserv.out` and the newest `vserv.log.*` |
| `start` says it did not start | It prints the last lines of `logs/<prog>.out`; often a port in use or a bad `conf/vserv.conf` |
| "address already in use" | Another vserv (foreground copy or launchd) holds 7800/7801: `lsof -nP -iTCP:7801 -sTCP:LISTEN` |
| VIRCA is gone after a reboot | Expected with `bin/virca.sh`; start it again or use launchd |
| Host does not appear | `vgent/logs/vgent.out`; `server.address` in `vgent.conf`; port 7800 reachable from the host |
| Host appears but runs nothing | With `vgent.auto.register=false`, accept it in **Hosts** |
| Host cannot connect after the server was reinstalled ("not the pinned one") or refuses runs ("signing key differs") | The server has new keys. Remove `server.tls.fingerprint` and `server.sign.key` from `vgent.conf` and restart vgent |
| Functions cannot find a tool | Under launchd, add its directory to `PATH` in the plist |
