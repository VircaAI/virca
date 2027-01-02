// SPDX-License-Identifier: AGPL-3.0-only

/// Written to `vserv.conf` when the file does not exist yet.
pub const VSERV_CONF: &str = r#"# ==================================================
# Virca Server Configuration
# ==================================================

# Server (gRPC for vgent)
server.host=0.0.0.0
server.port=7800

# Web / REST API
http.enabled=true
http.host=127.0.0.1
http.port=7801

# Directories. Relative paths are under VSERV_HOME, ~/ is the user's home, absolute paths are used
# as is. data.dir: databases (main.db, incidents.db, runlog.db) and run logs (actions/archive/ Parquet). keys.dir: the
# password pepper, the data encryption key and the VGENT TLS certificate - back it up with data.dir,
# and keep it apart from the data when you can. log.dir: see Logging below.
data.dir=./data
keys.dir=./keys

# VGENT connection
vgent.heartbeat.timeout=90
# Seconds. HTTP/2 pings to each VGENT and TCP keepalive drop a connection that died silently
# (NAT or firewall timeout) so the host shows offline quickly. 0 turns a check off.
vgent.keepalive.interval=15
vgent.keepalive.timeout=10
vgent.tcp.keepalive=30
# The VGENT port takes TLS (default on VGENTs) and plaintext (VGENTs with server.tls=false). vserv makes a self-signed certificate in keys/grpc.crt and keys/grpc.key;
# VGENT pins its fingerprint on first contact. Set both to use another certificate (for example from your CA).
vgent.tls.cert=
vgent.tls.key=
vgent.max.connections=10000
# Hours an open book run waits for its host to reconnect before it fails with host_offline. The run
# keeps going on the host while the connection is down (or while VSERV restarts).
run.host.offline.grace.hours=24
# ActionFlow runs at the same time (1..512). Each holds a thread of its own pool until it ends; a
# run over the limit is refused at once with max_flows_exceeded. Resumed @durable runs always resume.
flow.max.concurrent=128
# ActionPage report runs at the same time (1..64), each on a thread of its own pool; a run over
# the limit is refused at once with max_pages_exceeded.
page.max.concurrent=4
# Page runs one requester (person or token) may have running at once (1..page.max.concurrent);
# over it the run is refused with max_pages_per_user_exceeded.
page.max.per_user=2
# A new VGENT is accepted as soon as it connects. Set false to accept each host by hand in Hosts.
vgent.auto.register=true

# AI (Ask requests, AI schedules, the incident AI agent) runs inside VSERV against an AI model API.
# Profiles, routes and budgets are set in the Web UI: VPILOT console -> AI settings. Without a profile, new Ask
# requests are refused and incident agent runs fail with "ai not configured". An admin can turn all
# AI off there too ("ai disabled").

# Incidents from monitoring systems. Event: a body a monitoring tool posts to
# POST /api/hook/event/<source> (Settings -> Webhook - Event); an adapter turns it into alerts.
# Alerts cluster by their action group and host in a session; the incident agent forms incidents
# from the clusters and plans their handling (Admin -> Incident agent, Incident guide, Execution rules).
# Where it does not, a cluster opens as an incident by itself at the incident guide's `open` (default
# warning, one alert; Admin -> Incident guide).
# event.*: taking events in.
event.rate.per_sec=100
event.rate.burst=1000
event.queue.max=100000
event.body.max_kb=1024
event.commit.ms=20
event.retry.max=3
event.raw.keep.days=7
# incident.*: the incident processor, clusters and sessions.
incident.tick.sec=60
incident.tick.max=50000
# A cluster's session takes alerts of its key until quiet for 10 minutes or older than max.hours;
# an incident closed automatically (its sender, its alerts clearing, the agent) reopens when its key comes back within reopen.min.
incident.session.max.hours=24
incident.reopen.min=60
incident.fingerprint.by=source,name,host
incident.keep.days=90
# incident.agent.*: the incident agent's runs (models of the incident_triage and incident_respond routes in
# VPILOT console -> AI settings; without one a run fails with the reason). max_running: runs at the same time;
# timeout_sec: seconds before a run is flagged late; a plan continues its group's conversation for session_hours.
# Whether the agent is on, its daily limits and who it acts as are set on the web (Admin -> Incident agent,
# Execution rules).
incident.agent.max_running=2
incident.agent.timeout_sec=900
incident.agent.session_hours=24

# How VSERV runs, set by bin/virca.sh setup: nohup (background process, default), launchd (macOS),
# systemd-user / systemd (Linux), task (Windows). bin/virca.sh start / stop / status follow it.
run.mode=nohup

# Security
auth.session.idle.minutes=30
auth.session.max.hours=12
auth.lockout.attempts=5
auth.lockout.minutes=15
auth.password.min.length=8
# true = reject common passwords (recommended in production)
auth.password.common.reject=false
# Where the Web UI goes after sign-out, for an install with its own entry page (for example /start).
# Only a path on this site, used as is: include the prefix when a proxy serves the Web UI under one.
# Empty = the sign-in form.
auth.signed_out_path=
# vserv does not serve TLS itself: put a TLS (HTTPS) proxy in front of the Web UI and set true to
# mark the login cookie Secure.
http.secure_cookie=false

# Logging
log.dir=./logs
# Days of vserv.log.<date> files kept; older ones are deleted. 0 keeps all.
log.keep.days=14
log.level=INFO
log.format=text
# Timestamps: utc (2026-12-17T07:59:54Z) or local (2026-12-17T16:59:54+09:00).
log.time=utc
# ANSI colors in the log file (levels, targets, fields); read it with less -R or tail. false for plain text.
log.color=true
log.console=true
log.file=true
"#;
