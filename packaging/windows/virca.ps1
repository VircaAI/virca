# SPDX-License-Identifier: AGPL-3.0-only
#
# Starts and stops this package's program (vserv, vgent or vpilot) in the background as the user who runs
# this script. No administrator rights, no service: the unpacked folder is the program's home and
# nothing is written outside it. To start at boot or restart after a crash, register a scheduled
# task yourself (doc\INSTALL.md shows how).
#
#   bin\virca.ps1 start [-Vserv ADDR] [-Conf FILE]   start in the background
#                                    -Vserv: VSERV address for vgent
#                                    -Conf: config file (default conf\vserv.conf or vgent.conf)
#   bin\virca.ps1 stop                   stop it
#   bin\virca.ps1 restart [-Vserv ADDR] [-Conf FILE]
#   bin\virca.ps1 status                 running or not, PID, log files
#   In the vserv package (vserv.exe and vpilot.exe in one home), start/stop/restart/status take a
#   program: bin\virca.ps1 start|stop|restart|status [vserv|vpilot|all]   (default all: VPILOT starts
#   first, as VSERV reads its address and secret from conf\vpilot.conf, and stops last)
#   bin\virca.ps1 setup [-Conf FILE] [options]  set up vserv: ports, folders, how it runs, first admin
#                                    (asks in a terminal; bin\vserv.exe setup --help lists the options)
#
# Files it uses in the home folder:
#   var\<prog>.pid                  PID of the running program
#   var\<prog>.conf-file            the -Conf given last, used by later starts and restarts
#   <log.dir>\<prog>.out, .err     stdout / stderr, next to the program's own log (log.dir in the config, default logs\)
param(
  [Parameter(Mandatory = $true, Position = 0)][ValidateSet("start", "stop", "restart", "status", "setup")][string]$Command,
  [string]$Vserv = "",
  [string]$Conf = "",
  # setup: the rest of the line goes to vserv setup.
  [Parameter(ValueFromRemainingArguments = $true)][string[]]$Rest = @()
)
$ErrorActionPreference = "Stop"

$HomeDir = Split-Path -Parent $PSScriptRoot

# A program name after start/stop/restart/status picks vserv or vpilot in the vserv package.
$Target = "all"
if ($Command -ne "setup" -and $Rest.Count -gt 0) {
  if ($Rest.Count -eq 1 -and $Rest[0] -in @("vserv", "vpilot", "all")) { $Target = $Rest[0] }
  else { throw "unknown argument: $($Rest -join ' ') (a program name: vserv, vpilot or all)" }
  if (-not (Test-Path "$HomeDir\bin\vserv.exe")) { throw "this home has no vserv and vpilot to choose from" }
}
if ($Target -eq "vpilot" -and -not $env:VIRCA_PROG) {
  if (-not (Test-Path "$HomeDir\bin\vpilot.exe")) { throw "no bin\vpilot.exe in this home" }
  $env:VIRCA_PROG = "vpilot"
  try { & $PSCommandPath $Command } finally { $env:VIRCA_PROG = $null }
  exit $LASTEXITCODE
}
if ($env:VIRCA_PROG -and (Test-Path "$HomeDir\bin\$($env:VIRCA_PROG).exe")) { $Prog = $env:VIRCA_PROG; $Role = $Prog.ToUpper() }
elseif (Test-Path "$HomeDir\bin\vserv.exe") { $Prog = "vserv"; $Role = "VSERV" }
elseif (Test-Path "$HomeDir\bin\vgent.exe") { $Prog = "vgent"; $Role = "VGENT" }
else { throw "no vserv.exe or vgent.exe next to this script in bin\" }
if ($Vserv -and $Prog -ne "vgent") { throw "-Vserv is for vgent" }
$Exe = "$HomeDir\bin\$Prog.exe"
$PidFile = "$HomeDir\var\$Prog.pid"

# The config file: -Conf (remembered for later starts), the remembered one, or the default.
$ConfSaved = "$HomeDir\var\$Prog.conf-file"
if ($Conf) { $ConfFile = [System.IO.Path]::GetFullPath($Conf) }
elseif ((Test-Path $ConfSaved) -and (Get-Content $ConfSaved -ErrorAction SilentlyContinue)) { $ConfFile = (Get-Content $ConfSaved | Select-Object -First 1).Trim() }
elseif ($Prog -eq "vserv") { $ConfFile = "$HomeDir\conf\vserv.conf" }
elseif ($Prog -eq "vpilot") { $ConfFile = "$HomeDir\conf\vpilot.conf" }
else { $ConfFile = "$HomeDir\vgent.conf" }

# Our running process, or $null. The PID must still belong to this folder's exe, so a stale file
# whose PID was reused by another process is ignored.
function Get-Running {
  if (-not (Test-Path $PidFile)) { return $null }
  $id = (Get-Content $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
  if (-not ($id -match '^\d+$')) { return $null }
  $p = Get-Process -Id ([int]$id) -ErrorAction SilentlyContinue
  if ($p -and $p.Path -eq $Exe) { return $p }
  return $null
}

# A value from this program's conf file (key=value lines), or the default.
function Get-Conf([string]$Key, [string]$Default) {
  $f = $ConfFile
  if (Test-Path $f) {
    $m = Select-String -Path $f -Pattern ("^" + [regex]::Escape($Key) + "\s*=\s*(.+)$") | Select-Object -Last 1
    if ($m) { return $m.Matches[0].Groups[1].Value.Trim() }
  }
  return $Default
}

# The log directory from the config (log.dir): relative to the home, ~\ or ~/ for the user's home.
$LogDir = Get-Conf 'log.dir' '.\logs'
if ($LogDir -match '^~[\\/]') { $LogDir = Join-Path $env:USERPROFILE $LogDir.Substring(2) }
elseif (-not [System.IO.Path]::IsPathRooted($LogDir)) { $LogDir = Join-Path $HomeDir $LogDir }
$OutFile = "$LogDir\$Prog.out"
$ErrFile = "$LogDir\$Prog.err"

function Start-Prog {
  $p = Get-Running
  if ($p) {
    "$Prog already running, PID $($p.Id) (bin\virca.ps1 restart to restart)"
    if ($Vserv) { "  -Vserv not applied: use restart -Vserv $Vserv" }
    return
  }
  Write-Host @"
 __     __ ___  ____    ____    _
 \ \   / /|_ _||  _ \  / ___|  / \ $Role
  \ \ / /  | | | |_) || |     / _ \
   \ V /   | | |  _ < | |___ / ___ \
    \_/   |___||_| \_\ \____/_/   \_\
AI creates, humans approve, VIRCA executes
Copyright (c) 2026 Whatap Global Inc.
License: AGPL-3.0-only, or a commercial license from Whatap Global Inc.
https://virca.ai
"@
  New-Item -ItemType Directory -Force -Path "$HomeDir\run", $LogDir | Out-Null
  $env:VSERV_HOME = $null; $env:VGENT_HOME = $null; $env:VPILOT_HOME = $null
  Set-Item -Path "env:$($Role)_HOME" -Value $HomeDir
  # vgent saves -s to vgent.conf, so the address is needed only on the first start or to change it.
  $a = @{ FilePath = $Exe; WorkingDirectory = $HomeDir; WindowStyle = "Hidden"; PassThru = $true
          RedirectStandardOutput = $OutFile; RedirectStandardError = $ErrFile }
  # Without an address on the first start, the server is assumed to be on this host.
  if ($Prog -eq "vgent" -and -not $Vserv -and -not (Get-Conf 'server.address' '')) { $Vserv = "127.0.0.1:7800" }
  if ($Conf) { Set-Content -Path $ConfSaved -Value $ConfFile }
  $argList = @("-c", "`"$ConfFile`"")
  if ($Vserv) { $argList += @("-s", $Vserv) }
  $a.ArgumentList = $argList
  $proc = Start-Process @a
  Set-Content -Path $PidFile -Value $proc.Id
  Start-Sleep -Seconds 1
  Write-Host ""
  if (-not (Get-Running)) {
    Remove-Item $PidFile -ErrorAction SilentlyContinue
    Write-Host "$Role ($Prog) did not start. Last lines of $ErrFile and $OutFile`:"
    # A setup code line stays in the file and is never printed here.
    Get-Content $ErrFile, $OutFile -Tail 20 -ErrorAction SilentlyContinue | ForEach-Object {
      if ($_ -match '(?i)setup[ _-]*code') { "  [setup code line hidden; it is in the file]" } else { "  $_" }
    }
    exit 1
  }
  Write-Host "$Role ($Prog) started, PID $($proc.Id), as $env:USERNAME"
  Write-Host "  Home      $HomeDir  (program, data, logs)"
  Write-Host "  Config    $ConfFile"
  if ($Prog -eq "vserv") {
    Write-Host "  Web UI    http://$(Get-Conf 'http.host' '127.0.0.1'):$(Get-Conf 'http.port' '7801')"
    Write-Host "  Admin     the first one needs the setup code: Select-String 'Setup code' $OutFile"
    Write-Host "  VGENT     hosts connect to port $(Get-Conf 'server.port' '7800') (allow it in Windows Defender Firewall)"
  } elseif ($Prog -eq "vpilot") {
    Write-Host "  Pilot API $(Get-Conf 'listen' '127.0.0.1:7802')  (VSERV sends AI work here)"
    Write-Host "  VSERV MCP $(Get-Conf 'vserv.mcp.url' 'http://127.0.0.1:7801/mcp')"
    Write-Host "  Secret    VSERV in this home registers this VPILOT (pilot.secret from $ConfFile) as AI runner local on first start"
  } else {
    $addr = $Vserv
    if (-not $addr) { $addr = Get-Conf 'server.address' '127.0.0.1:7800' }
    Write-Host "  Server    $addr  (appears in the Web UI: Hosts)"
    Write-Host "  Rights    functions run as $env:USERNAME"
  }
  Write-Host "  Control   bin\virca.ps1 status | stop | restart"
  Write-Host "  At boot   not registered; see doc\INSTALL.md (scheduled task)"
}

function Stop-Prog {
  $p = Get-Running
  if (-not $p) {
    Remove-Item $PidFile -ErrorAction SilentlyContinue
    "$Prog not running"
    return
  }
  # A console program started without a window cannot be asked to close, so this is a hard stop.
  Stop-Process -Id $p.Id -Force
  $p.WaitForExit(15000) | Out-Null
  Remove-Item $PidFile -ErrorAction SilentlyContinue
  "$Prog stopped (PID $($p.Id))"
}

function Show-Status {
  $p = Get-Running
  if ($p) { "$Prog running, PID $($p.Id)" } else { "$Prog not running (bin\virca.ps1 start)" }
  "  Home      $HomeDir"
  "  Output    $OutFile, $ErrFile"
  $latest = Get-ChildItem "$LogDir\$Prog.log*" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
  if ($latest) { "  Log       $($latest.FullName)" }
}

# setup: vserv setup with this config file; the rest of the line is its options.
function Invoke-Setup {
  if ($Prog -ne "vserv") { throw "setup is for vserv" }
  if ($Conf) { New-Item -ItemType Directory -Force -Path "$HomeDir\run" | Out-Null; Set-Content -Path $ConfSaved -Value $ConfFile }
  $env:VSERV_HOME = $HomeDir
  & $Exe -c $ConfFile setup @Rest
  exit $LASTEXITCODE
}

# The vserv package also carries VPILOT: start, stop, restart and status handle it too (VPILOT starts
# first and stops last), unless "vserv" alone was asked for.
function Invoke-Pilot([string]$cmd) {
  if ($Prog -ne "vserv" -or $env:VIRCA_PROG -or $Target -eq "vserv" -or -not (Test-Path "$HomeDir\bin\vpilot.exe")) { return }
  $env:VIRCA_PROG = "vpilot"
  try { & $PSCommandPath $cmd } finally { $env:VIRCA_PROG = $null }
  Write-Host ""
}

switch ($Command) {
  "setup" { Invoke-Setup }
  "start" { Invoke-Pilot "start"; Start-Prog }
  "stop" { Stop-Prog; Invoke-Pilot "stop" }
  "restart" { Stop-Prog; Invoke-Pilot "restart"; Start-Prog }
  "status" { Invoke-Pilot "status"; Show-Status }
}
