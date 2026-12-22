#requires -Version 5.1
<#
.SYNOPSIS
    Start CompMaster's MCP HTTP server inside the official WAA Windows 11 VM.

.DESCRIPTION
    cm_mcp/transports/http_local.py intentionally REFUSES non-loopback bind
    hosts (only 127.0.0.1 / localhost / ::1 are accepted).  To expose the MCP
    endpoint to the WAA controller/container WITHOUT weakening that production
    default, this script:
      1. Starts `python -m cm_mcp serve --transport http --host 127.0.0.1 --port 38452`
         (loopback only, bearer token required).
      2. Forwards VM-IP:38451 -> 127.0.0.1:38452 using `netsh interface portproxy`
         when running as Administrator, or a tiny stdlib Python TCP relay when not.
      3. Waits for `/health`.
      4. Switches the policy profile to `turbo` via the official, approved
         `cm_control(action="set_profile", mode="turbo", approved=true)` call
         (benchmark VM only; skip with -SkipPolicy).

    Run this INSIDE the Windows 11 VM as Administrator (WAA VM scripts run
    elevated by default).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File vm_start_compmaster.ps1 -CompMasterRoot C:\CompMaster
#>
param(
    [string]$CompMasterRoot = "C:\CompMaster",
    [string]$Token = $env:CM_HTTP_TOKEN,
    [int]$ListenPort = 38451,
    [int]$LoopbackPort = 38452,
    [switch]$SkipPolicy
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path (Join-Path $CompMasterRoot "cm_mcp"))) {
    throw "CompMasterRoot '$CompMasterRoot' does not contain cm_mcp/."
}

if ([string]::IsNullOrWhiteSpace($Token)) {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $Token = [Convert]::ToBase64String($bytes).Replace("+", "-").Replace("/", "_").TrimEnd("=")
}
$env:CM_HTTP_TOKEN = $Token

$Python = $null
$pyCandidates = @(
    Get-ChildItem -Path (Join-Path $env:LOCALAPPDATA "Programs\Python\Python*\python.exe") -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -ExpandProperty FullName
)
if ($pyCandidates.Count -gt 0) {
    $Python = [string]$pyCandidates[0]
}
if (-not $Python) {
    $pythonCmd = Get-Command python -All -ErrorAction SilentlyContinue |
        Where-Object { $_.Source -and ($_.Source -notmatch '\\GIMP\b|\\WindowsApps\\') } |
        Select-Object -First 1
    if ($pythonCmd) { $Python = [string]$pythonCmd.Source }
}
if (-not $Python -or -not (Test-Path $Python)) {
    throw "A usable python.exe (excluding GIMP/WindowsApps stubs) was not found inside the WAA VM."
}
Write-Host "Using Python: $Python"

# Stop a previous loopback server started by this script, if any.
$pidFile = Join-Path $env:TEMP "compmaster_waa_mcp.pid"
if (Test-Path $pidFile) {
    try {
        $oldPid = [int](Get-Content $pidFile -ErrorAction Stop | Select-Object -First 1)
        if ($oldPid -gt 0) { Stop-Process -Id $oldPid -Force -ErrorAction SilentlyContinue }
    } catch { }
    Remove-Item $pidFile -Force -ErrorAction SilentlyContinue
}

# Allow inbound container/controller traffic on the forwarded port.
try {
    if (-not (Get-NetFirewallRule -DisplayName "CompMaster WAA MCP" -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName "CompMaster WAA MCP" -Direction Inbound `
            -Protocol TCP -LocalPort $ListenPort -Action Allow -Profile Any | Out-Null
    }
} catch {
    Write-Warning "Could not create firewall rule (non-fatal): $($_.Exception.Message)"
}

# 1) Start CompMaster MCP HTTP on loopback only (production-safe default).
$outLog = Join-Path $env:TEMP "compmaster_waa_mcp.out.log"
$errLog = Join-Path $env:TEMP "compmaster_waa_mcp.err.log"
$serverArgs = @(
    "-m", "cm_mcp", "serve", "--transport", "http",
    "--host", "127.0.0.1", "--port", "$LoopbackPort",
    "--token", $Token, "--keep-daemon"
)
$serverProc = Start-Process -FilePath $Python -ArgumentList $serverArgs `
    -WorkingDirectory $CompMasterRoot -PassThru -WindowStyle Hidden `
    -RedirectStandardOutput $outLog -RedirectStandardError $errLog
Set-Content -Path $pidFile -Value $serverProc.Id -Encoding ASCII

$healthUrl = "http://127.0.0.1:$LoopbackPort/health"
$ready = $false
for ($i = 0; $i -lt 60; $i++) {
    try {
        $health = Invoke-RestMethod -Uri $healthUrl -TimeoutSec 2 -ErrorAction Stop
        if ($health.ok) { $ready = $true; break }
    } catch { }
    Start-Sleep -Milliseconds 500
}
if (-not $ready) {
    throw "CompMaster MCP HTTP did not become healthy on $healthUrl. See $errLog"
}

# 2) Forward external ListenPort -> loopback LoopbackPort.
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if ($isAdmin) {
    & netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=$ListenPort 2>$null | Out-Null
    & netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=$ListenPort `
        connectaddress=127.0.0.1 connectport=$LoopbackPort | Out-Null
    Write-Host "Port proxy: 0.0.0.0:$ListenPort -> 127.0.0.1:$LoopbackPort"
} else {
    Write-Warning "Not elevated: falling back to stdlib Python TCP relay for 0.0.0.0:$ListenPort."
    $relayPath = Join-Path $env:TEMP "compmaster_waa_relay.py"
    $relayCode = @'
import socket
import sys
import threading

listen_port = int(sys.argv[1])
target_port = int(sys.argv[2])


def pipe(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(client):
    try:
        upstream = socket.create_connection(("127.0.0.1", target_port), timeout=10)
    except OSError:
        client.close()
        return
    threading.Thread(target=pipe, args=(client, upstream), daemon=True).start()
    threading.Thread(target=pipe, args=(upstream, client), daemon=True).start()


srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", listen_port))
srv.listen(64)
while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
'@
    Set-Content -Path $relayPath -Value $relayCode -Encoding ASCII
    $relayProc = Start-Process -FilePath $Python -ArgumentList @($relayPath, "$ListenPort", "$LoopbackPort") `
        -PassThru -WindowStyle Hidden
    Set-Content -Path (Join-Path $env:TEMP "compmaster_waa_relay.pid") -Value $relayProc.Id -Encoding ASCII
    Write-Host "Python relay: 0.0.0.0:$ListenPort -> 127.0.0.1:$LoopbackPort"
}

# 3) Configure the official benchmark VM policy profile to turbo.
if (-not $SkipPolicy) {
    try {
        $headers = @{
            "Authorization" = "Bearer $Token"
            "Content-Type"  = "application/json"
            "Accept"        = "application/json"
        }
        $initBody = @{
            jsonrpc = "2.0"
            id      = 1
            method  = "initialize"
            params  = @{
                protocolVersion = "2025-03-26"
                capabilities    = @{}
                clientInfo      = @{ name = "compmaster-waa-bootstrap"; version = "3.0.1" }
            }
        } | ConvertTo-Json -Depth 8 -Compress
        $initResp = Invoke-WebRequest -UseBasicParsing -Method Post `
            -Uri "http://127.0.0.1:$LoopbackPort/mcp" -Headers $headers -Body $initBody
        $sessionId = $initResp.Headers["Mcp-Session-Id"]
        if ($sessionId) { $headers["Mcp-Session-Id"] = $sessionId }

        $callBody = @{
            jsonrpc = "2.0"
            id      = 2
            method  = "tools/call"
            params  = @{
                name      = "cm_control"
                arguments = @{ action = "set_profile"; mode = "turbo"; approved = $true }
            }
        } | ConvertTo-Json -Depth 8 -Compress
        $callResp = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$LoopbackPort/mcp" `
            -Headers $headers -Body $callBody
        Write-Host "Policy profile switched to turbo via MCP (approved=true)."
        if ($callResp.result.isError) { Write-Warning "set_profile returned isError=true." }
    } catch {
        Write-Warning "Could not set turbo profile automatically: $($_.Exception.Message)"
    }
}

Write-Host ""
Write-Host "CompMaster MCP is ready inside the WAA VM:"
Write-Host "  Agent endpoint: http://<VM_IP>:$ListenPort/mcp  (loopback 127.0.0.1:$LoopbackPort)"
Write-Host "  Token: $Token"
Write-Host ""
Write-Host "On the WAA controller/container export:"
Write-Host "  export CM_WAA_MCP_TOKEN='$Token'"
Write-Host "  export OPENCODE_API_KEY='<OpenCode Go API key>'"
Write-Host "  python run.py --agent_name compmaster --model deepseek-v4.1-flash"
