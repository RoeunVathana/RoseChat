$ErrorActionPreference = 'SilentlyContinue'
$AppDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $AppDir

# 1. Start Ollama AI runtime silently if installed and not already running
$ollamaExe = Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama.exe"
if (-not (Test-Path $ollamaExe)) {
    $cmd = Get-Command ollama -ErrorAction SilentlyContinue
    if ($cmd) { $ollamaExe = $cmd.Source }
}
if ($ollamaExe -and (Test-Path $ollamaExe)) {
    $ollamaRunning = $false
    try {
        Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags" -TimeoutSec 1 | Out-Null
        $ollamaRunning = $true
    } catch {}
    if (-not $ollamaRunning) {
        Start-Process -FilePath $ollamaExe -ArgumentList "serve" -WindowStyle Hidden
    }
}

# 2. Start NebulaDesk FastAPI server silently if not already listening on port 8000
$serverUp = $false
try {
    Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/health" -TimeoutSec 1 | Out-Null
    $serverUp = $true
} catch {}

if (-not $serverUp) {
    $uvicornExe = Join-Path $AppDir ".venv\Scripts\uvicorn.exe"
    if (Test-Path $uvicornExe) {
        Start-Process -FilePath $uvicornExe `
            -ArgumentList "main:app", "--host", "127.0.0.1", "--port", "8000" `
            -WorkingDirectory $AppDir `
            -WindowStyle Hidden
    }
    # Wait up to 8 seconds for server startup
    for ($i = 0; $i -lt 32; $i++) {
        Start-Sleep -Milliseconds 250
        try {
            Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/health" -TimeoutSec 1 | Out-Null
            break
        } catch {}
    }
}

# 3. Choose the best AI endpoint before opening the desktop window.
# A packaged installer never contains a private provider key. When the local
# install has no configured provider, open the hosted app so users can use the
# server-side provider securely. Developers can force local mode with
# NEBULA_DESK_USE_CLOUD=0.
$cloudAppUrl = "https://rosechat-production.up.railway.app/app"
$localHealth = $null
try {
    $localHealth = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/health" -TimeoutSec 2
} catch {}

$localAiReady = $localHealth -and ($localHealth.ai_configured -eq $true)
$localDatabaseReady = $localHealth -and ($localHealth.database -eq "connected")
$useCloud = $env:NEBULA_DESK_USE_CLOUD -ne "0"
if ($useCloud -and (-not $localAiReady -or -not $localDatabaseReady)) {
    $appUrl = $cloudAppUrl
} else {
    $appUrl = "http://localhost:8000/app"
}
$browserCandidates = @(
    "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
    "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
    "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe",
    "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
    "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
    "$env:ProgramFiles\BraveSoftware\Brave-Browser\Application\brave.exe",
    "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\Application\brave.exe"
)

$browser = $browserCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($browser) {
    Start-Process -FilePath $browser -ArgumentList "--app=$appUrl", "--window-size=1320,860"
} else {
    Start-Process $appUrl
}

