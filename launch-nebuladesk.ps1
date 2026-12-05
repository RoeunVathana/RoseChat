$ErrorActionPreference = 'SilentlyContinue'
$AppDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $AppDir

$cloudAppUrl = "https://rosechat-production.up.railway.app/app"
$modeFile = Join-Path $AppDir "install_mode.txt"
$installMode = if (Test-Path $modeFile) { (Get-Content $modeFile -Raw).Trim().ToLower() } else { "auto" }
$uvicornExe = Join-Path $AppDir ".venv\Scripts\uvicorn.exe"
$hasLocalRuntime = Test-Path $uvicornExe

# 1. Express Cloud Mode: open immediately in <0.3s with ZERO server startup delay!
$appUrl = $cloudAppUrl
if ($installMode -ne "cloud" -and ($hasLocalRuntime -or $env:NEBULA_DESK_USE_CLOUD -eq "0")) {
    # Start Ollama AI runtime silently if installed and not already running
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

    # Check if local FastAPI server is already running
    $localHealth = $null
    try {
        $localHealth = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/health" -TimeoutSec 1
    } catch {}

    # Start local FastAPI server ONLY if .venv exists and server isn't up yet
    if (-not $localHealth -and $hasLocalRuntime) {
        Start-Process -FilePath $uvicornExe `
            -ArgumentList "main:app", "--host", "127.0.0.1", "--port", "8000" `
            -WorkingDirectory $AppDir `
            -WindowStyle Hidden

        # Wait up to 8 seconds ONLY when we started a local server
        for ($i = 0; $i -lt 32; $i++) {
            Start-Sleep -Milliseconds 250
            try {
                $localHealth = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/health" -TimeoutSec 1
                if ($localHealth) { break }
            } catch {}
        }
    }

    $localAiReady = $localHealth -and ($localHealth.ai_configured -eq $true)
    $localDatabaseReady = $localHealth -and ($localHealth.database -eq "connected")
    $useCloudFallback = $env:NEBULA_DESK_USE_CLOUD -ne "0"
    if ($localAiReady -and $localDatabaseReady) {
        $appUrl = "http://localhost:8000/app"
    } elseif (-not $useCloudFallback) {
        $appUrl = "http://localhost:8000/app"
    }
}

# 2. Dedicated RoseChatAI desktop browser profile for true standalone window & taskbar identity
$profileRoot = Join-Path $env:LOCALAPPDATA "RoseChatAI"
$profileDir = Join-Path $profileRoot "app-profile"
if (-not (Test-Path $profileDir)) {
    New-Item -ItemType Directory -Path $profileDir -Force | Out-Null
}

# 3. Launch native Chrome / Edge / Brave desktop app window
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
    Start-Process -FilePath $browser -ArgumentList @(
        "--app=$appUrl",
        "--user-data-dir=$profileDir",
        "--window-size=1360,860",
        "--no-first-run",
        "--no-default-browser-check",
        "--class=RoseChatAI"
    )
} else {
    Start-Process $appUrl
}
