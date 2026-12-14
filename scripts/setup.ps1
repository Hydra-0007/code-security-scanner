<#
    Code Security Scanner - setup.
    Start-Scanner.bat runs this script before every start. It only downloads what is
    missing, so later starts are quick.

    Everything is installed inside the tool folder:
      tools\uv            uv, which installs Python and the Python packages
      tools\python        a private copy of Python used only by this tool
      tools\opengrep      Opengrep scanner
      tools\betterleaks   Betterleaks scanner
      tools\osv-scanner   OSV-Scanner
      .venv               Python packages (FastAPI, python-docx, Bandit, Lizard, ...)
    Every download is checked against the SHA-256 value in tools-manifest.json.
    To uninstall, delete the tool folder.
#>
param(
    [string]$ManifestPath = ''
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'  # Invoke-WebRequest is much faster without the progress bar

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    # Newer PowerShell versions already use TLS 1.2 or later.
}

$OnWindows = ($env:OS -eq 'Windows_NT')
$Root = Split-Path -Parent $PSScriptRoot
$Tools = Join-Path $Root 'tools'
$Downloads = Join-Path $Tools '_downloads'
if (-not $ManifestPath) { $ManifestPath = Join-Path $Root 'tools-manifest.json' }

function Write-Step([string]$Text) { Write-Host ''; Write-Host "==> $Text" -ForegroundColor Cyan }
function Write-Ok([string]$Text) { Write-Host "    $Text" -ForegroundColor Green }
function Write-Note([string]$Text) { Write-Host "    $Text" -ForegroundColor Yellow }

function Stop-Setup([string]$Text) {
    Write-Host ''
    Write-Host "ERROR: $Text" -ForegroundColor Red
    exit 1
}

# Runs a program and returns its exit code. Output goes straight to the window.
function Invoke-Native([string]$Program, [string[]]$Arguments) {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $Program @Arguments | Out-Host
        return $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
}

function Get-VerifiedFile([string]$Url, [string]$Sha256, [string]$OutFile) {
    $attempt = 0
    while ($true) {
        $attempt += 1
        try {
            Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing
            break
        } catch {
            if ($attempt -ge 3) {
                Stop-Setup ("Could not download $Url`n       $($_.Exception.Message)`n" +
                    "       Check the internet connection (and any proxy or firewall), then run Start-Scanner.bat again.")
            }
            Write-Note "Download failed, trying again ($attempt of 3)..."
            Start-Sleep -Seconds (3 * $attempt)
        }
    }
    $actual = (Get-FileHash -LiteralPath $OutFile -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $Sha256.ToLowerInvariant()) {
        Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
        Stop-Setup ("The downloaded file failed its integrity check, so it was deleted: $Url`n" +
            "       Expected SHA-256 $Sha256`n       Received SHA-256 $actual")
    }
}

function Install-Tool([string]$Name, $Spec) {
    $dir = Join-Path $Tools $Name
    $exe = Join-Path $dir $Spec.exe
    $marker = Join-Path $dir '.version'
    if ((Test-Path -LiteralPath $exe) -and (Test-Path -LiteralPath $marker)) {
        if ((Get-Content -LiteralPath $marker -Raw).Trim() -eq $Spec.version) {
            Write-Ok "$Name $($Spec.version) is installed"
            return
        }
    }
    Write-Host "    Downloading $Name $($Spec.version) ..."
    New-Item -ItemType Directory -Force -Path $Downloads | Out-Null
    $fileName = ($Spec.url -split '/')[-1]
    $file = Join-Path $Downloads $fileName
    Get-VerifiedFile -Url $Spec.url -Sha256 $Spec.sha256 -OutFile $file

    if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    if ($fileName.EndsWith('.zip')) {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::ExtractToDirectory($file, $dir)
    } elseif ($fileName.EndsWith('.tar.gz')) {
        $code = Invoke-Native 'tar' @('-xzf', $file, '-C', $dir)
        if ($code -ne 0) { Stop-Setup "Could not unpack $fileName." }
    } else {
        Copy-Item -LiteralPath $file -Destination $exe
    }
    if (-not (Test-Path -LiteralPath $exe)) {
        # Some archives keep the program in a sub-folder: move that folder's files up.
        $found = Get-ChildItem -LiteralPath $dir -Recurse -File -Filter $Spec.exe | Select-Object -First 1
        if (-not $found) { Stop-Setup "$Name was downloaded, but $($Spec.exe) was not found in it." }
        Get-ChildItem -LiteralPath $found.DirectoryName -Force | Move-Item -Destination $dir -Force
    }
    if (-not $OnWindows) { & chmod +x $exe }
    Set-Content -LiteralPath $marker -Value $Spec.version -Encoding Ascii
    Remove-Item -LiteralPath $file -Force
    Write-Ok "$Name $($Spec.version) installed"
}

# ------------------------------------------------------------------ checks
Write-Step 'Checking this computer'
if (-not (Test-Path -LiteralPath $ManifestPath)) {
    Stop-Setup "tools-manifest.json is missing. Extract the whole ZIP file again."
}
$Manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
if (-not [Environment]::Is64BitOperatingSystem) { Stop-Setup 'This tool needs a 64-bit version of Windows.' }
Write-Ok "Tool folder: $Root"
if ($Root -match 'OneDrive') {
    Write-Note 'This folder is inside OneDrive, which will try to sync about 1 GB of tool files.'
    Write-Note 'Setup still works, but a folder such as C:\CodeScanner is better.'
}
if ($Root.Length -gt 100) {
    Write-Note "The folder path is long ($($Root.Length) characters). If a step fails, move the folder to C:\CodeScanner."
}
if ($Root -match '[^\x20-\x7E]') {
    Write-Note 'The folder path contains special characters. If a scanner fails, move the folder to C:\CodeScanner.'
}

# ------------------------------------------------------------------ downloads
Write-Step 'Scanners and helper programs'
foreach ($name in @('uv', 'opengrep', 'betterleaks', 'osv-scanner')) {
    Install-Tool $name $Manifest.tools.$name
}

Write-Step 'Python and Python packages'
$env:UV_PYTHON_INSTALL_DIR = Join-Path $Tools 'python'
$env:UV_CACHE_DIR = Join-Path $Tools 'uv-cache'
$env:UV_LINK_MODE = 'copy'
$uv = Join-Path (Join-Path $Tools 'uv') $Manifest.tools.uv.exe
Push-Location -LiteralPath $Root
try {
    $code = Invoke-Native $uv @('sync', '--frozen', '--no-dev', '--managed-python', '--python', $Manifest.python)
} finally {
    Pop-Location
}
if ($code -ne 0) {
    Stop-Setup "Installing Python or the Python packages failed (uv exit code $code). See the messages above."
}
Write-Ok 'Python packages are up to date'

# ------------------------------------------------------------------ self-test
Write-Step 'Checking the installation'
if ($OnWindows) {
    $python = Join-Path $Root '.venv\Scripts\python.exe'
} else {
    $python = Join-Path (Join-Path (Join-Path $Root '.venv') 'bin') 'python'
}
Push-Location -LiteralPath $Root
try {
    $code = Invoke-Native $python @('-m', 'scanner', 'check')
} finally {
    Pop-Location
}
if ($code -ne 0) { Stop-Setup 'Some parts are missing (see the list above). Run Start-Scanner.bat again.' }
if (Test-Path -LiteralPath $Downloads) { Remove-Item -LiteralPath $Downloads -Recurse -Force }
Write-Ok 'Setup complete'
exit 0
