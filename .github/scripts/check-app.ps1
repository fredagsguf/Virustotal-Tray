# Runs the app on real Windows. The release build must start, hide and come back. The dev build
# scans sample files against the mock API, so no key or quota is used.
param([string]$Release, [string]$Dev, [string]$Out)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force $Out | Out-Null
Add-Type -AssemblyName System.Drawing
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class Win {
    [StructLayout(LayoutKind.Sequential)] public struct Rect { public int Left, Top, Right, Bottom; }
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindow(string cls, IntPtr title);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr w);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr w, out Rect r);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr w, uint m, IntPtr a, IntPtr b);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint f, int x, int y, int d, IntPtr e);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
}
'@
[Win]::SetProcessDPIAware() | Out-Null

function Window { [Win]::FindWindow('VirusTotalTray.Window', [IntPtr]::Zero) }
function Wait-For([string]$What, [scriptblock]$Test, [int]$Seconds = 20) {
    for ($i = 0; $i -lt $Seconds * 5; $i++) {
        if (& $Test) { Write-Host "ok: $What"; return }
        Start-Sleep -Milliseconds 200
    }
    Save-Screen 'failed'
    throw "Timed out: $What"
}
function Save-Screen([string]$Name) {
    Start-Sleep -Milliseconds 800
    $r = New-Object Win+Rect
    [Win]::GetWindowRect((Window), [ref]$r) | Out-Null
    $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    $image = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($image)
    $g.CopyFromScreen(0, 0, 0, 0, $image.Size)
    $image.Save((Join-Path (Resolve-Path $Out) "$Name.png"))
    Write-Host "$Name.png: window $($r.Left),$($r.Top) to $($r.Right),$($r.Bottom), screen $($b.Width)x$($b.Height)"
}
Add-Type -AssemblyName System.Windows.Forms
# $X counts from the left edge of the window, or from the right edge if negative.
function Click([int]$X, [int]$Y, [switch]$Right) {
    $r = New-Object Win+Rect
    [Win]::GetWindowRect((Window), [ref]$r) | Out-Null
    $left = if ($X -lt 0) { $r.Right + $X } else { $r.Left + $X }
    [Win]::SetCursorPos($left, $r.Top + $Y) | Out-Null
    Start-Sleep -Milliseconds 200
    $down, $up = if ($Right) { 8, 16 } else { 2, 4 }
    [Win]::mouse_event($down, 0, 0, 0, [IntPtr]::Zero)
    [Win]::mouse_event($up, 0, 0, 0, [IntPtr]::Zero)
    Start-Sleep -Milliseconds 500
}
function Set-Theme([int]$Light) {
    $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize'
    New-Item -Force $key | Out-Null
    Set-ItemProperty $key AppsUseLightTheme $Light -Type DWord
}
function Stop-App([System.Diagnostics.Process]$App) {
    Stop-Process $App -Force
    $App.WaitForExit()
}

$settings = "$env:APPDATA\VirusTotal-Tray"
$data = "$env:LOCALAPPDATA\VirusTotal-Tray"
$log = "$data\tray.log"

# ---- release build ----
Set-Theme 0
$app = Start-Process $Release -PassThru
Wait-For 'the window opens' { [Win]::IsWindowVisible((Window)) }
Save-Screen '1-first-run'
[Win]::PostMessage((Window), 0x10, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
Wait-For 'closing hides the window' { -not [Win]::IsWindowVisible((Window)) }
if ($app.HasExited) { throw 'Closing the window ended the app' }
$app.Refresh()
Write-Host "private memory while hidden: $([math]::Round($app.PrivateMemorySize64 / 1MB, 1)) MB"
Start-Process $Release -Wait
Wait-For 'a second start opens the first' { [Win]::IsWindowVisible((Window)) }
Stop-App $app

# ---- scans against the mock API ----
New-Item -ItemType Directory -Force $settings | Out-Null
# A plain key, as an old version stored it. The app must encrypt it.
'{"apiKey":"0123456789abcdef0123456789abcdef","watchDownloads":true,"notifyFlagged":true}' | Set-Content "$settings\settings.json"
$files = Join-Path $env:RUNNER_TEMP 'samples'
New-Item -ItemType Directory -Force $files | Out-Null
# The mock decides by the first digit of the hash.
function New-Sample([string]$Path, [string]$Digits) {
    for ($i = 0; ; $i++) {
        [IO.File]::WriteAllText($Path, "sample $i")
        if ($Digits.Contains((Get-FileHash $Path).Hash.ToLower()[0])) { return $Path }
    }
}
$samples = @(
    (New-Sample "$files\quarterly report.xlsx" '89ab'),
    (New-Sample "$files\crack-keygen.exe" '67'),
    (New-Sample "$files\my-new-tool.exe" 'cdef'),
    (New-Sample "$files\invoice_final.pdf.exe" '012345')
)
$env:VT_TRAY_API = 'http://127.0.0.1:8099/api/v3'
$mock = Start-Process python -ArgumentList 'tools/mock_vt.py', '8099' -PassThru -WindowStyle Hidden
function Read-Scans { if (Test-Path "$data\history.json") { Get-Content "$data\history.json" -Raw } else { '' } }
try {
    $app = Start-Process $Dev -ArgumentList ($samples | ForEach-Object { "`"$_`"" }) -PassThru
    Wait-For 'the files are scanned' { (Read-Scans) -match 'invoice_final' -and (Read-Scans) -match 'wacatac' } 40
    if ((Get-Content "$settings\settings.json" -Raw) -match '0123456789abcdef') { throw 'The API key is still plain text' }
    Save-Screen '2-flagged'
    Click 200 250 -Right
    Click -69 16
    Save-Screen '3-maximized'
    Click -69 24
    Click -36 56
    Save-Screen '4-settings'
    Click 28 56

    $downloads = (New-Object -ComObject Shell.Application).Namespace('shell:Downloads').Self.Path
    New-Item -ItemType Directory -Force $downloads | Out-Null
    New-Sample "$downloads\from-the-browser.exe" '012345' | Out-Null
    Wait-For 'a new download is scanned' { (Read-Scans) -match 'from-the-browser' } 30
    Save-Screen '5-download'

    Stop-App $app
    Set-Theme 1
    $app = Start-Process $Dev -PassThru
    Wait-For 'the window opens in the light theme' { [Win]::IsWindowVisible((Window)) }
    [Win]::SetCursorPos(5, 5) | Out-Null
    Save-Screen '6-light'
    Click 200 16 -Right
    Save-Screen '7-window-menu'
    Stop-App $app
} finally {
    Stop-Process $mock -Force -ErrorAction SilentlyContinue
    if (Test-Path $log) { Write-Host '--- tray.log'; Get-Content $log }
}
