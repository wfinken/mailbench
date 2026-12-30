# Opens the built app and photographs it.
param([Parameter(Mandatory)][string]$App, [Parameter(Mandatory)][string]$Output)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing, UIAutomationClient, UIAutomationTypes
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class Native {
  public struct Rect { public int Left, Top, Right, Bottom; }
  [DllImport("dwmapi.dll")] public static extern int DwmGetWindowAttribute(IntPtr window, int attribute, out Rect value, int size);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr window);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
}
'@
[void][Native]::SetProcessDPIAware()
New-Item -ItemType Directory -Force $Output | Out-Null

function Save-Screen($name) {
  $process.Refresh()
  $rect = New-Object Native+Rect
  [void][Native]::DwmGetWindowAttribute($process.MainWindowHandle, 9, [ref]$rect, 16)
  $image = New-Object Drawing.Bitmap ($rect.Right - $rect.Left), ($rect.Bottom - $rect.Top)
  $graphics = [Drawing.Graphics]::FromImage($image)
  $graphics.CopyFromScreen($rect.Left, $rect.Top, 0, 0, $image.Size)
  $image.Save((Join-Path $Output "$name.png"))
  $graphics.Dispose(); $image.Dispose()
  Write-Host "Saved $name"
}

$process = Start-Process $App -PassThru
try {
  for ($i = 0; $i -lt 60 -and -not $process.MainWindowHandle; $i++) {
    Start-Sleep -Milliseconds 500; $process.Refresh()
    if ($process.HasExited) { throw "The app exited with code $($process.ExitCode)" }
  }
  if (-not $process.MainWindowHandle) { throw 'No window appeared' }
  [void][Native]::SetForegroundWindow($process.MainWindowHandle)
  Start-Sleep 3
  if ($process.HasExited) { throw 'The app closed itself' }
  Save-Screen 'window'
} catch {
  Get-Content "$env:LOCALAPPDATA\Mailbench\errors.log" -ErrorAction SilentlyContinue | Write-Host
  Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = (Get-Date).AddMinutes(-5) } -ErrorAction SilentlyContinue |
    Where-Object ProviderName -match 'NET Runtime|Application Error' | ForEach-Object { Write-Host $_.Message }
  throw
} finally {
  if (-not $process.HasExited) { $process.Kill() }
}
