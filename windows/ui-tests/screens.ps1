# Drives the built app through its main screens and photographs each one. Nothing is sent.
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

$UIA = [Windows.Automation.AutomationElement]
function Find($name, $pattern, $seconds = 15) {
  $scope = [Windows.Automation.TreeScope]::Descendants
  $condition = New-Object Windows.Automation.PropertyCondition $UIA::NameProperty, $name
  for ($i = 0; $i -lt $seconds * 4; $i++) {
    if ($process.HasExited) { throw "The app closed itself while looking for '$name'" }
    foreach ($element in $script:root.FindAll($scope, $condition)) {
      $found = $null
      if ($element.TryGetCurrentPattern($pattern::Pattern, [ref]$found)) { return $found }
    }
    Start-Sleep -Milliseconds 250
  }
  throw "Could not find '$name'"
}
function Open-Screen($name) { (Find $name ([Windows.Automation.SelectionItemPattern])).Select(); Start-Sleep 1 }
function Set-Field($name, $text) { (Find $name ([Windows.Automation.ValuePattern])).SetValue($text) }
function Press($name) { (Find $name ([Windows.Automation.InvokePattern])).Invoke() }

function Start-App($appearance) {
  $settings = "$env:LOCALAPPDATA\Mailbench\settings.json"
  New-Item -ItemType Directory -Force (Split-Path $settings) | Out-Null
  "{`"Appearance`":$appearance,`"SaveHistory`":true}" | Set-Content -Encoding ascii $settings
  $script:process = Start-Process $App -PassThru
  for ($i = 0; $i -lt 60; $i++) {
    Start-Sleep -Milliseconds 500; $process.Refresh()
    if ($process.HasExited) { throw "The app exited with code $($process.ExitCode)" }
    if ($process.MainWindowHandle -and $process.MainWindowHandle -ne [IntPtr]::Zero) { break }
  }
  if (-not $process.MainWindowHandle) { throw 'No window appeared' }
  [void][Native]::SetForegroundWindow($process.MainWindowHandle)
  $script:root = $UIA::FromHandle($process.MainWindowHandle)
  Start-Sleep 3
}
function Stop-App { if ($process -and -not $process.HasExited) { $process.Kill(); $process.WaitForExit() } }

$App = (Resolve-Path $App).Path
$engine = Join-Path (Split-Path $App) 'engine\mailbench.exe'
$env:MAILBENCH_CONFIG_DIR = Join-Path ([IO.Path]::GetTempPath()) "mailbench-ui-$PID"
try { Set-DisplayResolution -Width 1920 -Height 1080 -Force } catch { Write-Host "Display size unchanged: $_" }
$server = Start-Process python -ArgumentList "$PSScriptRoot\smtp.py" -PassThru -WindowStyle Hidden
try {
  Start-Sleep 2
  & $engine smtp test 127.0.0.1:2525 --tls-mode off --save --quiet
  # Exit code 2 is the expected warning about an unencrypted session.
  if ($LASTEXITCODE -ne 2) { throw 'The sample SMTP session failed' }
  $profile = Join-Path $env:TEMP 'lab.toml'
  "name = `"lab`"`ndomain = `"example.com`"`n[smtp]`nhost = `"127.0.0.1`"`nport = 2525`nehlo = `"mailbench.local`"`ntls = `"off`"`nno_verify = false`ntimeout_secs = 10" | Set-Content -Encoding ascii $profile
  & $engine profile import $profile --quiet
  if ($LASTEXITCODE) { & $engine profile import $profile; throw 'The sample profile was rejected' }

  Start-App 0
  Save-Screen '0-empty'
  Set-Field 'Domain' 'example.com'
  Press 'Run'
  [void](Find 'JSON' ([Windows.Automation.SelectionItemPattern]) 40)
  Start-Sleep 1
  Save-Screen '1-domain-check-dark'
  Open-Screen 'Send Test Message'
  Set-Field 'Server' 'mail.example.com:587'
  Set-Field 'From' 'sender@example.com'
  Set-Field 'To' 'recipient@example.com'
  Start-Sleep 1
  Save-Screen '3-send-dark'
  Press 'Preview'
  [void](Find 'JSON' ([Windows.Automation.SelectionItemPattern]))
  Start-Sleep 1
  Save-Screen '3-send-preview-dark'
  Open-Screen 'DMARC'; Press 'Run'
  [void](Find 'JSON' ([Windows.Automation.SelectionItemPattern]) 40)
  Start-Sleep 1
  Save-Screen '5-dmarc-dark'
  Open-Screen 'Message Inspector'; Save-Screen '6-message-dark'
  Open-Screen 'Bounce Explainer'; Set-Field 'Error' '550 5.7.26 This mail is unauthenticated'; Press 'Run'
  [void](Find 'JSON' ([Windows.Automation.SelectionItemPattern]) 40)
  Start-Sleep 1; Save-Screen '10-bounce-dark'
  Open-Screen 'Record Builder'; Press 'Run'
  [void](Find 'JSON' ([Windows.Automation.SelectionItemPattern]) 40)
  Start-Sleep 1; Save-Screen '11-records-dark'
  Open-Screen 'Test Server'; Save-Screen '12-test-server-dark'
  Open-Screen 'Compare Messages'; Save-Screen '13-compare-dark'
  Open-Screen 'History'; Start-Sleep 2
  Open-Screen '127.0.0.1:2525, 1 warning'
  Save-Screen '4-history-dark'
  Press 'Delete'
  Start-Sleep 1
  Save-Screen '4-history-delete-dark'
  $yes = $root.FindFirst([Windows.Automation.TreeScope]::Descendants, (New-Object Windows.Automation.PropertyCondition $UIA::AutomationIdProperty, 'PrimaryButton'))
  $yes.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()
  Start-Sleep 3
  Save-Screen '4-history-after-delete-dark'
  Open-Screen 'Profiles'; Start-Sleep 1; Press 'Run lab'; Start-Sleep 5; Save-Screen '7-profiles-dark'
  Open-Screen 'Settings'; Start-Sleep 3; Save-Screen '8-settings-dark'
  Stop-App

  Start-App 1
  Set-Field 'Domain' 'example.com'
  Press 'Run'
  [void](Find 'JSON' ([Windows.Automation.SelectionItemPattern]) 40)
  Start-Sleep 1
  Save-Screen '2-domain-check-light'
  Open-Screen 'Send Test Message'; Save-Screen '3-send-light'
  $window = $root.GetCurrentPattern([Windows.Automation.WindowPattern]::Pattern)
  $window.SetWindowVisualState('Maximized'); Start-Sleep 2
  Open-Screen 'Settings'; Start-Sleep 2; Save-Screen '8-settings-wide-light'
  Open-Screen 'Domain Check'; Save-Screen '2-domain-check-wide-light'
  $window.SetWindowVisualState('Normal'); Start-Sleep 2
  Open-Screen 'Domain Check'
  $root.GetCurrentPattern([Windows.Automation.TransformPattern]::Pattern).Resize(700, 830)
  Start-Sleep 2
  Save-Screen '9-narrow-light'
} catch {
  if ($process -and -not $process.HasExited) { try { Save-Screen 'failure' } catch { } }
  Get-Content "$env:LOCALAPPDATA\Mailbench\errors.log" -ErrorAction SilentlyContinue | Write-Host
  throw
} finally {
  Stop-App
  $server.Kill()
}
