# Builds dist\Mailbench: the Windows app with the mailbench engine beside it.
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot)
function Invoke-Checked([scriptblock]$command) { & $command; if ($LASTEXITCODE) { throw "Failed: $command" } }
Invoke-Checked { cargo build --locked --release -p mailbench }
if (Test-Path dist\Mailbench) { Remove-Item -Recurse dist\Mailbench }
Invoke-Checked { dotnet publish windows\Mailbench -c Release -o dist\Mailbench }
Copy-Item target\release\mailbench.exe dist\Mailbench
Write-Host 'Built dist\Mailbench (not signed)'
