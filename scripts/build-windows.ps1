# Builds dist\Mailbench: the Windows app with the mailbench engine inside it.
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot)
function Invoke-Checked([scriptblock]$command) { & $command; if ($LASTEXITCODE) { throw "Failed: $command" } }
Invoke-Checked { cargo build --locked --release -p mailbench }
if (Test-Path dist\Mailbench) { Remove-Item -Recurse dist\Mailbench }
Invoke-Checked { dotnet publish windows\Mailbench -c Release -o dist\Mailbench }
# The engine gets its own folder: Windows ignores case, so beside the app it would replace Mailbench.exe.
New-Item -ItemType Directory dist\Mailbench\engine | Out-Null
Copy-Item target\release\mailbench.exe dist\Mailbench\engine
Write-Host 'Built dist\Mailbench (not signed)'
