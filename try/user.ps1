# Runs Python as an ordinary user, who is no administrator, with an interpreter that everybody can read
param([string]$Arguments)
$password = "Cs-" + [guid]::NewGuid().ToString("N").Substring(0, 9) + "!"
if (Test-Path C:\csci) { net user volunteer $password | Out-Null } else { net user volunteer $password /add | Out-Null }
$base = (& .venv\Scripts\python.exe -c "import sys; print(sys._base_executable)").Trim()
New-Item -ItemType Directory -Force C:\csci\tmp | Out-Null
icacls C:\csci /grant "volunteer:(OI)(CI)M" | Out-Null
if (-not (Test-Path C:\csci\venv)) {
  & $base -m venv C:\csci\venv
  & uv pip install -q --python C:\csci\venv\Scripts\python.exe ".[all]" pytest pytest-timeout hypothesis
  foreach ($part in "try", "tests", "examples", "docs") { Copy-Item -Recurse $part C:\csci\$part }
  Copy-Item pyproject.toml C:\csci\
}
$env:TEMP = "C:\csci\tmp"; $env:TMP = "C:\csci\tmp"; $env:USERNAME = "volunteer"
$env:USERPROFILE = "C:\csci\tmp"; $env:APPDATA = "C:\csci\tmp"; $env:LOCALAPPDATA = "C:\csci\tmp"
$secret = ConvertTo-SecureString $password -AsPlainText -Force
$who = New-Object System.Management.Automation.PSCredential("volunteer", $secret)
$started = Start-Process -FilePath C:\csci\venv\Scripts\python.exe -ArgumentList $Arguments -Credential $who -WorkingDirectory C:\csci `
  -RedirectStandardOutput C:\csci\out.txt -RedirectStandardError C:\csci\err.txt -PassThru -Wait -LoadUserProfile
Get-Content C:\csci\out.txt
Get-Content C:\csci\err.txt
"exit $($started.ExitCode)"
exit $started.ExitCode
