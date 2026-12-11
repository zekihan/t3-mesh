#Requires -RunAsAdministrator
# Install the t3-mesh agent as a Windows service. Run from an elevated PowerShell
# (Windows PowerShell 5.1 or PowerShell 7).
#
# usage: install.ps1 -Binary <path> -Version <vX.Y.Z> [-Name agent-<machine>] [-Hub <host>]
#
# Creates %ProgramData%\t3-mesh, stages the binary as the first known-good
# release, writes agent.yaml if absent, registers the t3-mesh-agent service
# (virtual account NT SERVICE\t3-mesh-agent, restarted by the service manager on
# any non-zero exit), the fallback scheduled task and the direct-port firewall
# rule, and starts the service once the machine is enrolled. After this the agent
# updates itself. A fresh install is not started until it is enrolled:
#   & "$env:ProgramData\t3-mesh\install\known-good\t3-mesh-agent.exe" `
#     enroll --config "$env:ProgramData\t3-mesh\agent.yaml" --token <token>
#   Start-Service t3-mesh-agent
param(
  [Parameter(Mandatory)][string]$Binary,
  [Parameter(Mandatory)][string]$Version,
  [string]$Name,
  [string]$Hub = 'mesh.noqer.com'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($Version -notmatch '^v\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$') { throw "invalid version: $Version" }
if (-not (Test-Path -LiteralPath $Binary -PathType Leaf)) { throw "not a file: $Binary" }
if (-not $Name) { $Name = 'agent-' + $env:COMPUTERNAME.ToLowerInvariant() }

$service = 't3-mesh-agent'
$account = "NT SERVICE\$service"
$base = Join-Path $env:ProgramData 't3-mesh'
$install = Join-Path $base 'install'
$state = Join-Path $base 'state'
$identity = Join-Path $base 'identity'
$config = Join-Path $base 'agent.yaml'
$versionDir = Join-Path $install "versions\$Version"
$exe = 't3-mesh-agent.exe'
$installer = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

# Run a native command and fail on a non-zero exit.
function Invoke-Native {
  param([Parameter(Mandatory)][string]$File, [Parameter(ValueFromRemainingArguments)][string[]]$Arguments)
  $output = & $File @Arguments 2>&1
  if ($LASTEXITCODE -ne 0) { throw "$File $($Arguments -join ' ') failed ($LASTEXITCODE): $output" }
}

$existing = Get-Service -Name $service -ErrorAction SilentlyContinue
if ($existing -and $existing.Status -ne 'Stopped') {
  Stop-Service -Name $service
}

foreach ($dir in @($base, (Join-Path $install 'versions'), $versionDir, $state, $identity,
    (Join-Path $base 'run'), (Join-Path $base 'logs'))) {
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
}
Copy-Item -LiteralPath $Binary -Destination (Join-Path $versionDir $exe) -Force

if (Test-Path -LiteralPath (Join-Path $install 'known-good')) {
  Write-Host "existing install found: staged $Version but left the links alone (the agent updates itself)"
} else {
  # previous-good equal to known-good makes the fallback a no-op until the first update.
  foreach ($link in 'current', 'known-good', 'previous-good') {
    New-Item -ItemType Junction -Path (Join-Path $install $link) -Target $versionDir | Out-Null
  }
}

if (-not (Test-Path -LiteralPath $config)) {
  $template = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'agent.yaml.example')
  $rendered = $template.Replace('@NAME@', $Name).Replace('@HUB@', $Hub).Replace('@BASE@', $base)
  [IO.File]::WriteAllText($config, $rendered)
  Write-Host "wrote $config (edit links/direct for this machine)"
}

$binPath = '"{0}" launcher --config "{1}"' -f (Join-Path $install "known-good\$exe"), $config
if ($existing) {
  # Windows PowerShell mangles the quotes of a native argument, so set the image
  # path in the registry rather than through sc.exe.
  Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$service" -Name ImagePath -Value $binPath
} else {
  New-Service -Name $service -BinaryPathName $binPath -DisplayName 't3-mesh agent' `
    -Description 'mTLS tunnels between T3 Code machines and the homelab' `
    -StartupType Automatic | Out-Null
}
# A virtual account needs the service SID before the service can log on as it.
Invoke-Native sc.exe sidtype $service unrestricted
Invoke-Native sc.exe config $service "obj=" $account
# Restart on every non-zero exit, a promotion included (the launcher exits so the
# service manager starts the new known-good). The fallback task covers a launcher
# that keeps failing.
Invoke-Native sc.exe failure $service "reset=" 86400 "actions=" 'restart/5000/restart/5000/restart/30000'
Invoke-Native sc.exe failureflag $service 1

# Administrators and SYSTEM own everything. The service reads the configuration
# and writes its state, identity, install layout, socket and logs. The installing
# user may read the configuration and the install (for status) and use the socket.
Invoke-Native icacls.exe $base /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "${account}:(OI)(CI)RX" "*${installer}:(OI)(CI)RX"
foreach ($dir in 'install', 'state', 'run', 'logs') {
  Invoke-Native icacls.exe (Join-Path $base $dir) /grant:r "${account}:(OI)(CI)M"
}
# Only the service, SYSTEM and Administrators may read the key.
Invoke-Native icacls.exe $identity /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "${account}:(OI)(CI)M"
Invoke-Native icacls.exe (Join-Path $base 'run') /grant:r "*${installer}:(OI)(CI)M"

$fallbackArgs = 'fallback --install-dir "{0}" --heartbeat "{1}" --heartbeat-max-age 5m --service {2}' -f `
  $install, (Join-Path $state 'launcher-heartbeat'), $service
Register-ScheduledTask -TaskName "$service-fallback" -Force `
  -Description 'Repoint the t3-mesh agent at previous-good when its launcher keeps failing' `
  -Action (New-ScheduledTaskAction -Execute (Join-Path $install "previous-good\$exe") -Argument $fallbackArgs) `
  -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5)) `
  -Principal (New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest) `
  -Settings (New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 2)) | Out-Null

# The direct (27400) and device (27443) listeners bind only LAN addresses.
$rule = "$service-direct"
if (-not (Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue)) {
  New-NetFirewallRule -Name $rule -DisplayName 't3-mesh agent direct and device ports' `
    -Direction Inbound -Protocol TCP -LocalPort 27400, 27443 -RemoteAddress LocalSubnet `
    -Profile Private, Domain -Action Allow | Out-Null
}

$current = Join-Path $install 'current'
$path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
if (($path -split ';') -notcontains $current) {
  [Environment]::SetEnvironmentVariable('Path', "$path;$current", 'Machine')
  Write-Host "added $current to the machine PATH (open a new shell for t3-mesh-agent status)"
}

if (Get-ChildItem -LiteralPath $identity -Force | Select-Object -First 1) {
  Start-Service -Name $service
  Write-Host "installed t3-mesh-agent $Version as $Name and started it"
} else {
  Write-Host "installed t3-mesh-agent $Version as $Name; not started, no identity yet. Enroll, then: Start-Service $service"
}
