#Requires -RunAsAdministrator
# Remove the t3-mesh agent service, its fallback task, firewall rule and PATH
# entry. The identity, state and configuration in %ProgramData%\t3-mesh stay
# unless -Purge is given.
#
# usage: uninstall.ps1 [-Purge]
param([switch]$Purge)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$service = 't3-mesh-agent'
$base = Join-Path $env:ProgramData 't3-mesh'
$current = Join-Path $base 'install\current'

if (Get-Service -Name $service -ErrorAction SilentlyContinue) {
  Stop-Service -Name $service -ErrorAction SilentlyContinue
  & sc.exe delete $service | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "sc.exe delete $service failed ($LASTEXITCODE)" }
}
Unregister-ScheduledTask -TaskName "$service-fallback" -Confirm:$false -ErrorAction SilentlyContinue
Remove-NetFirewallRule -Name "$service-direct" -ErrorAction SilentlyContinue

$path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
$kept = ($path -split ';') | Where-Object { $_ -and $_ -ne $current }
[Environment]::SetEnvironmentVariable('Path', ($kept -join ';'), 'Machine')

if ($Purge -and (Test-Path -LiteralPath $base)) {
  # Junctions first, so removing the tree never walks through them.
  foreach ($link in 'current', 'known-good', 'previous-good') {
    $p = Join-Path $base "install\$link"
    if (Test-Path -LiteralPath $p) { [IO.Directory]::Delete($p) }
  }
  Remove-Item -LiteralPath $base -Recurse -Force
  Write-Host "removed $base"
} else {
  Write-Host "removed the $service service; $base was kept (use -Purge to delete it)"
}
