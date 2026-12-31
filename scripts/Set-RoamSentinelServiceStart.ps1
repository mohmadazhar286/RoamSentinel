<#
Keeps the RoamSentinel service running after a restart of the PC.

Windows gives a service 30 seconds to answer when it starts. RoamSentinel missed that on 24 and 26 December 2026, the second
time with a delayed start already set, and then stayed down: the service's recovery settings restart it after a crash, not
after a start that timed out. This script:
  1. sets the service to a delayed automatic start;
  2. registers the task "RoamSentinel service start", which runs "sc.exe start RoamSentinel" as SYSTEM 4 minutes after a
     restart and every 10 minutes. A running service ignores it.
To keep the service stopped on purpose, disable it: Set-Service RoamSentinel -StartupType Disabled. The task then does nothing.

  .\scripts\Set-RoamSentinelServiceStart.ps1            set both (safe to repeat)
  .\scripts\Set-RoamSentinelServiceStart.ps1 -Remove    remove the task only
  .\scripts\Set-RoamSentinelServiceStart.ps1 -WhatIf    show what would change
#>
[CmdletBinding(SupportsShouldProcess)]
param([switch]$Remove)

#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"
$serviceName = "RoamSentinel"
$taskName = "RoamSentinel service start"

if ($Remove) {
    if ((Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) -and
        $PSCmdlet.ShouldProcess($taskName, "Remove scheduled task")) {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    }
    return
}

if (-not (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) {
    throw "The service $serviceName is not installed."
}

if ($PSCmdlet.ShouldProcess($serviceName, "Set delayed automatic start")) {
    & sc.exe config $serviceName start= delayed-auto | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Setting the delayed start failed (sc.exe exit $LASTEXITCODE)." }
}

$action = New-ScheduledTaskAction `
    -Execute (Join-Path $env:SystemRoot "System32\sc.exe") `
    -Argument "start $serviceName"
$afterRestart = New-ScheduledTaskTrigger -AtStartup
$afterRestart.Delay = "PT4M"
$repeat = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 10)
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 5)

if ($PSCmdlet.ShouldProcess($taskName, "Register scheduled task")) {
    Register-ScheduledTask `
        -TaskName $taskName `
        -Description "Starts the RoamSentinel service when it is not running. Disable the service to keep it stopped." `
        -Action $action `
        -Trigger $afterRestart, $repeat `
        -Principal $principal `
        -Settings $settings `
        -Force | Out-Null
    Write-Host "The service starts delayed, and the task '$taskName' starts it again within 10 minutes if it is down."
}
