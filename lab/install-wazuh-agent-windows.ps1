# Install and enrol a Wazuh agent on the Windows lab VM. Run in an elevated PowerShell:
#   .\install-wazuh-agent-windows.ps1 -Manager 192.168.56.5 [-Name windows-agent]
param(
    [Parameter(Mandatory = $true)][string]$Manager,
    [string]$Name = $env:COMPUTERNAME,
    [string]$Version = "4.9.2-1"   # keep in line with the manager version
)
$ErrorActionPreference = "Stop"

$msi = Join-Path $env:TEMP "wazuh-agent-$Version.msi"
Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-$Version.msi" -OutFile $msi
Start-Process msiexec.exe -Wait -ArgumentList "/i `"$msi`" /q WAZUH_MANAGER=`"$Manager`" WAZUH_AGENT_NAME=`"$Name`""

# Allow the SentinelProof policy (pushed from the manager) to run command checks.
$opts = "C:\Program Files (x86)\ossec-agent\local_internal_options.conf"
if (-not (Select-String -Path $opts -Pattern '^sca.remote_commands=1' -Quiet -ErrorAction SilentlyContinue)) {
    Add-Content -Path $opts -Value "sca.remote_commands=1"
}

Start-Service WazuhSvc
Get-Service WazuhSvc
Write-Host "Agent '$Name' enrolled to $Manager. It should appear as 'active' in the Wazuh dashboard."
