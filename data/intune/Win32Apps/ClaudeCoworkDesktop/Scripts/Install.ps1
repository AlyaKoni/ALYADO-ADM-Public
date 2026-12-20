#Requires -Version 2.0

<#
    Copyright (c) Alya Consulting, 2019-2026

    This file is part of the Alya Base Configuration.
    https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration
    The Alya Base Configuration is free software: you can redistribute it
    and/or modify it under the terms of the GNU General Public License as
    published by the Free Software Foundation, either version 3 of the
    License, or (at your option) any later version.
    Alya Base Configuration is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of 
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General
    Public License for more details: https://www.gnu.org/licenses/gpl-3.0.txt

    Diese Datei ist Teil der Alya Basis Konfiguration.
    https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration
    Die Alya Basis Konfiguration ist eine Freie Software: Sie können sie unter den
    Bedingungen der GNU General Public License, wie von der Free Software
    Foundation, Version 3 der Lizenz oder (nach Ihrer Wahl) jeder neueren
    veröffentlichten Version, weiter verteilen und/oder modifizieren.
    Die Alya Basis Konfiguration wird in der Hoffnung, dass sie nützlich sein wird,
    aber OHNE JEDE GEWÄHRLEISTUNG, bereitgestellt; sogar ohne die implizite
    Gewährleistung der MARKTFÄHIGKEIT oder EIGNUNG FUER EINEN BESTIMMTEN ZWECK.
    Siehe die GNU General Public License fuer weitere Details:
    https://www.gnu.org/licenses/gpl-3.0.txt


    History:
    Date       Author               Description
    ---------- -------------------- ----------------------------
    13.12.2026 Konrad Brunner       Initial Version

#>

<#
.SYNOPSIS
Enables the Windows feature VirtualMachinePlatform required by Claude Cowork and marks the add-on as installed.

.DESCRIPTION
The Install.ps1 script checks if it is running in a 64-bit PowerShell process and relaunches itself in 64-bit mode if not. It enables the VirtualMachinePlatform Windows optional feature (with parent features, -NoRestart) which Claude Cowork needs for its local virtual machine. When a restart is required the script returns 3010 (softReboot) so Intune schedules a controlled restart; the feature takes effect after the reboot. The Claude Desktop MSIX itself is never touched here - it is installed by the dependency package ClaudeDesktop (autoInstall). A registry marker under HKLM\SOFTWARE\AlyaConsulting\IntuneApps\ClaudeCoworkDesktop records the add-on and coordinates the shared MSIX uninstall. Logging is created in the AlyaConsulting logs folder under ProgramData.

.INPUTS
None. The script does not take pipeline input.

.OUTPUTS
Integer. Returns a process exit code: 0 success, 3010 success with soft reboot, -1 error.

.EXAMPLE
PS> .\Install.ps1

.NOTES
Copyright          : (c) Alya Consulting, 2019-2026
Author             : Konrad Brunner
License            : GNU General Public License v3.0 or later (https://www.gnu.org/licenses/gpl-3.0.txt)
Base Configuration : https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration.
#>

[CmdletBinding()]
Param(
)

$exitCode = 0
$AlyaTimeString = (Get-Date).ToString("yyyyMMddHHmmssfff")
$AlyaScriptName = Split-Path $PSCommandPath -Leaf
$AlyaScriptDir = Split-Path $PSCommandPath -Parent

if (![System.Environment]::Is64BitProcess)
{
    Write-Host "Launching 64bit PowerShell"
    $arguments = ""
    foreach($key in $MyInvocation.BoundParameters.keys)
    {
        switch($MyInvocation.BoundParameters[$key].GetType().Name)
        {
            "SwitchParameter" {if($MyInvocation.BoundParameters[$k].IsPresent) { $arguments += "-$key " } }
            "String"          { $arguments += "-$key `"$($MyInvocation.BoundParameters[$key])`" " }
            "Int32"           { $arguments += "-$key $($MyInvocation.BoundParameters[$key]) " }
            "Boolean"         { $arguments += "-$key `$$($MyInvocation.BoundParameters[$key]) " }
        }
    }
    $sysNativePowerShell = "$($PSHOME.ToLower().Replace("syswow64", "sysnative"))\powershell.exe"
    $pinfo = New-Object System.Diagnostics.ProcessStartInfo
    $pinfo.FileName = $sysNativePowerShell
    $pinfo.Arguments = "-ex bypass -file `"$PSCommandPath`" $arguments"
    $pinfo.RedirectStandardError = $true
    $pinfo.RedirectStandardOutput = $true
    $pinfo.CreateNoWindow = $true
    $pinfo.UseShellExecute = $false
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $pinfo
    $p.Start() | Out-Null
    $stdout = $p.StandardOutput.ReadToEnd()
    if (-Not [string]::IsNullOrEmpty($stdout)) { Write-Host $stdout }
    $stderr = $p.StandardError.ReadToEnd()
    if (-Not [string]::IsNullOrEmpty($stderr)) { Write-Error $stderr }
    $exitCode = $p.ExitCode
}
else
{
    Start-Transcript -Path "C:\ProgramData\AlyaConsulting\Logs\$($AlyaScriptName)-ClaudeCoworkDesktop-$($AlyaTimeString).log" -Force

    $featureName = "VirtualMachinePlatform"
    $markerKey = "HKLM:\SOFTWARE\AlyaConsulting\IntuneApps\ClaudeCoworkDesktop"

    function Set-ClaudeAppMarker
    {
        param([string]$MarkerKey, [string]$Version)
        if (-Not (Test-Path $MarkerKey))
        {
            $null = New-Item -Path $MarkerKey -Force
        }
        Set-ItemProperty -Path $MarkerKey -Name "Version" -Value $Version
        Set-ItemProperty -Path $MarkerKey -Name "InstalledOn" -Value (Get-Date).ToString("o")
    }

    try
    {
        $ErrorActionPreference = "Stop"

        # --- Alya Install Diagnostics: preflight ---
        $alyaDiagHelper = Join-Path $AlyaScriptDir "AlyaInstallDiagnostics.ps1"
        if (Test-Path $alyaDiagHelper)
        {
            . $alyaDiagHelper
            $alyaPreflightExitCode = Invoke-AlyaInstallPreflight -Mode Install -InstallerType Script -ScriptDir $AlyaScriptDir
            if ($alyaPreflightExitCode -ne 0)
            {
                Write-AlyaInstallDiagnostics -Mode Install -ExitCode $alyaPreflightExitCode -InstallerType Script -ScriptDir $AlyaScriptDir
                $exitCode = $alyaPreflightExitCode
                Stop-Transcript
                exit $exitCode
            }
        }

        $feature = Get-WindowsOptionalFeature -Online -FeatureName $featureName
        if ($feature.State -eq "Enabled")
        {
            Write-Host "Feature $featureName is already enabled. Nothing to do."
            $exitCode = 0
        }
        else
        {
            Write-Host "Enabling feature $featureName (with parent features, no automatic restart)."
            $result = Enable-WindowsOptionalFeature -Online -FeatureName $featureName -All -NoRestart
            if ($result.RestartNeeded)
            {
                Write-Host "Feature enabled. A restart is required - returning 3010 (softReboot)."
                $exitCode = 3010
            }
            else
            {
                Write-Host "Feature enabled. No restart required."
                $exitCode = 0
            }
        }

        # Marker is written before the reboot so detection is green right after it.
        Set-ClaudeAppMarker -MarkerKey $markerKey -Version "1.0.0"
        Write-Host "Install complete."
    }
    catch
    {
        try { Write-Error ($_.Exception | ConvertTo-Json -Depth 1) -ErrorAction Continue } catch {}
        Write-Error ($_.Exception) -ErrorAction Continue
        $exitCode = -1
    }

    # --- Alya Install Diagnostics: failure diagnostics ---
    if ((Get-Command Write-AlyaInstallDiagnostics -ErrorAction SilentlyContinue) -and ($exitCode -notin @(0, 1707, 3010, 1641)))
    {
        Write-AlyaInstallDiagnostics -Mode Install -ExitCode $exitCode -InstallerType Script -ScriptDir $AlyaScriptDir
    }

    Stop-Transcript
}

exit $exitCode
