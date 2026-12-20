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
    13.12.2026 Konrad Brunner       Initial Version. Package presence check based on Anthropic's official Detect-Claude.ps1 (downloads.claude.ai/releases/enterprise/intune); marker and VirtualMachinePlatform feature checks added

#>

<#
.SYNOPSIS
Intune Win32 app detection script for the Claude Cowork add-on (ClaudeCoworkDesktop).

.DESCRIPTION
Reports the add-on as installed when the Alya Cowork marker exists, the VirtualMachinePlatform Windows feature is enabled and the Claude MSIX package is provisioned or registered for a person's account. The MSIX version baseline is enforced by the dependency package ClaudeDesktop (autoInstall); this script only checks package presence, so Claude's in-app auto-updater never breaks detection.

Detection contract (per Microsoft's Win32 app requirements):
  - App detected:      exit 0 AND write something to STDOUT
  - App not detected:  exit non-zero (or exit 0 with no output)

.INPUTS
None.

.OUTPUTS
String on STDOUT when detected; exit code 0 (detected) or 1 (not detected).

.EXAMPLE
PS> .\DetectionScript.ps1

.NOTES
Targets Windows PowerShell 5.1 (what the Intune Management Extension uses). Runs in the app install context (System). Matches the direct-download package identity (PackageFamilyName "Claude_pzs8sxrjxfjjc", pins Anthropic's signing publisher). The Microsoft Store build uses a different identity and is intentionally NOT matched.

Copyright          : (c) Alya Consulting, 2019-2026
Author             : Konrad Brunner
License            : GNU General Public License v3.0 or later (https://www.gnu.org/licenses/gpl-3.0.txt)
Base Configuration : https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration.
#>

$PackageName = "Claude"
$PublisherId = "pzs8sxrjxfjjc"
$PackageFamilyName = "${PackageName}_${PublisherId}"
$MarkerKey = "HKLM:\SOFTWARE\AlyaConsulting\IntuneApps\ClaudeCoworkDesktop"
$FeatureName = "VirtualMachinePlatform"

$ErrorActionPreference = "Stop"

# Relaunch in 64-bit PowerShell if started in a 32-bit host (the Intune Management
# Extension is 32-bit; Appx cmdlets are only reliable from native 64-bit PowerShell).
if ($env:PROCESSOR_ARCHITEW6432 -and -not [Environment]::Is64BitProcess)
{
    $sysnativePowerShell = Join-Path $env:windir "sysnative\WindowsPowerShell\v1.0\powershell.exe"
    if (Test-Path $sysnativePowerShell)
    {
        & $sysnativePowerShell -NoProfile -ExecutionPolicy Bypass -File $MyInvocation.MyCommand.Path
        exit $LASTEXITCODE
    }
}

function Test-ClaudePackagePresent
{
    # Any provisioned or person-registered copy of the Claude package counts;
    # the version baseline is enforced by the ClaudeDesktop dependency.
    try
    {
        $allUsers = @(Get-AppxPackage -Name $PackageName -AllUsers -ErrorAction SilentlyContinue |
            Where-Object { $_.PackageFamilyName -eq $PackageFamilyName })
        $forPeople = @($allUsers | Where-Object {
                @($_.PackageUserInformation | Where-Object { "$($_.UserSecurityId.Sid)" -ne "S-1-5-18" }).Count -gt 0 })
        if ($forPeople.Count -gt 0) { return $true }
    }
    catch
    {
        # -AllUsers requires elevation; ignore and fall through.
    }

    try
    {
        $provisioned = @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -eq $PackageName -and $_.PackageName -like "*__$PublisherId" })
        if ($provisioned.Count -gt 0) { return $true }
    }
    catch
    {
        # Requires elevation; ignore and fall through.
    }

    try
    {
        if (-not [System.Security.Principal.WindowsIdentity]::GetCurrent().IsSystem)
        {
            $currentUser = @(Get-AppxPackage -Name $PackageName -ErrorAction SilentlyContinue |
                Where-Object { $_.PackageFamilyName -eq $PackageFamilyName })
            if ($currentUser.Count -gt 0) { return $true }
        }
    }
    catch
    {
        # Ignore.
    }

    $false
}

try
{
    if (-not (Test-Path $MarkerKey))
    {
        exit 1
    }

    $feature = Get-WindowsOptionalFeature -Online -FeatureName $FeatureName
    if ($feature.State -ne "Enabled")
    {
        exit 1
    }

    if (-not (Test-ClaudePackagePresent))
    {
        exit 1
    }

    Write-Output "Detected Claude Cowork add-on (feature $FeatureName enabled, Claude package present)"
    exit 0
}
catch
{
    # Treat unexpected failures as "not detected" rather than crashing the IME evaluation.
    exit 1
}
