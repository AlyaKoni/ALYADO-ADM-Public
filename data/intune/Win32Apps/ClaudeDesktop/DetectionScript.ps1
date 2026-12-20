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
    13.12.2026 Konrad Brunner       Initial Version. Based on Anthropic's official Detect-Claude.ps1 (downloads.claude.ai/releases/enterprise/intune); Alya marker check added, minimum version injected by Upload-IntuneWin32Packages.ps1 via ##VERSION## placeholder

#>

<#
.SYNOPSIS
Intune Win32 app detection script for Claude Desktop (bundled MSIX, machine-wide provisioning).

.DESCRIPTION
Reports Claude Desktop as installed when the Alya app marker exists and the "Claude" MSIX package is provisioned or registered for a person's account at or above the minimum version. The minimum version is injected by Upload-IntuneWin32Packages.ps1 (##VERSION## placeholder) from the packaged MSIX version. Claude's in-app auto-updater moves the installed version forward in place; the >= comparison keeps Intune reporting "installed" instead of flipping to 0x87D1041C (exact-version detection of the native MSIX LOB app type).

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

# Injected by Upload-IntuneWin32Packages.ps1 from the packaged MSIX version.
$MinimumVersion = "##VERSION##"

$PackageName = "Claude"
$PublisherId = "pzs8sxrjxfjjc"
$PackageFamilyName = "${PackageName}_${PublisherId}"
$MarkerKey = "HKLM:\SOFTWARE\AlyaConsulting\IntuneApps\ClaudeDesktop"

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

# Validate the configured baseline up front so a typo'd version surfaces as a
# configuration error instead of a silent fleet-wide "not detected".
try
{
    $script:MinimumVersionParsed = [version]$MinimumVersion
}
catch
{
    Write-Error "DetectionScript.ps1: MinimumVersion '$MinimumVersion' is not a valid version string."
    exit 1
}

function Get-InstalledClaudeVersion
{
    # Highest version of the Claude package provisioned or registered for a
    # person's account (an update waiting for them counts), or $null when none.
    $versions = @()

    try
    {
        # A copy registered only for the SYSTEM account (S-1-5-18) counts only while
        # a person has Claude, as an update waiting for them.
        $allUsers = @(Get-AppxPackage -Name $PackageName -AllUsers -ErrorAction SilentlyContinue |
            Where-Object { $_.PackageFamilyName -eq $PackageFamilyName })
        $forPeople = @($allUsers | Where-Object {
                @($_.PackageUserInformation | Where-Object { "$($_.UserSecurityId.Sid)" -ne "S-1-5-18" }).Count -gt 0 })
        if ($forPeople.Count -gt 0)
        {
            $versions += @($allUsers | ForEach-Object { $_.Version })
        }
    }
    catch
    {
        # -AllUsers requires elevation; ignore and fall through.
    }

    try
    {
        $provisioned = Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -eq $PackageName -and $_.PackageName -like "*__$PublisherId" }
        if ($provisioned)
        {
            $versions += @($provisioned | ForEach-Object { $_.Version })
        }
    }
    catch
    {
        # Requires elevation; ignore and fall through.
    }

    try
    {
        if (-not [System.Security.Principal.WindowsIdentity]::GetCurrent().IsSystem)
        {
            $currentUser = Get-AppxPackage -Name $PackageName -ErrorAction SilentlyContinue |
                Where-Object { $_.PackageFamilyName -eq $PackageFamilyName }
            if ($currentUser)
            {
                $versions += @($currentUser | ForEach-Object { $_.Version })
            }
        }
    }
    catch
    {
        # Ignore.
    }

    if ($versions.Count -eq 0) { return $null }
    ($versions | ForEach-Object { [version]$_ } | Sort-Object -Descending | Select-Object -First 1)
}

try
{
    # The Alya marker distinguishes this package from the ClaudeCoworkDesktop add-on
    # and from manually installed copies.
    if (-not (Test-Path $MarkerKey))
    {
        exit 1
    }

    $installedVersion = Get-InstalledClaudeVersion
    if ($null -eq $installedVersion)
    {
        # Not installed: no output, non-zero exit.
        exit 1
    }

    if ($installedVersion -ge $script:MinimumVersionParsed)
    {
        # Installed at or above the baseline: STDOUT + exit 0 marks it detected.
        Write-Output "Detected Claude $installedVersion (minimum $MinimumVersion)"
        exit 0
    }

    # Installed but below the baseline: report not detected so Intune (re)installs
    # the wrapped package, which upgrades in place.
    exit 1
}
catch
{
    # Treat unexpected failures as "not detected" rather than crashing the IME evaluation.
    exit 1
}
