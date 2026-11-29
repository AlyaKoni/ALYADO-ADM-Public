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
    25.11.2026 Konrad Brunner       Initial Version

#>

<#
.SYNOPSIS
Returns the state of Microsoft Entra ID (Azure AD) security defaults for the tenant using Microsoft Graph.

.DESCRIPTION
The Get-SecurityDefaultsState.ps1 script connects to Microsoft Graph with read permissions and reads the
identitySecurityDefaultsEnforcementPolicy of the tenant. It returns an object with the current state
(IsEnabled) of the security defaults. The script is read-only and makes no changes.

.INPUTS
None. The script does not accept pipeline input.

.OUTPUTS
Object with the properties IsEnabled (bool) and PolicyId (string).

.EXAMPLE
PS> .\Get-SecurityDefaultsState.ps1
Returns the current security defaults state of the tenant.

.NOTES
Copyright          : (c) Alya Consulting, 2019-2026
Author             : Konrad Brunner
License            : GNU General Public License v3.0 or later (https://www.gnu.org/licenses/gpl-3.0.txt)
Base Configuration : https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration.
#>

[CmdletBinding()]
Param(
)

# Reading configuration
. $PSScriptRoot\..\..\01_ConfigureEnv.ps1

# Starting Transcript
Start-Transcript -Path "$($AlyaLogs)\scripts\tenant\Get-SecurityDefaultsState-$($AlyaTimeString).log" | Out-Null

# Checking modules
Write-Host "Checking modules" -ForegroundColor $CommandInfo
Install-ModuleIfNotInstalled "Microsoft.Graph.Authentication"

# Logins
LoginTo-MgGraph -Scopes @("Policy.Read.All")

# =============================================================
# Azure stuff
# =============================================================

Write-Host "`n`n=====================================================" -ForegroundColor $CommandInfo
Write-Host "Tenant | Get-SecurityDefaultsState | Graph" -ForegroundColor $CommandInfo
Write-Host "=====================================================`n" -ForegroundColor $CommandInfo

# Getting security defaults state
Write-Host "Getting security defaults state" -ForegroundColor $CommandInfo
$policy = Invoke-MgGraphRequest -Method "Get" -Uri "/beta/policies/identitySecurityDefaultsEnforcementPolicy"
$result = [PSCustomObject]@{
    IsEnabled = [bool]$policy.isEnabled
    PolicyId  = $policy.id
}
Write-Host "Security defaults state: IsEnabled=$($result.IsEnabled)" -ForegroundColor $CommandInfo

# Stopping Transcript
Stop-Transcript | Out-Null

$result
