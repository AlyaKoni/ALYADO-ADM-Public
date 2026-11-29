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
Enables explicit recording consent for Microsoft Teams meetings in the global Teams meeting policy.

.DESCRIPTION
The Enable-TeamsMeetingExplicitRecordingConsent.ps1 script checks the current configuration of the global Teams meeting policy and ensures that the ExplicitRecordingConsent setting is set to "Enabled". It loads environment configurations, ensures the required Microsoft Teams module is installed, connects to Teams, and updates the policy if necessary. All operations are logged for traceability.

.INPUTS
None. This script does not accept input from the pipeline.

.OUTPUTS
Generates a log file containing actions and results of the script run.

.EXAMPLE
PS> .\Enable-TeamsMeetingExplicitRecordingConsent.ps1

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
Start-Transcript -Path "$($AlyaLogs)\scripts\teams\Enable-TeamsMeetingExplicitRecordingConsent-$($AlyaTimeString).log" | Out-Null

# Checking modules
Write-Host "Checking modules" -ForegroundColor $CommandInfo
Install-ModuleIfNotInstalled "MicrosoftTeams"

# Logins
LoginTo-Teams

# =============================================================
# Teams stuff
# =============================================================

Write-Host "`n`n=====================================================" -ForegroundColor $CommandInfo
Write-Host "Teams | Enable-TeamsMeetingExplicitRecordingConsent | Teams" -ForegroundColor $CommandInfo
Write-Host "=====================================================`n" -ForegroundColor $CommandInfo

# Checking ExplicitRecordingConsent setting
Write-Host "Checking ExplicitRecordingConsent setting" -ForegroundColor $CommandInfo
$Policy = Get-CsTeamsMeetingPolicy -Identity Global
if ($Policy.ExplicitRecordingConsent -ne "Enabled")
{
    Write-Warning "ExplicitRecordingConsent was set to '$($Policy.ExplicitRecordingConsent)'. Setting now to 'Enabled'."
    Set-CsTeamsMeetingPolicy -Identity Global -ExplicitRecordingConsent "Enabled"
}
else
{
    Write-Host "ExplicitRecordingConsent was already set to 'Enabled'."
}

# Stopping Transcript
Stop-Transcript
