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
    17.11.2026 Konrad Brunner       Initial Version
    17.11.2026 Konrad Brunner       Export to subscriptions subfolder, one JSON file per subscription
    17.11.2026 Konrad Brunner       Switch to beta/directory/subscriptions (commercial subscriptions incl. lifecycle data), unique file names via commerceSubscriptionId

#>

<#
.SYNOPSIS
Extracts and exports Microsoft 365 subscriptions.

.DESCRIPTION
The Extract-Subscriptions.ps1 script automates the extraction of all Microsoft 365 commercial subscriptions (beta/directory/subscriptions endpoint) of the tenant defined in the Alya Base Configuration environment. It ensures all required Microsoft Graph PowerShell modules are installed, logs into Microsoft Graph, and exports each subscription's details to a separate JSON file (named by SKU part number and commerce subscription ID) stored in the designated output directory. Compared to subscribedSkus, the endpoint reports one entry per commercial subscription and includes lifecycle data (status, isTrial, totalLicenses, createdDateTime, nextLifecycleDateTime). The script also creates a log transcript for auditing and troubleshooting purposes.

.INPUTS
None. All required configuration variables are imported from the Alya environment configuration script (01_ConfigureEnv.ps1).

.OUTPUTS
Generates a JSON file for each exported Microsoft 365 subscription and a log file documenting script activity.

.EXAMPLE
PS> .\Extract-Subscriptions.ps1

.EXAMPLE
PS> .\Extract-Subscriptions.ps1 -ExportGitFriendly $true

.NOTES
Copyright          : (c) Alya Consulting, 2019-2026
Author             : Konrad Brunner
License            : GNU General Public License v3.0 or later (https://www.gnu.org/licenses/gpl-3.0.txt)
Base Configuration : https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration.
#>

[CmdletBinding()]
Param(
    [bool]$ExportGitFriendly = $false
)

# Reading configuration
. $PSScriptRoot\..\..\01_ConfigureEnv.ps1

# Starting Transcript
Start-Transcript -Path "$($AlyaLogs)\scripts\microsoft365\Extract-Subscriptions-$($AlyaTimeString).log" | Out-Null

# Checking modules
Write-Host "Checking modules" -ForegroundColor $CommandInfo
Install-ModuleIfNotInstalled "Microsoft.Graph.Authentication"

# Logins
LoginTo-MgGraph -Scopes "Organization.Read.All"

# =============================================================
# Microsoft 365 stuff
# =============================================================

Write-Host "`n`n=====================================================" -ForegroundColor $CommandInfo
Write-Host "Microsoft 365 | Extract-Subscriptions | MICROSOFT365" -ForegroundColor $CommandInfo
Write-Host "=====================================================`n" -ForegroundColor $CommandInfo

# Exporting all subscriptions
Write-Host "Exporting all Microsoft 365 subscriptions" -ForegroundColor $CommandInfo
$SubscriptionsRoot = "$($AlyaData)\microsoft365\subscriptions"
Write-Host "  to $($SubscriptionsRoot)" -ForegroundColor $CommandInfo
if (-Not (Test-Path -Path (ConvertTo-PlatformPath $SubscriptionsRoot) -PathType Container))
{
    New-Item -Path (ConvertTo-PlatformPath $SubscriptionsRoot) -ItemType Directory -Force | Out-Null
}

$response = Invoke-MgGraphRequest -Uri "$($AlyaGraphEndpoint)/beta/directory/subscriptions" -Method Get
$subscriptions = @($response.value)
if ($subscriptions.Count -eq 0)
{
    Write-Error "No Microsoft 365 subscriptions found! Not logged in?" -ErrorAction Continue
    Stop-Transcript
    Exit 1
}

$GitReadyFiles = @()
foreach ($subscription in $subscriptions)
{
    $filePath = Join-Path (ConvertTo-PlatformPath $SubscriptionsRoot) (MakeFsCompatiblePath "$($subscription.skuPartNumber)_$($subscription.commerceSubscriptionId).json")
    $subscription | ConvertTo-Json -Depth 10 | Out-File -FilePath $filePath -Encoding UTF8
    $GitReadyFiles += $filePath
}
Write-Host "  $($subscriptions.Count) subscription(s) saved to $($SubscriptionsRoot)" -ForegroundColor $CommandInfo

# Printing a short summary
$subscriptions | Select-Object -Property `
    @{Name="SkuPartNumber";Expression={$_.skuPartNumber}}, `
    @{Name="CommerceSubscriptionId";Expression={$_.commerceSubscriptionId}}, `
    @{Name="Status";Expression={$_.status}}, `
    @{Name="IsTrial";Expression={$_.isTrial}}, `
    @{Name="TotalLicenses";Expression={$_.totalLicenses}}, `
    @{Name="NextLifecycle";Expression={$_.nextLifecycleDateTime}} | Format-Table -AutoSize | Out-Host

# Make JSON git-ready if requested
if ($ExportGitFriendly -eq $true -and $GitReadyFiles.Count -gt 0)
{
    Write-Host "Making $($GitReadyFiles.Count) JSON file(s) git-ready" -ForegroundColor $CommandInfo
    Make-JsonGitReady -Path $GitReadyFiles
}

# Stopping Transcript
Stop-Transcript
