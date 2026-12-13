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
    09.12.2026 Konrad Brunner       Initial Version

#>

<#
.SYNOPSIS
Enables Microsoft Sentinel on the existing audit Log Analytics workspace and configures the Office 365 data connector with only the three free data types (Exchange, SharePoint, Teams).

.DESCRIPTION
The Create-AzureSentinelWithO365AuditLogging.ps1 script enables Microsoft Sentinel on the already existing audit Log Analytics workspace and configures the Office 365 data connector. It does NOT create a separate Sentinel workspace and it does NOT create the Log Analytics workspace itself. The workspace must already exist (run Create-AzureLogAnalyticsWorkspace.ps1 first); if it is missing the script stops with a clear error.

The script ensures the required Azure modules are installed, registers the required Azure resource providers (Microsoft.OperationalInsights, Microsoft.Insights, Microsoft.OperationsManagement, Microsoft.SecurityInsights), onboards Microsoft Sentinel on the workspace (idempotent) and creates or updates the Office 365 data connector (idempotent). Only the three free data types Exchange, SharePoint and Teams are enabled (State=Enabled); no other data types are activated. If the Az.SecurityInsights cmdlets cannot set the connector cleanly, the script falls back to an ARM REST call (Invoke-AzRestMethod, PUT dataConnectors, api-version=2025-09-01). At the end the activated data connector data types are read back and displayed, and a cost-control warning is emitted.

The resource group and workspace names are derived from the Alya Base Configuration naming convention (same as Create-AzureLogAnalyticsWorkspace.ps1): resource group <prefix>resg<$AlyaResIdAuditing>, workspace <prefix>loga<$AlyaResIdLogAnalytics>.

Prerequisites:
- The audit Log Analytics workspace must already exist (Create-AzureLogAnalyticsWorkspace.ps1).
- Unified Audit Logging must be enabled for the tenant (Set-O365AuditLogging.ps1).
- The FIRST run must be executed INTERACTIVELY as a Global Administrator (browser login). The Office 365 data connector creates a service principal in the tenant and requires Global Administrator consent. The management app environment is intentionally NOT set, so LoginTo-Az uses the interactive path. Do not run the first execution via the management app.

Cost control: OfficeActivity ingestion is free only for Exchange, SharePoint and Teams (see https://learn.microsoft.com/azure/sentinel/billing, 'Free data sources'). Only these three data types may be enabled on the Office 365 connector.

.INPUTS
None. All input values are derived from the environment configuration script (01_ConfigureEnv.ps1).

.OUTPUTS
Enables Microsoft Sentinel and the Office 365 data connector (Exchange, SharePoint, Teams) on the existing audit Log Analytics workspace. Displays the activated data connector data types and produces a PowerShell transcript log of the execution.

.EXAMPLE
PS> .\Create-AzureSentinelWithO365AuditLogging.ps1
Runs the script interactively as Global Administrator to enable Microsoft Sentinel and the Office 365 data connector (free data types only) on the existing audit Log Analytics workspace.

.NOTES
Copyright          : (c) Alya Consulting, 2019-2026
Author             : Konrad Brunner
License            : GNU General Public License v3.0 or later (https://www.gnu.org/licenses/gpl-3.0.txt)
Base Configuration : https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration.
First run interactive as Global Administrator (service principal consent for the Office 365 data connector).
#>

[CmdletBinding()]
Param(
)

# Reading configuration
. $PSScriptRoot\..\..\01_ConfigureEnv.ps1

# Starting Transcript
Start-Transcript -Path "$($AlyaLogs)\scripts\azure\Create-AzureSentinelWithO365AuditLogging-$($AlyaTimeString).log" | Out-Null

# Constants
$ResourceGroupName = "$($AlyaNamingPrefix)resg$($AlyaResIdAuditing)"
$LogAnaWrkspcName = "$($AlyaNamingPrefix)loga$($AlyaResIdLogAnalytics)"

# Checking modules
Write-Host "Checking modules" -ForegroundColor $CommandInfo
Install-ModuleIfNotInstalled "Az.Accounts"
Install-ModuleIfNotInstalled "Az.Resources"
Install-ModuleIfNotInstalled "Az.OperationalInsights"
Install-ModuleIfNotInstalled "Az.SecurityInsights"

# Logins (interactive path: management app environment is intentionally not set; first run as Global Administrator)
LoginTo-Az -SubscriptionName $AlyaSubscriptionName

# =============================================================
# Azure stuff
# =============================================================

Write-Host "`n`n=====================================================" -ForegroundColor $CommandInfo
Write-Host "Tenant | Create-AzureSentinelWithO365AuditLogging | AZURE" -ForegroundColor $CommandInfo
Write-Host "=====================================================`n" -ForegroundColor $CommandInfo

# Getting context
$Context = Get-AzContext
if (-Not $Context)
{
    Write-Error "Can't get Az context! Not logged in?" -ErrorAction Continue
    Exit 1
}

# Checking resource provider registration
foreach ($providerNamespace in @("Microsoft.OperationalInsights", "Microsoft.Insights", "Microsoft.OperationsManagement", "Microsoft.SecurityInsights"))
{
    Write-Host "Checking resource provider registration $providerNamespace" -ForegroundColor $CommandInfo
    $resProv = Get-AzResourceProvider -ProviderNamespace $providerNamespace -Location $AlyaLocation
    if (-Not $resProv -or $resProv.Count -eq 0 -or $resProv[0].RegistrationState -ne "Registered")
    {
        Write-Warning "Resource provider $providerNamespace not registered. Registering now resource provider $providerNamespace"
        Register-AzResourceProvider -ProviderNamespace $providerNamespace | Out-Null
        do
        {
            Start-Sleep -Seconds 5
            $resProv = Get-AzResourceProvider -ProviderNamespace $providerNamespace -Location $AlyaLocation
        } while ($resProv[0].RegistrationState -ne "Registered")
    }
}

# Checking log analytics workspace (must already exist; not created here)
Write-Host "Checking log analytics workspace" -ForegroundColor $CommandInfo
$LogAnaWrkspc = Get-AzOperationalInsightsWorkspace -ResourceGroupName $ResourceGroupName -Name $LogAnaWrkspcName -ErrorAction SilentlyContinue
if (-Not $LogAnaWrkspc)
{
    Write-Error "Log analytics workspace $LogAnaWrkspcName not found in resource group $ResourceGroupName. Please run Create-AzureLogAnalyticsWorkspace.ps1 first. This script does not create the workspace." -ErrorAction Continue
    Exit 1
}

# Checking Microsoft Sentinel onboarding (idempotent)
Write-Host "Checking Microsoft Sentinel onboarding state" -ForegroundColor $CommandInfo
$onboardingState = Get-AzSentinelOnboardingState -ResourceGroupName $ResourceGroupName -WorkspaceName $LogAnaWrkspcName -Name "default" -ErrorAction SilentlyContinue
if ($null -eq $onboardingState)
{
    Write-Warning "Microsoft Sentinel not onboarded on workspace $LogAnaWrkspcName. Onboarding now"
    $null = New-AzSentinelOnboardingState -ResourceGroupName $ResourceGroupName -WorkspaceName $LogAnaWrkspcName -Name "default"
}
else
{
    Write-Host "Microsoft Sentinel already onboarded on workspace $LogAnaWrkspcName" -ForegroundColor $CommandInfo
}

# Checking Office365 data connector (only the three free data types: Exchange, SharePoint, Teams)
Write-Host "Checking Office365 data connector" -ForegroundColor $CommandInfo
$tenantId = $Context.Tenant.Id
$dataConnectors = @(Get-AzSentinelDataConnector -ResourceGroupName $ResourceGroupName -WorkspaceName $LogAnaWrkspcName)
$o365Connector = $dataConnectors | Where-Object { $_.Kind -eq "Office365" } | Select-Object -First 1
if ($null -eq $o365Connector)
{
    Write-Warning "Office365 data connector not found. Creating it with Exchange, SharePoint and Teams enabled (free data types only)"
    $connectorId = (New-Guid).Guid
    try
    {
        $null = New-AzSentinelDataConnector -Kind "Office365" -ResourceGroupName $ResourceGroupName -WorkspaceName $LogAnaWrkspcName -Id $connectorId -TenantId $tenantId -Exchange "Enabled" -SharePoint "Enabled" -Teams "Enabled" -ErrorAction Stop
    }
    catch
    {
        Write-Warning "New-AzSentinelDataConnector failed ($($_.Exception.Message)). Falling back to ARM REST (api-version=2025-09-01)"
        $payload = @{
            kind = "Office365"
            properties = @{
                tenantId = $tenantId
                dataTypes = @{
                    exchange = @{ state = "Enabled" }
                    sharePoint = @{ state = "Enabled" }
                    teams = @{ state = "Enabled" }
                }
            }
        } | ConvertTo-Json -Depth 10
        $connectorUri = "https://management.azure.com/subscriptions/$($Context.Subscription.Id)/resourceGroups/$ResourceGroupName/providers/Microsoft.OperationalInsights/workspaces/$LogAnaWrkspcName/providers/Microsoft.SecurityInsights/dataConnectors/$($connectorId)?api-version=2025-09-01"
        $response = Invoke-AzRestMethod -Method Put -Uri $connectorUri -Payload $payload
        if ($response.StatusCode -lt 200 -or $response.StatusCode -ge 300)
        {
            throw "Office365 data connector REST fallback failed with status $($response.StatusCode): $($response.Content)"
        }
    }
}
else
{
    Write-Host "Office365 data connector already exists: $($o365Connector.Name)" -ForegroundColor $CommandInfo
    if ($o365Connector.ExchangeState -ne "Enabled" -or $o365Connector.SharePointState -ne "Enabled" -or $o365Connector.TeamState -ne "Enabled")
    {
        Write-Warning "Office365 data connector states not all enabled. Enabling Exchange, SharePoint and Teams"
        $null = Update-AzSentinelDataConnector -Office365 -ResourceGroupName $ResourceGroupName -WorkspaceName $LogAnaWrkspcName -Id $o365Connector.Name -TenantId $tenantId -Exchange "Enabled" -SharePoint "Enabled" -Teams "Enabled"
    }
}

# Verifying activated data connector data types
Write-Host "Verifying Office365 data connector data types" -ForegroundColor $CommandInfo
$verifyConnectors = @(Get-AzSentinelDataConnector -ResourceGroupName $ResourceGroupName -WorkspaceName $LogAnaWrkspcName)
$verifyO365 = $verifyConnectors | Where-Object { $_.Kind -eq "Office365" } | Select-Object -First 1
if ($null -eq $verifyO365)
{
    Write-Error "Office365 data connector not found after creation. Please check manually" -ErrorAction Continue
    Exit 1
}
Write-Host "Office365 data connector data types:" -ForegroundColor $CommandInfo
Write-Host "  Exchange   : $($verifyO365.ExchangeState)" -ForegroundColor $CommandInfo
Write-Host "  SharePoint : $($verifyO365.SharePointState)" -ForegroundColor $CommandInfo
Write-Host "  Teams      : $($verifyO365.TeamState)" -ForegroundColor $CommandInfo
if ($verifyO365.ExchangeState -ne "Enabled" -or $verifyO365.SharePointState -ne "Enabled" -or $verifyO365.TeamState -ne "Enabled")
{
    Write-Warning "Not all three free data types (Exchange, SharePoint, Teams) are enabled. Please check the connector manually"
}
Write-Warning "Cost control: ONLY the three free data types (Exchange, SharePoint, Teams) may be enabled on the Office365 connector. OfficeActivity ingestion is free only for these types (see https://learn.microsoft.com/azure/sentinel/billing 'Free data sources'). Do NOT enable additional data types."

# Stopping Transcript
Stop-Transcript
