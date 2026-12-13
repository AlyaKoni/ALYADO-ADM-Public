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
    09.12.2026 Konrad Brunner       Fix: catalog pagination ($top/$skip with ResponseTooLarge halving) and per-package packagedContent fetch (avoid 16 MB ResponseTooLarge)
    10.12.2026 Konrad Brunner       Fix: detect pending updates via installed contentPackages matched to catalog by contentId (catalog has no installedVersion)
    10.12.2026 Konrad Brunner       Output/risk improvement: only real data connectors/tables as cost sources (UI like StaticUI/GenericUI ignored), concrete deduplicated naming, cost-neutral auto-update when no paid source, free-list printed once, formatted summary table
    10.12.2026 Konrad Brunner       Fix: update PUT body now includes required properties.contentSchemaVersion (from Phase-2 detail, else Phase-1 catalog, else fallback 3.0.0)
    10.12.2026 Konrad Brunner       Added parameter OnlyFreeOnce ([bool], default false): skip cost-risk updates directly without prompt; cost-neutral updates still run automatically

#>

<#
.SYNOPSIS
Updates installed Microsoft Sentinel solutions/content packages that have a pending update, with interactive cost protection for potentially paid data types.

.DESCRIPTION
The Update-AzureSentinelConnectors.ps1 script updates installed Microsoft Sentinel solutions and content packages on the existing audit Log Analytics workspace when a newer version is available (the 'Updates' badge in the Defender portal). It first reads the installed packages (Microsoft.SecurityInsights/contentPackages, ARM REST, api-version=2025-09-01) and then the content catalog (Microsoft.SecurityInsights/contentProductPackages) in lightweight pages without $expand ($top/$skip pagination, with automatic $top halving on a ResponseTooLarge error). The catalog has no installedVersion, so installed packages are matched to catalog entries by contentId (installed package name == catalog properties.contentId); a pending update exists when the catalog version (properties.version) is newer than the installed version. For each package with a pending update it fetches the packagedContent individually (per-package catalog GET) for the cost analysis, keeping every request small. Installed packages without a catalog entry are skipped with a warning; catalog entries without an installed package are ignored. Packages without a pending update are skipped (idempotent).

COST PROTECTION (core requirement): Before updating a package, the script analyzes the packagedContent (the ARM template the solution deploys) to determine which data connectors / data types / tables it brings. Only the following data sources are free with Microsoft Sentinel (see https://learn.microsoft.com/azure/sentinel/billing 'Free data sources'): AzureActivity, SentinelHealth, OfficeActivity (Exchange/SharePoint/Teams only), SecurityAlert and SecurityIncident. Although alerts are free, the raw logs for Microsoft Defender XDR, Defender for Endpoint/Identity/Office 365/Cloud Apps, Microsoft Entra ID and AIP data types are paid. If an update can introduce additional cost (any non-free data type/table, or the content cannot be verified), the script asks interactively (y/n) and lists the affected data sources. Updates without cost risk run automatically. Only real data connectors (kind + enabled dataTypes) and real tables count as cost sources; UI/workbook/playbook/analytics-rule/hunting-query/watchlist/metadata building blocks (e.g. StaticUI, GenericUI) are ignored. Paid sources are named concretely and deduplicated (e.g. 'DataConnector AzureActiveDirectory (dataTypes: auditLogs, signInLogs) -> SigninLogs/AuditLogs (bezahlt)'). If no concrete paid source is found the update is cost-neutral and runs automatically without a prompt; only missing/empty/unparseable packagedContent or a concrete paid source triggers the conservative y/n prompt. The free-data-sources explanation is printed once per run, not per solution.

In non-interactive mode (input redirected, e.g. wrapper/pipeline) potentially paid updates are NOT executed; they are skipped with a warning and recorded in the report. The run is not aborted. The Read-Host prompt is guarded with [Console]::IsInputRedirected.

The update mechanism is the official portal 'Update' equivalent (CreateOrUpdate == Install operation): PUT Microsoft.SecurityInsights/contentPackages/{installedPackageName} (api-version=2025-09-01), where installedPackageName is the installed package name (= contentId), with the catalog's latest version and contentProductId in the body. Az.SecurityInsights 4.0.0 has no solution/content-package cmdlets, so ARM REST via Invoke-AzRestMethod is used.

The resource group and workspace names are derived from the Alya Base Configuration naming convention (same as Create-AzureLogAnalyticsWorkspace.ps1): resource group <prefix>resg<$AlyaResIdAuditing>, workspace <prefix>loga<$AlyaResIdLogAnalytics>.

Prerequisites:
- Microsoft Sentinel must be onboarded on the workspace (run Create-AzureSentinelWithO365AuditLogging.ps1 first); if the onboarding state is missing the script stops with a clear error.
- The run is INTERACTIVE (browser login as Global Administrator / Sentinel Contributor). The management app environment is intentionally NOT set, so LoginTo-Az uses the interactive path. There is no automated tenant test.

.PARAMETER OnlyFreeOnce
When $true, updates with a cost risk are skipped directly without a y/n prompt (recorded under SkippedCost with reason 'OnlyFreeOnce: kostenpflichtiges Update übersprungen'); the concrete paid data sources and free connectors are still listed. Cost-neutral updates still run automatically. Default $false (interactive y/n prompt on cost risk). Standard notation: -OnlyFreeOnce $false / -OnlyFreeOnce $true.

.INPUTS
None. All input values are derived from the environment configuration script (01_ConfigureEnv.ps1).

.OUTPUTS
A report object with the properties Updated, SkippedCost (skipped due to cost question / non-interactive), SkippedNoUpdate (no pending update) and Errors. A human-readable summary is written to the host and a PowerShell transcript log of the execution is produced.

.EXAMPLE
PS> .\Update-AzureSentinelConnectors.ps1
Runs the script interactively to update installed Sentinel solutions with pending updates, asking y/n for updates that can introduce additional cost.

.EXAMPLE
PS> .\Update-AzureSentinelConnectors.ps1 -OnlyFreeOnce $true
Runs the script and skips any update with a cost risk directly (no prompt); cost-neutral updates run automatically.

.NOTES
Copyright          : (c) Alya Consulting, 2019-2026
Author             : Konrad Brunner
License            : GNU General Public License v3.0 or later (https://www.gnu.org/licenses/gpl-3.0.txt)
Base Configuration : https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration.
Free data sources: AzureActivity, SentinelHealth, OfficeActivity (Exchange/SharePoint/Teams), SecurityAlert, SecurityIncident. Raw logs of Defender XDR / Entra ID / AIP etc. are paid.
#>

[CmdletBinding()]
Param(
    [bool]$OnlyFreeOnce = $true
)

# Reading configuration
. $PSScriptRoot\..\..\01_ConfigureEnv.ps1

# Starting Transcript
Start-Transcript -Path "$($AlyaLogs)\scripts\azure\Update-AzureSentinelConnectors-$($AlyaTimeString).log" | Out-Null

# Constants
$ResourceGroupName = "$($AlyaNamingPrefix)resg$($AlyaResIdAuditing)"
$LogAnaWrkspcName = "$($AlyaNamingPrefix)loga$($AlyaResIdLogAnalytics)"
$ApiVersion = "2025-09-01"

# Analyzes the packagedContent (ARM template) of a solution and returns a structured cost-risk result:
#   ContentAvailable = $false if packagedContent is missing/empty/unparseable (caller must ask conservatively)
#   PaidSources      = concrete, deduplicated descriptions of potentially paid data connectors/tables
#   FreeSources      = concrete, deduplicated descriptions of free data connectors brought by the solution
# Only real data connectors (kind + enabled dataTypes) and real tables count as cost sources. UI/workbook/
# playbook/analytics-rule/hunting-query/watchlist/metadata building blocks (e.g. StaticUI, GenericUI) are
# NOT data sources and are ignored. If no concrete paid source is found the update is cost-neutral (no prompt).
function Get-SolutionPaidDataRisk
{
    param($PackagedContent)

    $result = [pscustomobject]@{
        ContentAvailable = $false
        PaidSources = @()
        FreeSources = @()
    }
    if ($null -eq $PackagedContent) { return $result }
    $contentObj = $PackagedContent
    if ($contentObj -is [string])
    {
        if ([string]::IsNullOrWhiteSpace($contentObj)) { return $result }
        try { $contentObj = $contentObj | ConvertFrom-Json }
        catch { return $result }
    }
    $result.ContentAvailable = $true

    # Collect data connector objects from the packagedContent ARM template (structure-agnostic walk)
    $connectors = [System.Collections.Generic.List[object]]::new()
    $stack = [System.Collections.Generic.Stack[object]]::new()
    $stack.Push($contentObj)
    while ($stack.Count -gt 0)
    {
        $node = $stack.Pop()
        if ($null -eq $node) { continue }
        if ($node -is [string] -or $node -is [ValueType]) { continue }
        if ($node -is [System.Collections.IEnumerable])
        {
            foreach ($item in $node) { $stack.Push($item) }
            continue
        }
        $kindProp = $node.PSObject.Properties["kind"]
        $typeProp = $node.PSObject.Properties["type"]
        $dtProp = $node.PSObject.Properties["dataTypes"]
        if ($null -ne $kindProp -and $kindProp.Value -is [string])
        {
            if ($null -ne $dtProp -or ($null -ne $typeProp -and "$($typeProp.Value)" -match "dataConnectors"))
            {
                $connectors.Add($node)
            }
        }
        foreach ($p in $node.PSObject.Properties)
        {
            $v = $p.Value
            if ($null -ne $v -and -not ($v -is [string]) -and -not ($v -is [ValueType]))
            {
                $stack.Push($v)
            }
        }
    }

    # UI / content building blocks are NOT data sources (e.g. StaticUI, GenericUI codeless UI connectors)
    $nonDataKinds = @("StaticUI", "GenericUI", "CodelessUi", "CodelessApiPolling", "Workbook", "WorkbookTemplate", "Playbook", "PlaybookTemplate", "AnalyticsRule", "AnalyticsRuleTemplate", "HuntingQuery", "InvestigationQuery", "Watchlist", "WatchlistTemplate", "Parser", "Metadata", "AutomationRule", "Notebook", "SummaryRule")
    # Real connector kind -> brought tables (Free = exclusively free tables)
    $connectorTableMap = @{
        "AzureActiveDirectory" = @{ Tables = "SigninLogs/AuditLogs/AADNonInteractiveUserSignInLogs"; Free = $false }
        "AzureActivity" = @{ Tables = "AzureActivity"; Free = $true }
        "AzureSecurityCenter" = @{ Tables = "SecurityAlert"; Free = $true }
        "OfficeATP" = @{ Tables = "SecurityAlert"; Free = $true }
        "MicrosoftThreatProtection" = @{ Tables = "SecurityIncident/SecurityAlert (gratis) + Device*/Email*/Identity* Raw-Logs (bezahlt)"; Free = $false }
        "MicrosoftDefenderAdvancedThreatProtection" = @{ Tables = "SecurityAlert (gratis) + Device* Raw-Logs (bezahlt)"; Free = $false }
        "MicrosoftCloudAppSecurity" = @{ Tables = "SecurityAlert (gratis) + McasShadowItReporting (bezahlt)"; Free = $false }
        "MicrosoftThreatIntelligence" = @{ Tables = "ThreatIntelligenceIndicator"; Free = $false }
        "ThreatIntelligence" = @{ Tables = "ThreatIntelligenceIndicator"; Free = $false }
        "ThreatIntelligenceTaxii" = @{ Tables = "ThreatIntelligenceIndicator"; Free = $false }
        "Dynamics365" = @{ Tables = "CommonDataServiceActivity"; Free = $false }
        "AmazonWebServicesCloudTrail" = @{ Tables = "AWSCloudTrail"; Free = $false }
        "AmazonWebServicesS3" = @{ Tables = "AWSCloudTrail/S3"; Free = $false }
        "OfficeIRM" = @{ Tables = "OfficeIRM (bezahlt/unklar)"; Free = $false }
    }
    $freeOfficeDataTypes = @("exchange", "sharePoint", "teams")
    $paidSeen = @{}
    $freeSeen = @{}
    $paidList = [System.Collections.Generic.List[string]]::new()
    $freeList = [System.Collections.Generic.List[string]]::new()
    $realConnectorCount = 0
    foreach ($c in $connectors)
    {
        $kind = "$($c.kind)"
        if ($kind -in $nonDataKinds) { continue }
        $realConnectorCount++
        $dataTypes = $null
        $dtDirect = $c.PSObject.Properties["dataTypes"]
        if ($null -ne $dtDirect) { $dataTypes = $dtDirect.Value }
        if ($null -eq $dataTypes)
        {
            $propsNode = $c.PSObject.Properties["properties"]
            if ($null -ne $propsNode -and $null -ne $propsNode.Value)
            {
                $dtNested = $propsNode.Value.PSObject.Properties["dataTypes"]
                if ($null -ne $dtNested) { $dataTypes = $dtNested.Value }
            }
        }
        $enabledKeys = @()
        if ($null -ne $dataTypes)
        {
            foreach ($dp in $dataTypes.PSObject.Properties)
            {
                $stateProp = $null
                if ($null -ne $dp.Value) { $stateProp = $dp.Value.PSObject.Properties["state"] }
                if ($null -eq $stateProp -or "$($stateProp.Value)" -eq "Enabled") { $enabledKeys += $dp.Name }
            }
        }
        $dtLabel = ""
        if ($enabledKeys.Count -gt 0) { $dtLabel = " (dataTypes: $($enabledKeys -join ", "))" }

        $isFree = $false
        $tables = ""
        if ($kind -eq "Office365")
        {
            $nonFree = @($enabledKeys | Where-Object { $_ -notin $freeOfficeDataTypes })
            if ($nonFree.Count -eq 0)
            {
                $isFree = $true
                $tables = "OfficeActivity"
            }
            else
            {
                $isFree = $false
                $tables = "OfficeActivity ($($nonFree -join ", "))"
            }
        }
        elseif ($connectorTableMap.ContainsKey($kind))
        {
            $isFree = $connectorTableMap[$kind].Free
            $tables = $connectorTableMap[$kind].Tables
        }
        else
        {
            $isFree = $false
            $tables = "Tabellen unbekannt (konservativ bezahlt)"
        }

        $verdict = "bezahlt"
        if ($isFree) { $verdict = "gratis" }
        $desc = "DataConnector $($kind)$($dtLabel) -> $($tables) ($($verdict))"
        if ($isFree)
        {
            if (-not $freeSeen.ContainsKey($desc)) { $freeSeen[$desc] = $true; $freeList.Add($desc) }
        }
        else
        {
            if (-not $paidSeen.ContainsKey($desc)) { $paidSeen[$desc] = $true; $paidList.Add($desc) }
        }
    }

    # Fallback: no real connectors -> scan for known paid raw-log table names (real tables, not UI)
    if ($realConnectorCount -eq 0)
    {
        $rawText = ""
        try { $rawText = $contentObj | ConvertTo-Json -Depth 30 -Compress } catch { $rawText = "" }
        $paidTableHints = @("SigninLogs", "AuditLogs", "AADNonInteractiveUserSignInLogs", "AADServicePrincipalSignInLogs", "DeviceEvents", "DeviceLogonEvents", "DeviceNetworkEvents", "EmailEvents", "IdentityLogonEvents", "McasShadowItReporting", "ThreatIntelligenceIndicator", "CommonDataServiceActivity", "AWSCloudTrail")
        foreach ($t in $paidTableHints)
        {
            if ($rawText -match [regex]::Escape($t))
            {
                $desc = "Tabelle $($t) (bezahlt)"
                if (-not $paidSeen.ContainsKey($desc)) { $paidSeen[$desc] = $true; $paidList.Add($desc) }
            }
        }
    }

    $result.PaidSources = $paidList.ToArray()
    $result.FreeSources = $freeList.ToArray()
    return $result
}

# Reads one lightweight catalog page (without $expand) using $top/$skip. On a 400 ResponseTooLarge
# the $top value is halved (minimum 1) and the request retried, so the catalog read stays robust.
function Get-SentinelCatalogPage
{
    param([string]$BaseUri, [string]$ApiVersion, [int]$Top, [int]$Skip, [string]$Collection = "contentProductPackages")
    $currentTop = $Top
    while ($true)
    {
        $uri = "$($BaseUri)/providers/Microsoft.SecurityInsights/$($Collection)?api-version=$($ApiVersion)&`$top=$($currentTop)&`$skip=$($Skip)"
        $response = Invoke-AzRestMethod -Method Get -Uri $uri
        if ($response.StatusCode -ge 200 -and $response.StatusCode -lt 300)
        {
            return [pscustomobject]@{ Page = ($response.Content | ConvertFrom-Json); Top = $currentTop }
        }
        $body = "$($response.Content)"
        if ($response.StatusCode -eq 400 -and $body -match "ResponseTooLarge" -and $currentTop -gt 1)
        {
            $newTop = [Math]::Max(1, [int][Math]::Floor($currentTop / 2))
            Write-Warning "ResponseTooLarge: reducing `$top from $($currentTop) to $($newTop) and retrying"
            $currentTop = $newTop
            continue
        }
        throw "Content catalog request failed with status $($response.StatusCode): $($body)"
    }
}

# Fetches the full detail of a single catalog package (per-package GET keeps the request small).
# Returns the parsed detail root so the caller can read both the packagedContent (List API field
# 'packagedContent', single Get field 'packageContent') and properties.contentSchemaVersion (required
# in the update PUT body).
function Get-SentinelPackageContent
{
    param([string]$BaseUri, [string]$ApiVersion, [string]$PackageName)
    $uri = "$($BaseUri)/providers/Microsoft.SecurityInsights/contentProductPackages/$($PackageName)?api-version=$($ApiVersion)"
    $response = Invoke-AzRestMethod -Method Get -Uri $uri
    if ($response.StatusCode -lt 200 -or $response.StatusCode -ge 300)
    {
        throw "Package content request failed with status $($response.StatusCode): $($response.Content)"
    }
    return ($response.Content | ConvertFrom-Json)
}

# Builds the update PUT body for contentPackages/{installedName}. contentSchemaVersion is required by the
# API (400 BadRequestException if missing). Resolution order: Phase-2 single-GET detail value, then the
# Phase-1 catalog entry value, then the documented fallback "3.0.0" (the standard content schema version).
function Get-SentinelUpdateBody
{
    param($CatalogEntryProperties, [string]$DetailSchemaVersion = "", [string]$FallbackSchemaVersion = "3.0.0")
    $schemaVersion = $DetailSchemaVersion
    if ([string]::IsNullOrWhiteSpace($schemaVersion))
    {
        $csvProp = $CatalogEntryProperties.PSObject.Properties["contentSchemaVersion"]
        if ($null -ne $csvProp) { $schemaVersion = "$($csvProp.Value)" }
    }
    if ([string]::IsNullOrWhiteSpace($schemaVersion)) { $schemaVersion = $FallbackSchemaVersion }
    return @{
        properties = @{
            contentId = $CatalogEntryProperties.contentId
            contentProductId = $CatalogEntryProperties.contentProductId
            contentKind = $CatalogEntryProperties.contentKind
            contentSchemaVersion = $schemaVersion
            version = $CatalogEntryProperties.version
            displayName = $CatalogEntryProperties.displayName
        }
    }
}

# Decides whether a pending update with potential cost risk proceeds, is skipped, or prompts the user.
# OnlyFreeOnce=$true skips cost-risk updates directly (no prompt); cost-neutral updates always proceed.
# Returns @{ DoUpdate; SkipReason; Prompted }. The PromptCallback is invoked only on the interactive prompt path.
function Get-SentinelCostDecision
{
    param($Risk, [bool]$OnlyFreeOnce, [bool]$InputRedirected, [scriptblock]$PromptCallback)
    $needsPrompt = (-not $Risk.ContentAvailable) -or ($Risk.PaidSources.Count -gt 0)
    if (-not $needsPrompt) { return @{ DoUpdate = $true; SkipReason = ""; Prompted = $false } }
    if ($OnlyFreeOnce)
    {
        $reason = "OnlyFreeOnce: kostenpflichtiges Update übersprungen"
        if (-not $Risk.ContentAvailable) { $reason = "OnlyFreeOnce: Inhalt nicht verifizierbar, übersprungen" }
        return @{ DoUpdate = $false; SkipReason = $reason; Prompted = $false }
    }
    if ($InputRedirected)
    {
        $reason = "non-interactive, potential cost"
        if (-not $Risk.ContentAvailable) { $reason = "non-interactive, content not verifiable" }
        return @{ DoUpdate = $false; SkipReason = $reason; Prompted = $false }
    }
    $answer = & $PromptCallback
    if ($answer -notmatch "^(y|j|yes|ja)$")
    {
        $reason = "declined by user"
        if (-not $Risk.ContentAvailable) { $reason = "content not verifiable, declined by user" }
        return @{ DoUpdate = $false; SkipReason = $reason; Prompted = $true }
    }
    return @{ DoUpdate = $true; SkipReason = ""; Prompted = $true }
}

# Determines the update status of an installed package against its catalog entry.
# Returns "no-catalog" (no catalog entry), "current" (no newer version) or "pending" (newer version available).
function Get-SentinelUpdateStatus
{
    param([string]$InstalledVersion, [string]$AvailableVersion, [bool]$HasCatalogEntry)
    if (-not $HasCatalogEntry) { return "no-catalog" }
    $isPending = $false
    try { $isPending = ([version]$AvailableVersion) -gt ([version]$InstalledVersion) }
    catch { $isPending = ($AvailableVersion -ne $InstalledVersion) }
    if ($isPending) { return "pending" }
    return "current"
}

# Checking modules
Write-Host "Checking modules" -ForegroundColor $CommandInfo
Install-ModuleIfNotInstalled "Az.Accounts"
Install-ModuleIfNotInstalled "Az.Resources"
Install-ModuleIfNotInstalled "Az.SecurityInsights"

# Logins (interactive path: management app environment is intentionally not set)
LoginTo-Az -SubscriptionName $AlyaSubscriptionName

# =============================================================
# Azure stuff
# =============================================================

Write-Host "`n`n=====================================================" -ForegroundColor $CommandInfo
Write-Host "Tenant | Update-AzureSentinelConnectors | AZURE" -ForegroundColor $CommandInfo
Write-Host "=====================================================`n" -ForegroundColor $CommandInfo

# Getting context
$Context = Get-AzContext
if (-Not $Context)
{
    Write-Error "Can't get Az context! Not logged in?" -ErrorAction Continue
    Exit 1
}

# Precondition: Sentinel must be onboarded on the workspace
Write-Host "Checking Microsoft Sentinel onboarding state" -ForegroundColor $CommandInfo
$onboardingState = Get-AzSentinelOnboardingState -ResourceGroupName $ResourceGroupName -WorkspaceName $LogAnaWrkspcName -Name "default" -ErrorAction SilentlyContinue
if ($null -eq $onboardingState)
{
    Write-Error "Microsoft Sentinel is not onboarded on workspace $LogAnaWrkspcName. Please run Create-AzureSentinelWithO365AuditLogging.ps1 first." -ErrorAction Continue
    Exit 1
}

# Report collectors
$reportUpdated = [System.Collections.Generic.List[object]]::new()
$reportSkippedCost = [System.Collections.Generic.List[object]]::new()
$reportSkippedNoUpdate = [System.Collections.Generic.List[object]]::new()
$reportErrors = [System.Collections.Generic.List[object]]::new()

# Phase 0: read installed packages (contentPackages) -> dictionary by contentId
$baseUri = "https://management.azure.com/subscriptions/$($Context.Subscription.Id)/resourceGroups/$ResourceGroupName/providers/Microsoft.OperationalInsights/workspaces/$LogAnaWrkspcName"
Write-Host "Reading installed Sentinel packages (contentPackages)" -ForegroundColor $CommandInfo
$installedPackages = @{}
$installedTop = 100
$installedSkip = 0
$installedSeen = @{}
try
{
    while ($true)
    {
        $pageResult = Get-SentinelCatalogPage -BaseUri $baseUri -ApiVersion $ApiVersion -Top $installedTop -Skip $installedSkip -Collection "contentPackages"
        $installedTop = $pageResult.Top
        $items = @($pageResult.Page.value)
        $newCount = 0
        foreach ($item in $items)
        {
            $contentId = "$($item.properties.contentId)"
            if ([string]::IsNullOrWhiteSpace($contentId)) { $contentId = "$($item.name)" }
            if ([string]::IsNullOrWhiteSpace($contentId)) { continue }
            if (-not $installedSeen.ContainsKey($contentId))
            {
                $installedSeen[$contentId] = $true
                $installedPackages[$contentId] = $item
                $newCount++
            }
        }
        if ($items.Count -eq 0) { break }
        if ($newCount -eq 0) { break }
        if ($items.Count -lt $installedTop) { break }
        $installedSkip += $items.Count
    }
}
catch
{
    Write-Error "Failed to read the installed Sentinel packages: $($_.Exception.Message)" -ErrorAction Continue
    Exit 1
}
Write-Host "Installed packages read: $($installedPackages.Count)" -ForegroundColor $CommandInfo

# Phase 1: read the content catalog (contentProductPackages, lightweight without $expand) -> dictionary by contentId
Write-Host "Reading Sentinel content catalog (contentProductPackages)" -ForegroundColor $CommandInfo
$catalogByContentId = @{}
$catalogTop = 100
$catalogSkip = 0
$catalogSeen = @{}
try
{
    while ($true)
    {
        $pageResult = Get-SentinelCatalogPage -BaseUri $baseUri -ApiVersion $ApiVersion -Top $catalogTop -Skip $catalogSkip -Collection "contentProductPackages"
        $catalogTop = $pageResult.Top
        $items = @($pageResult.Page.value)
        $newCount = 0
        foreach ($item in $items)
        {
            $contentId = "$($item.properties.contentId)"
            if ([string]::IsNullOrWhiteSpace($contentId)) { continue }
            if (-not $catalogSeen.ContainsKey($contentId))
            {
                $catalogSeen[$contentId] = $true
                $catalogByContentId[$contentId] = $item
                $newCount++
            }
        }
        if ($items.Count -eq 0) { break }
        if ($newCount -eq 0) { break }
        if ($items.Count -lt $catalogTop) { break }
        $catalogSkip += $items.Count
    }
}
catch
{
    Write-Error "Failed to read the Sentinel content catalog: $($_.Exception.Message)" -ErrorAction Continue
    Exit 1
}
Write-Host "Catalog packages read: $($catalogByContentId.Count)" -ForegroundColor $CommandInfo

# Free data sources explanation (printed once per run, not per solution)
Write-Host "Free data sources with Microsoft Sentinel: AzureActivity, SentinelHealth, OfficeActivity (Exchange/SharePoint/Teams only), SecurityAlert, SecurityIncident. Raw logs of Defender XDR / Entra ID / AIP etc. are paid (see https://learn.microsoft.com/azure/sentinel/billing 'Free data sources')." -ForegroundColor $CommandInfo

# Processing installed packages: match catalog entry by contentId, detect pending update
foreach ($contentId in $installedPackages.Keys)
{
    $installedPkg = $installedPackages[$contentId]
    $installedName = "$($installedPkg.name)"
    $displayName = "$($installedPkg.properties.displayName)"
    $installedVersion = "$($installedPkg.properties.version)"

    # Match catalog entry by contentId and determine update status (no-catalog / current / pending)
    $hasCatalogEntry = $catalogByContentId.ContainsKey($contentId)
    $catalogEntry = $null
    $catalogPackageId = ""
    $availableVersion = ""
    if ($hasCatalogEntry)
    {
        $catalogEntry = $catalogByContentId[$contentId]
        $catalogPackageId = "$($catalogEntry.name)"
        $availableVersion = "$($catalogEntry.properties.version)"
    }
    $updateStatus = Get-SentinelUpdateStatus -InstalledVersion $installedVersion -AvailableVersion $availableVersion -HasCatalogEntry $hasCatalogEntry
    if ($updateStatus -eq "no-catalog")
    {
        Write-Warning "Installed package '$($displayName)' ($($contentId)) has no catalog entry. Skipping."
        $reportSkippedNoUpdate.Add([pscustomobject]@{ Name = $installedName; DisplayName = $displayName; InstalledVersion = $installedVersion; AvailableVersion = "" })
        continue
    }
    if ($updateStatus -eq "current")
    {
        $reportSkippedNoUpdate.Add([pscustomobject]@{ Name = $installedName; DisplayName = $displayName; InstalledVersion = $installedVersion; AvailableVersion = $availableVersion })
        continue
    }

    Write-Host "`nPending update: $($displayName) ($($contentId)) $($installedVersion) -> $($availableVersion)" -ForegroundColor $CommandInfo

    # Phase 2: fetch the package detail for this pending package only (single catalog GET keeps the request
    # small); extract packagedContent for the cost analysis and contentSchemaVersion for the update PUT body.
    $packagedContent = $null
    $detailSchemaVersion = ""
    try
    {
        $packageDetail = Get-SentinelPackageContent -BaseUri $baseUri -ApiVersion $ApiVersion -PackageName $catalogPackageId
        $detailProps = $null
        if ($null -ne $packageDetail) { $detailProps = $packageDetail.PSObject.Properties["properties"] }
        if ($null -ne $detailProps -and $null -ne $detailProps.Value)
        {
            $detailPropsObj = $detailProps.Value
            $pcProp = $detailPropsObj.PSObject.Properties["packagedContent"]
            if ($null -ne $pcProp) { $packagedContent = $pcProp.Value }
            if ($null -eq $packagedContent)
            {
                $pc2 = $detailPropsObj.PSObject.Properties["packageContent"]
                if ($null -ne $pc2) { $packagedContent = $pc2.Value }
            }
            $csvProp = $detailPropsObj.PSObject.Properties["contentSchemaVersion"]
            if ($null -ne $csvProp) { $detailSchemaVersion = "$($csvProp.Value)" }
        }
    }
    catch
    {
        Write-Warning "Failed to read packagedContent for '$($displayName)': $($_.Exception.Message). Treating as potential cost (conservative)."
    }

    # Cost protection: analyze packagedContent for potentially paid data sources (real connectors/tables only)
    $risk = Get-SolutionPaidDataRisk -PackagedContent $packagedContent
    $needsPrompt = (-not $risk.ContentAvailable) -or ($risk.PaidSources.Count -gt 0)
    $doUpdate = $true
    if ($needsPrompt)
    {
        if (-not $risk.ContentAvailable)
        {
            Write-Warning "Update of '$($displayName)': packagedContent not available/parseable - conservative cost check (potential cost cannot be excluded)."
        }
        else
        {
            Write-Warning "Update of '$($displayName)' can introduce additional cost. Potentially paid data sources:"
            foreach ($r in $risk.PaidSources) { Write-Warning "  - $($r)" }
            if ($risk.FreeSources.Count -gt 0)
            {
                Write-Host "  Additionally brought free connectors: $($risk.FreeSources -join '; ')" -ForegroundColor $CommandInfo
            }
        }
        $decision = Get-SentinelCostDecision -Risk $risk -OnlyFreeOnce $OnlyFreeOnce -InputRedirected ([Console]::IsInputRedirected) -PromptCallback { Read-Host "Update '$($displayName)' $($installedVersion) -> $($availableVersion) despite potential cost? (y/n)" }
        if (-not $decision.DoUpdate)
        {
            $doUpdate = $false
            if ($decision.SkipReason -like "OnlyFreeOnce*")
            {
                Write-Warning "OnlyFreeOnce: kostenpflichtiges Update von '$($displayName)' übersprungen (keine Nachfrage)."
            }
            elseif ($decision.SkipReason -like "non-interactive*")
            {
                Write-Warning "Non-interactive mode: skipping potentially paid update of '$($displayName)' (no silent execution)."
            }
            $reportSkippedCost.Add([pscustomobject]@{ Name = $installedName; DisplayName = $displayName; InstalledVersion = $installedVersion; AvailableVersion = $availableVersion; Reason = $decision.SkipReason; PaidDataSources = ($risk.PaidSources -join "; ") })
        }
    }
    else
    {
        Write-Host "Keine spezifischen bezahlten Datenquellen identifiziert — Update gilt als kostenneutral (konservative Prüfung). Updating automatically." -ForegroundColor $CommandInfo
    }

    if (-not $doUpdate) { continue }

    # Update via PUT contentPackages/{installedName} (= contentId) with the catalog's latest version and
    # contentProductId (official portal 'Update' equivalent; CreateOrUpdate == Install operation).
    try
    {
        $updateBody = Get-SentinelUpdateBody -CatalogEntryProperties $catalogEntry.properties -DetailSchemaVersion $detailSchemaVersion | ConvertTo-Json -Depth 10
        $updateUri = "$($baseUri)/providers/Microsoft.SecurityInsights/contentPackages/$($installedName)?api-version=$($ApiVersion)"
        $updateResponse = Invoke-AzRestMethod -Method Put -Uri $updateUri -Payload $updateBody
        if ($updateResponse.StatusCode -lt 200 -or $updateResponse.StatusCode -ge 300)
        {
            throw "Update failed with status $($updateResponse.StatusCode): $($updateResponse.Content)"
        }
        Write-Host "Updated: $($displayName) -> $($availableVersion)" -ForegroundColor $CommandInfo
        $reportUpdated.Add([pscustomobject]@{ Name = $installedName; DisplayName = $displayName; FromVersion = $installedVersion; ToVersion = $availableVersion })
    }
    catch
    {
        Write-Warning "Failed to update '$($displayName)': $($_.Exception.Message)"
        $reportErrors.Add([pscustomobject]@{ Name = $installedName; DisplayName = $displayName; InstalledVersion = $installedVersion; AvailableVersion = $availableVersion; Error = $_.Exception.Message })
    }
}

# Report summary
Write-Host "`n`n=====================================================" -ForegroundColor $CommandInfo
Write-Host "Update-AzureSentinelConnectors summary" -ForegroundColor $CommandInfo
Write-Host "=====================================================" -ForegroundColor $CommandInfo
Write-Host "Updated                : $($reportUpdated.Count)" -ForegroundColor $CommandInfo
Write-Host "Skipped (cost question): $($reportSkippedCost.Count)" -ForegroundColor $CommandInfo
Write-Host "Skipped (no update)    : $($reportSkippedNoUpdate.Count)" -ForegroundColor $CommandInfo
Write-Host "Errors                 : $($reportErrors.Count)" -ForegroundColor $CommandInfo
# Formatted summary table (Name/DisplayName/Von/Nach/Grund), rendered to host (not the pipeline)
$summaryRows = [System.Collections.Generic.List[object]]::new()
foreach ($u in $reportUpdated) { $summaryRows.Add([pscustomobject]@{ Name = $u.Name; DisplayName = $u.DisplayName; Von = $u.FromVersion; Nach = $u.ToVersion; Grund = "aktualisiert" }) }
foreach ($s in $reportSkippedCost) { $summaryRows.Add([pscustomobject]@{ Name = $s.Name; DisplayName = $s.DisplayName; Von = $s.InstalledVersion; Nach = $s.AvailableVersion; Grund = $s.Reason }) }
foreach ($n in $reportSkippedNoUpdate) { $g = "kein Update"; if ([string]::IsNullOrWhiteSpace($n.AvailableVersion)) { $g = "kein Katalog-Eintrag" }; $summaryRows.Add([pscustomobject]@{ Name = $n.Name; DisplayName = $n.DisplayName; Von = $n.InstalledVersion; Nach = $n.AvailableVersion; Grund = $g }) }
foreach ($e in $reportErrors) { $summaryRows.Add([pscustomobject]@{ Name = $e.Name; DisplayName = $e.DisplayName; Von = $e.InstalledVersion; Nach = $e.AvailableVersion; Grund = "Fehler: $($e.Error)" }) }
if ($summaryRows.Count -gt 0)
{
    $tableText = $summaryRows | Format-Table -AutoSize | Out-String -Width 200
    Write-Host $tableText
}

# Stopping Transcript
Stop-Transcript | Out-Null

# Report object output
[pscustomobject]@{
    Updated = $reportUpdated
    SkippedCost = $reportSkippedCost
    SkippedNoUpdate = $reportSkippedNoUpdate
    Errors = $reportErrors
}
