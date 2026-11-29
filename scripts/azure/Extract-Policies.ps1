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
    26.11.2026 Konrad Brunner       Initial Version
    26.11.2026 Konrad Brunner       Custom filter (-Custom) for definitions/initiatives; export management-group custom policies
    26.11.2026 Konrad Brunner       Skip empty exports; directories only created when files are written

#>

<#
.SYNOPSIS
Extracts and exports Azure Policy definitions, initiatives, assignments and exemptions.

.DESCRIPTION
The Extract-Policies.ps1 script exports the Azure Policy objects configured in the environment.
For every subscription in $AlyaAllSubscriptions it exports the custom policy definitions and custom
initiatives (policy set definitions) defined at subscription scope, plus policy assignments and
policy exemptions, to JSON files under $AlyaData\azure\policies\<SubscriptionName>. Custom
definitions and initiatives defined at management-group scope are exported once per management
group under $AlyaData\azure\policies\managementGroups\<ManagementGroupName>. Built-in definitions
and initiatives can optionally be exported once tenant-wide. The export is read-only against Azure;
it only writes local JSON files. Assignment and exemption queries at subscription scope also return
management-group-scoped objects that apply to the subscription. Empty collections are not exported;
directories are only created when at least one file is written.

.PARAMETER ExportGitFriendly
$true: normalizes the exported JSON files for git (Make-JsonGitReady). $false (default): raw export.

.PARAMETER IncludeBuiltin
$true: also export built-in policy definitions and initiatives once tenant-wide to
$AlyaData\azure\policies\builtin. $false (default): only custom objects.

.PARAMETER IncludeManagementGroups
$true (default): also export custom policy definitions and initiatives defined at management-group
scope, once per management group, to $AlyaData\azure\policies\managementGroups. $false: skip
management-group-scope definitions and initiatives.

.PARAMETER IncludeAssignments
$true (default): export policy assignments per subscription. $false: skip assignments.

.PARAMETER IncludeExemptions
$true (default): export policy exemptions per subscription. $false: skip exemptions.

.INPUTS
None. All required configuration variables are imported from the Alya environment configuration
script (01_ConfigureEnv.ps1).

.OUTPUTS
Generates JSON files per subscription (definitions.json, initiatives.json, assignments.json,
exemptions.json), per management group (managementGroups/<ManagementGroupName>/definitions.json and
initiatives.json) and a log file documenting script activity. No object is returned.

.EXAMPLE
PS> .\Extract-Policies.ps1

.EXAMPLE
PS> .\Extract-Policies.ps1 -ExportGitFriendly $true -IncludeBuiltin $true

.NOTES
Copyright          : (c) Alya Consulting, 2019-2026
Author             : Konrad Brunner
License            : GNU General Public License v3.0 or later (https://www.gnu.org/licenses/gpl-3.0.txt)
Base Configuration : https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration.
#>

[CmdletBinding()]
Param(
    [bool]$ExportGitFriendly = $false,
    [bool]$IncludeBuiltin = $false,
    [bool]$IncludeManagementGroups = $true,
    [bool]$IncludeAssignments = $true,
    [bool]$IncludeExemptions = $true
)

# Loading configuration
. $PSScriptRoot\..\..\01_ConfigureEnv.ps1

# Starting Transcript
Start-Transcript -Path "$($AlyaLogs)\scripts\azure\Extract-Policies-$($AlyaTimeString).log" -IncludeInvocationHeader -Force | Out-Null

# Checking modules
Write-Host "Checking modules" -ForegroundColor $CommandInfo
Install-ModuleIfNotInstalled "Az.Accounts"
Install-ModuleIfNotInstalled "Az.Resources"

# Logins
LoginTo-Az -SubscriptionName ($AlyaAllSubscriptions | Select-Object -First 1)

# =============================================================
# Azure stuff
# =============================================================

Write-Host "`n`n=====================================================" -ForegroundColor $CommandInfo
Write-Host "Azure | Extract-Policies | AZURE" -ForegroundColor $CommandInfo
Write-Host "=====================================================`n" -ForegroundColor $CommandInfo

# Getting context
$Context = Get-AzContext
if (-Not $Context)
{
    Write-Error "Can't get Az context! Not logged in?" -ErrorAction Continue
    Exit 1
}

# Export root
$PolicyRoot = "$($AlyaData)\azure\policies"
Write-Host "Exporting policies to $($PolicyRoot)" -ForegroundColor $CommandInfo

$GitReadyFiles = [System.Collections.Generic.List[string]]::new()

function Save-PolicyJson
{
    param($InputObject, [string]$FilePath)
    if ($null -eq $InputObject -or @($InputObject).Count -eq 0)
    {
        return
    }
    $parentDir = Split-Path -Path $FilePath -Parent
    if (-Not (Test-Path -Path $parentDir -PathType Container))
    {
        New-Item -Path $parentDir -ItemType Directory -Force | Out-Null
    }
    ConvertTo-Json -InputObject $InputObject -Depth 10 | Out-File -FilePath $FilePath -Encoding UTF8
    $script:GitReadyFiles.Add($FilePath)
}

# Exporting per subscription
foreach ($subscriptionName in ($AlyaAllSubscriptions | Select-Object -Unique))
{
    Write-Host "`nProcessing subscription $($subscriptionName)" -ForegroundColor $MenuColor
    $Context = Set-AzContext -SubscriptionName $subscriptionName
    if (-Not $Context)
    {
        Write-Error "Can't set Az context for subscription $($subscriptionName)!" -ErrorAction Continue
        Exit 1
    }
    $subscriptionId = $Context.Subscription.Id
    $subscriptionScope = "/subscriptions/$($subscriptionId)"

    $subscriptionDir = Join-Path (ConvertTo-PlatformPath $PolicyRoot) (MakeFsCompatiblePath $subscriptionName)

    # Custom policy definitions (subscription scope)
    $definitions = @(Get-AzPolicyDefinition -Custom -SubscriptionId $subscriptionId)
    Write-Host "  $($definitions.Count) custom policy definition(s)" -ForegroundColor $CommandInfo
    Save-PolicyJson -InputObject $definitions -FilePath (Join-Path $subscriptionDir "definitions.json")

    # Custom initiatives (policy set definitions, subscription scope)
    $initiatives = @(Get-AzPolicySetDefinition -Custom -SubscriptionId $subscriptionId)
    Write-Host "  $($initiatives.Count) custom initiative(s)" -ForegroundColor $CommandInfo
    Save-PolicyJson -InputObject $initiatives -FilePath (Join-Path $subscriptionDir "initiatives.json")

    # Policy assignments
    if ($IncludeAssignments)
    {
        $assignments = @(Get-AzPolicyAssignment -Scope $subscriptionScope)
        Write-Host "  $($assignments.Count) policy assignment(s)" -ForegroundColor $CommandInfo
        Save-PolicyJson -InputObject $assignments -FilePath (Join-Path $subscriptionDir "assignments.json")
    }

    # Policy exemptions
    if ($IncludeExemptions)
    {
        $exemptions = @(Get-AzPolicyExemption -Scope $subscriptionScope)
        Write-Host "  $($exemptions.Count) policy exemption(s)" -ForegroundColor $CommandInfo
        Save-PolicyJson -InputObject $exemptions -FilePath (Join-Path $subscriptionDir "exemptions.json")
    }
}

# Custom definitions and initiatives per management group (tenant-wide, once per group)
if ($IncludeManagementGroups)
{
    Write-Host "`nExporting custom policies per management group" -ForegroundColor $MenuColor
    $managementGroups = @(Get-AzManagementGroup)
    Write-Host "  $($managementGroups.Count) management group(s)" -ForegroundColor $CommandInfo
    $ManagementGroupRoot = Join-Path (ConvertTo-PlatformPath $PolicyRoot) "managementGroups"
    foreach ($managementGroup in $managementGroups)
    {
        $managementGroupName = $managementGroup.Name
        Write-Host "`nProcessing management group $($managementGroupName) ($($managementGroup.DisplayName))" -ForegroundColor $MenuColor
        $managementGroupDir = Join-Path $ManagementGroupRoot (MakeFsCompatiblePath $managementGroupName)
        try
        {
            $mgDefinitions = @(Get-AzPolicyDefinition -Custom -ManagementGroupId $managementGroupName -ErrorAction Stop)
            Write-Host "  $($mgDefinitions.Count) custom policy definition(s)" -ForegroundColor $CommandInfo
            Save-PolicyJson -InputObject $mgDefinitions -FilePath (Join-Path $managementGroupDir "definitions.json")

            $mgInitiatives = @(Get-AzPolicySetDefinition -Custom -ManagementGroupId $managementGroupName -ErrorAction Stop)
            Write-Host "  $($mgInitiatives.Count) custom initiative(s)" -ForegroundColor $CommandInfo
            Save-PolicyJson -InputObject $mgInitiatives -FilePath (Join-Path $managementGroupDir "initiatives.json")
        }
        catch
        {
            Write-Host "  Can't read policies for management group $($managementGroupName): $($_.Exception.Message)" -ForegroundColor $CommandWarning
        }
    }
}

# Built-in definitions and initiatives (tenant-wide, once)
if ($IncludeBuiltin)
{
    Write-Host "`nExporting built-in definitions and initiatives" -ForegroundColor $MenuColor
    $builtinDir = Join-Path (ConvertTo-PlatformPath $PolicyRoot) "builtin"
    $builtinDefinitions = @(Get-AzPolicyDefinition -Builtin)
    Write-Host "  $($builtinDefinitions.Count) built-in policy definition(s)" -ForegroundColor $CommandInfo
    Save-PolicyJson -InputObject $builtinDefinitions -FilePath (Join-Path $builtinDir "definitions.json")

    $builtinInitiatives = @(Get-AzPolicySetDefinition -Builtin)
    Write-Host "  $($builtinInitiatives.Count) built-in initiative(s)" -ForegroundColor $CommandInfo
    Save-PolicyJson -InputObject $builtinInitiatives -FilePath (Join-Path $builtinDir "initiatives.json")
}

# Make JSON git-ready if requested
if ($ExportGitFriendly -eq $true -and $GitReadyFiles.Count -gt 0)
{
    Write-Host "Making $($GitReadyFiles.Count) JSON file(s) git-ready" -ForegroundColor $CommandInfo
    Make-JsonGitReady -Path @($GitReadyFiles)
}

# Stopping Transcript
Stop-Transcript | Out-Null
