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
    23.11.2026 Konrad Brunner       Initial Version

#>

<#
.SYNOPSIS
Configures Prod and Test management groups, assigns an owner, moves subscriptions and sets tenant hierarchy settings.

.DESCRIPTION
The Configure-ManagementGroups.ps1 script creates the management groups Prod and Test below the
Tenant Root Group, assigns the given user (UPN) as Owner on both groups (no role assignment at the
root scope), moves the configured subscriptions under Prod and sets the tenant hierarchy settings:
Prod becomes the default management group for new subscriptions and requireAuthorizationForGroupCreation
is enabled. The script is idempotent and defaults to DryRun mode ($true); use -DryRun $false to execute.

.PARAMETER ownerUpn
User principal name of the user to become Owner of the Prod and Test management groups.

.PARAMETER prodGroupId
Name (ID) of the production management group. Default "prod".

.PARAMETER prodDisplayName
Display name of the production management group. Default "Production".

.PARAMETER testGroupId
Name (ID) of the test management group. Default "test".

.PARAMETER testDisplayName
Display name of the test management group. Default "Test".

.PARAMETER createTestGroup
$true (default): also create the Test management group and assign the owner. $false: only Prod.

.PARAMETER subscriptions
Optional list of subscription names or IDs to move under Prod. Overrides the default
$AlyaAllSubscriptions from data/ConfigureEnv.ps1. Pass as a single comma-separated token in
pwsh -File mode. An explicitly empty list moves no subscriptions.

.PARAMETER DryRun
$true (default): only read-only operations, all changes are logged as "would" actions.
$false: the operations are executed for real.

.PARAMETER PassThru
$true: return a report object. $false (default): no output.

.INPUTS
None. The script does not accept pipeline input.

.OUTPUTS
None by default. With -PassThru $true a report object is returned.

.EXAMPLE
PS> .\Configure-ManagementGroups.ps1 -ownerUpn "admin@contoso.com"

.EXAMPLE
PS> .\Configure-ManagementGroups.ps1 -ownerUpn "admin@contoso.com" -DryRun $false -PassThru $true

.NOTES
Copyright          : (c) Alya Consulting, 2019-2026
Author             : Konrad Brunner
License            : GNU General Public License v3.0 or later (https://www.gnu.org/licenses/gpl-3.0.txt)
Base Configuration : https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration.
#>

[CmdletBinding()]
Param(
    [Parameter(Mandatory = $true)]
    [string]$ownerUpn,
    [string]$prodGroupId = "prod",
    [string]$prodDisplayName = "Production",
    [string]$testGroupId = "test",
    [string]$testDisplayName = "Test",
    [bool]$createTestGroup = $true,
    [string[]]$subscriptions = @(),
    [bool]$DryRun = $true,
    [bool]$PassThru = $false
)

# Normalize array parameter (pwsh -File mode binds a single comma token)
$subscriptions = @($subscriptions | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim() } | Where-Object { -Not [string]::IsNullOrEmpty($_) })

# Loading configuration
. $PSScriptRoot\..\..\01_ConfigureEnv.ps1

# Starting Transcript
Start-Transcript -Path "$($AlyaLogs)\scripts\azure\Configure-ManagementGroups-$($AlyaTimeString).log" -IncludeInvocationHeader -Force | Out-Null

# Checking modules
Write-Host "Checking modules" -ForegroundColor $CommandInfo
Install-ModuleIfNotInstalled "Az.Accounts"
Install-ModuleIfNotInstalled "Az.Resources"

# Logins
LoginTo-Az -SubscriptionName $AlyaSubscriptionName

# =============================================================
# Azure stuff
# =============================================================

Write-Host "`n`n=====================================================" -ForegroundColor $CommandInfo
Write-Host "Infrastructure | Configure-ManagementGroups | AZURE" -ForegroundColor $CommandInfo
Write-Host "=====================================================`n" -ForegroundColor $CommandInfo

if ($DryRun) { Write-Host "DRY RUN mode - no changes will be made" -ForegroundColor $MenuColor }

# Getting context
$Context = Get-AzContext
if (-Not $Context) {
    Write-Error "Can't get Az context! Not logged in?" -ErrorAction Continue
    Exit 1
}

# Tenant root group
$rootGroup = Get-AzManagementGroup -GroupName $AlyaTenantId -ErrorAction SilentlyContinue
if ($null -eq $rootGroup) { throw "Tenant Root Group '$($AlyaTenantId)' not found" }
Write-Host "Tenant Root Group: $($rootGroup.Name) ($($rootGroup.DisplayName))" -ForegroundColor $CommandInfo

# Resolve owner UPN to object id
$ownerUser = Get-AzADUser -UserPrincipalName $ownerUpn -ErrorAction SilentlyContinue
if ($null -eq $ownerUser) { throw "User '$($ownerUpn)' not found" }
$ownerObjectId = $ownerUser.Id
Write-Host "Owner: $($ownerUpn) -> $($ownerObjectId)" -ForegroundColor $CommandInfo

# Report collectors
$groupReports = [System.Collections.Generic.List[object]]::new()
$subscriptionReports = [System.Collections.Generic.List[object]]::new()

# Groups to process (List.Add avoids the += IEnumerable child-enumeration trap)
$groupsToProcess = [System.Collections.Generic.List[object]]::new()
$groupsToProcess.Add([PSCustomObject]@{ Id = $prodGroupId; DisplayName = $prodDisplayName; IsProd = $true })
if ($createTestGroup) {
    $groupsToProcess.Add([PSCustomObject]@{ Id = $testGroupId; DisplayName = $testDisplayName; IsProd = $false })
}

$rootParentId = "/providers/Microsoft.Management/managementGroups/$($AlyaTenantId)"

foreach ($group in $groupsToProcess) {
    Write-Host "`nProcessing management group $($group.Id)" -ForegroundColor $MenuColor
    $groupScope = "/providers/Microsoft.Management/managementGroups/$($group.Id)"

    # Ensure group exists
    $existingGroup = Get-AzManagementGroup -GroupName $group.Id -ErrorAction SilentlyContinue
    $groupStatus = ""
    if ($null -ne $existingGroup) {
        $groupStatus = "AlreadyExists"
        Write-Host "  Management group $($group.Id) already exists" -ForegroundColor $CommandInfo
    }
    else {
        if ($DryRun) {
            $groupStatus = "WouldCreate"
            Write-Host "  [DryRun] would create management group $($group.Id) ($($group.DisplayName)) under root" -ForegroundColor $CommandInfo
        }
        else {
            $null = New-AzManagementGroup -GroupName $group.Id -DisplayName $group.DisplayName -ParentId $rootParentId
            $groupStatus = "Created"
            Write-Host "  Created management group $($group.Id) ($($group.DisplayName))" -ForegroundColor $CommandInfo
        }
    }

    # Ensure owner assignment (no root scope assignment)
    $ownerStatus = ""
    $ownerAssigned = $false
    if ($null -ne $existingGroup) {
        $existingAssignment = @(Get-AzRoleAssignment -ObjectId $ownerObjectId -Scope $groupScope -RoleDefinitionName "Owner" -AtScope -ErrorAction SilentlyContinue)
        $ownerAssigned = ($existingAssignment.Count -gt 0)
    }
    if ($ownerAssigned) {
        $ownerStatus = "AlreadyAssigned"
        Write-Host "  Owner $($ownerUpn) already assigned on $($group.Id)" -ForegroundColor $CommandInfo
    }
    else {
        if ($DryRun) {
            $ownerStatus = "WouldAssign"
            Write-Host "  [DryRun] would assign Owner $($ownerUpn) on $($group.Id)" -ForegroundColor $CommandInfo
        }
        else {
            $null = New-AzRoleAssignment -ObjectId $ownerObjectId -RoleDefinitionName "Owner" -Scope $groupScope
            $ownerStatus = "Assigned"
            Write-Host "  Assigned Owner $($ownerUpn) on $($group.Id)" -ForegroundColor $CommandInfo
        }
    }

    $groupReports.Add([PSCustomObject]@{
        Id = $group.Id
        DisplayName = $group.DisplayName
        GroupStatus = $groupStatus
        OwnerStatus = $ownerStatus
    })
}

# Move subscriptions under Prod
if ($PSBoundParameters.ContainsKey("subscriptions")) {
    $targetSubscriptionNames = @($subscriptions)
}
else {
    $targetSubscriptionNames = @($AlyaAllSubscriptions)
}
Write-Host "`nSubscriptions to move under $($prodGroupId): $($targetSubscriptionNames -join ', ')" -ForegroundColor $CommandInfo

if ($targetSubscriptionNames.Count -gt 0) {
    $allSubscriptions = @(Get-AzSubscription)
    foreach ($subscriptionName in $targetSubscriptionNames) {
        $subscription = $allSubscriptions | Where-Object { $_.Id -eq $subscriptionName -or $_.Name -eq $subscriptionName } | Select-Object -First 1
        if ($null -eq $subscription) { throw "Subscription '$($subscriptionName)' not found in tenant" }
        $subscriptionId = $subscription.Id

        $alreadyUnderProd = $false
        $existingSub = Get-AzManagementGroupSubscription -GroupName $prodGroupId -SubscriptionId $subscriptionId -ErrorAction SilentlyContinue
        if ($null -ne $existingSub) { $alreadyUnderProd = $true }

        $subStatus = ""
        if ($alreadyUnderProd) {
            $subStatus = "AlreadyUnderProd"
            Write-Host "  Subscription $($subscription.Name) already under $($prodGroupId)" -ForegroundColor $CommandInfo
        }
        else {
            if ($DryRun) {
                $subStatus = "WouldMove"
                Write-Host "  [DryRun] would move subscription $($subscription.Name) under $($prodGroupId)" -ForegroundColor $CommandInfo
            }
            else {
                $null = New-AzManagementGroupSubscription -GroupName $prodGroupId -SubscriptionId ([Guid]$subscriptionId)
                $subStatus = "Moved"
                Write-Host "  Moved subscription $($subscription.Name) under $($prodGroupId)" -ForegroundColor $CommandInfo
            }
        }
        $subscriptionReports.Add([PSCustomObject]@{
            Name = $subscription.Name
            Id = $subscriptionId
            Status = $subStatus
        })
    }
}

# Hierarchy settings at root (default management group + require authorization).
# These are root configuration, NOT role assignments - MT.1056/ALY-AZ-001 stays green.
# Uses the REST hierarchy-settings endpoint (settings/default). The Az HierarchySetting
# cmdlets in Az.Resources 10.2.3 address the wrong settings resource name (settings/<GroupId>).
Write-Host "`nConfiguring hierarchy settings at root" -ForegroundColor $MenuColor
$desiredDefaultManagementGroup = "/providers/Microsoft.Management/managementGroups/$($prodGroupId)"
$hierarchySettingsPath = "/providers/Microsoft.Management/managementGroups/$($AlyaTenantId)/settings/default?api-version=2020-05-01"

$currentDefault = $null
$currentRequireAuth = $false
$settingsResponse = Invoke-AzRestMethod -Method GET -Path $hierarchySettingsPath
if ($settingsResponse.StatusCode -eq 200) {
    $currentSettings = $settingsResponse.Content | ConvertFrom-Json
    $currentDefault = $currentSettings.properties.defaultManagementGroup
    $currentRequireAuth = $currentSettings.properties.requireAuthorizationForGroupCreation
}
elseif ($settingsResponse.StatusCode -eq 404) {
    Write-Host "  Hierarchy settings not present yet - will be created" -ForegroundColor $CommandInfo
}
else {
    throw "Reading hierarchy settings failed (HTTP $($settingsResponse.StatusCode)): $($settingsResponse.Content)"
}
Write-Host "  Current: defaultManagementGroup=$($currentDefault), requireAuthorizationForGroupCreation=$($currentRequireAuth)" -ForegroundColor $CommandInfo

$defaultMatches = ([string]$currentDefault -eq $desiredDefaultManagementGroup)
$authMatches = ($currentRequireAuth -eq $true)
$hierarchyStatus = ""
if ($defaultMatches -and $authMatches) {
    $hierarchyStatus = "AlreadyConfigured"
    Write-Host "  Hierarchy settings already configured" -ForegroundColor $CommandInfo
}
else {
    if ($DryRun) {
        $hierarchyStatus = "WouldUpdate"
        Write-Host "  [DryRun] would set defaultManagementGroup=$($desiredDefaultManagementGroup), requireAuthorizationForGroupCreation=True" -ForegroundColor $CommandInfo
    }
    else {
        $payload = @{ properties = @{ defaultManagementGroup = $desiredDefaultManagementGroup; requireAuthorizationForGroupCreation = $true } } | ConvertTo-Json -Depth 5
        $updateResponse = Invoke-AzRestMethod -Method PUT -Path $hierarchySettingsPath -Payload $payload
        if ($updateResponse.StatusCode -ne 200 -and $updateResponse.StatusCode -ne 201) { throw "Updating hierarchy settings failed (HTTP $($updateResponse.StatusCode)): $($updateResponse.Content)" }
        $hierarchyStatus = "Updated"
        Write-Host "  Updated hierarchy settings" -ForegroundColor $CommandInfo
        # Verify
        $verifyResponse = Invoke-AzRestMethod -Method GET -Path $hierarchySettingsPath
        $verifySettings = $verifyResponse.Content | ConvertFrom-Json
        if ($verifySettings.properties.defaultManagementGroup -ne $desiredDefaultManagementGroup -or $verifySettings.properties.requireAuthorizationForGroupCreation -ne $true) {
            throw "Hierarchy settings verification failed"
        }
        Write-Host "  Verified hierarchy settings" -ForegroundColor $CommandInfo
    }
}

# Build report
$result = [PSCustomObject]@{
    TenantRootGroupId = $AlyaTenantId
    OwnerUpn = $ownerUpn
    OwnerObjectId = $ownerObjectId
    DryRun = $DryRun
    Groups = @($groupReports)
    Subscriptions = @($subscriptionReports)
    HierarchySettings = [PSCustomObject]@{
        DefaultManagementGroup = $desiredDefaultManagementGroup
        RequireAuthorizationForGroupCreation = $true
        Status = $hierarchyStatus
    }
}

# Stopping Transcript
Stop-Transcript | Out-Null

if ($PassThru) { $result }
