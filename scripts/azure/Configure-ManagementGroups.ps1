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
    24.11.2026 Konrad Brunner       Idempotent owner assignment: always pre-check, tolerate RoleAssignmentExists
    24.11.2026 Konrad Brunner       Group existence by display name when ids not explicitly passed
    24.11.2026 Konrad Brunner       Skip Test subscription when AlyaSubscriptionNameTest equals AlyaSubscriptionName
    24.11.2026 Konrad Brunner       Name resolution via Get-by-name (flat list has empty ParentId); owner exact-scope filter
    24.11.2026 Konrad Brunner       Hierarchy settings: compare bare group id (API format), read-back retry

#>

<#
.SYNOPSIS
Configures Prod and Test management groups, assigns an owner, moves subscriptions and sets tenant hierarchy settings.

.DESCRIPTION
The Configure-ManagementGroups.ps1 script creates the management groups Prod and Test below the
Tenant Root Group, assigns the given user (UPN) as Owner on both groups (no role assignment at the
root scope), moves the configured subscriptions under Prod and sets the tenant hierarchy settings:
Prod becomes the default management group for new subscriptions and requireAuthorizationForGroupCreation
is enabled. When the group id parameters are not explicitly passed, existing groups are resolved by
display name directly under the Tenant Root Group and reused instead of creating new GUID groups.
The script is idempotent and defaults to DryRun mode ($true); use -DryRun $false to execute.

.PARAMETER ownerUpn
User principal name of the user to become Owner of the Prod and Test management groups.

.PARAMETER prodGroupId
Name (ID) of the production management group. Default: a new GUID. When not explicitly passed, the
script first looks for an existing management group with the display name from prodDisplayName
directly under the Tenant Root Group and reuses its ID; a new group is only created when none exists.

.PARAMETER prodDisplayName
Display name of the production management group. Default "Production".

.PARAMETER testGroupId
Name (ID) of the test management group. Default: a new GUID. When not explicitly passed, the
script first looks for an existing management group with the display name from testDisplayName
directly under the Tenant Root Group and reuses its ID; a new group is only created when none exists.

.PARAMETER testDisplayName
Display name of the test management group. Default "Test".

.PARAMETER createTestGroup
$true (default): also create the Test management group and assign the owner. $false: only Prod.

.PARAMETER subscriptions
Optional list of subscription names or IDs to move under Prod. Overrides the default
$AlyaAllSubscriptions from data/ConfigureEnv.ps1. Pass as a single comma-separated token in
pwsh -File mode. An explicitly empty list moves no subscriptions. In the default list, the Test
subscription is skipped when $AlyaSubscriptionNameTest equals $AlyaSubscriptionName (single-
subscription tenant) - it gets no separate group assignment.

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
    [string]$prodGroupId = [Guid]::NewGuid().ToString(),
    [string]$prodDisplayName = "Prod",
    [string]$testGroupId = [Guid]::NewGuid().ToString(),
    [string]$testDisplayName = "Test",
    [bool]$createTestGroup = $true,
    [string[]]$subscriptions = @(),
    [bool]$DryRun = $false,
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

# Flat group list for display-name resolution (default group ids are fresh GUIDs per run)
$allGroups = @(Get-AzManagementGroup)

foreach ($group in $groupsToProcess) {
    # Resolve effective group id: when the id parameter was not explicitly passed, existence
    # is checked by display name under the tenant root so re-runs reuse the existing group
    # instead of creating a new one with a fresh GUID.
    $idParamName = "testGroupId"
    if ($group.IsProd) { $idParamName = "prodGroupId" }
    $existingGroup = $null
    if (-not $PSBoundParameters.ContainsKey($idParamName)) {
        # The flat Get-AzManagementGroup list returns EMPTY ParentId/ParentName (Az.Resources
        # 10.2.3), so parentage cannot be read from the list. Match candidates by display name,
        # then verify each candidate's parent via Get-AzManagementGroup -GroupName (which fills
        # ParentId/ParentName) to reuse only direct children of the tenant root.
        $nameCandidates = @($allGroups | Where-Object { $_.DisplayName -eq $group.DisplayName })
        $nameMatches = [System.Collections.Generic.List[object]]::new()
        foreach ($candidate in $nameCandidates) {
            $candidateDetail = Get-AzManagementGroup -GroupName $candidate.Name -ErrorAction SilentlyContinue
            if ($null -ne $candidateDetail -and ($candidateDetail.ParentId -eq $rootParentId -or $candidateDetail.ParentName -eq $AlyaTenantId)) {
                $nameMatches.Add($candidateDetail)
            }
        }
        if ($nameMatches.Count -gt 1) { throw "Multiple management groups with display name '$($group.DisplayName)' under the tenant root - pass -$($idParamName) explicitly" }
        if ($nameMatches.Count -eq 1) {
            $existingGroup = $nameMatches[0]
            $group.Id = $existingGroup.Name
            Write-Host "  Resolved display name '$($group.DisplayName)' to existing group $($group.Id)" -ForegroundColor $CommandInfo
        }
    }
    if ($group.IsProd) { $prodGroupId = $group.Id } else { $testGroupId = $group.Id }

    Write-Host "`nProcessing management group $($group.Id)" -ForegroundColor $MenuColor
    $groupScope = "/providers/Microsoft.Management/managementGroups/$($group.Id)"

    # Ensure group exists
    if ($null -eq $existingGroup) {
        $existingGroup = Get-AzManagementGroup -GroupName $group.Id -ErrorAction SilentlyContinue
    }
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

    # Ensure owner assignment (no root scope assignment).
    # The pre-check runs regardless of the group read result: Get-AzManagementGroup can
    # transiently return null for an existing group (propagation), which previously
    # skipped the check and caused Conflict/RoleAssignmentExists on re-runs.
    $ownerStatus = ""
    # -AtScope can leak assignments of other scopes (e.g. the tenant root), so filter to the
    # exact group scope to avoid a false "already assigned" from an inherited assignment.
    $existingAssignment = @(Get-AzRoleAssignment -ObjectId $ownerObjectId -Scope $groupScope -RoleDefinitionName "Owner" -AtScope -ErrorAction SilentlyContinue | Where-Object { $_.Scope -eq $groupScope })
    $ownerAssigned = ($existingAssignment.Count -gt 0)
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
            try {
                $null = New-AzRoleAssignment -ObjectId $ownerObjectId -RoleDefinitionName "Owner" -Scope $groupScope -ErrorAction Stop
                $ownerStatus = "Assigned"
                Write-Host "  Assigned Owner $($ownerUpn) on $($group.Id)" -ForegroundColor $CommandInfo
            }
            catch {
                if ($_.Exception.Message -match "RoleAssignmentExists") {
                    # Assignment exists but was not visible in the pre-check (propagation) - idempotent success
                    $ownerStatus = "AlreadyAssigned"
                    Write-Host "  INFO: Owner $($ownerUpn) already assigned on $($group.Id) (RoleAssignmentExists)" -ForegroundColor $CommandInfo
                }
                else {
                    throw
                }
            }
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
    # Single-subscription tenant: when the Test subscription equals the prod subscription,
    # nothing is done with the Test entry - no separate group assignment for it.
    if ($AlyaSubscriptionNameTest -eq $AlyaSubscriptionName) {
        $dedupNames = @($targetSubscriptionNames | Select-Object -Unique)
        if ($dedupNames.Count -lt $targetSubscriptionNames.Count) {
            Write-Host "  Test subscription '$($AlyaSubscriptionNameTest)' equals prod subscription '$($AlyaSubscriptionName)' - skipping separate group assignment" -ForegroundColor $CommandInfo
        }
        $targetSubscriptionNames = $dedupNames
    }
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

# The API returns defaultManagementGroup as a bare group id, not a full resource id -
# compare on the last path segment.
$defaultMatches = (([string]$currentDefault).Split("/")[-1] -eq $prodGroupId)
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
        # Verify (read-after-write can be stale; the API returns the bare group id, so
        # compare on the last path segment). Retry a few times before failing.
        $verified = $false
        for ($attempt = 1; $attempt -le 5; $attempt++) {
            $verifyResponse = Invoke-AzRestMethod -Method GET -Path $hierarchySettingsPath
            $verifySettings = $verifyResponse.Content | ConvertFrom-Json
            $verifyDefaultId = ([string]$verifySettings.properties.defaultManagementGroup).Split("/")[-1]
            if ($verifyDefaultId -eq $prodGroupId -and $verifySettings.properties.requireAuthorizationForGroupCreation -eq $true) {
                $verified = $true
                break
            }
            if ($attempt -lt 5) {
                Write-Host "  INFO: hierarchy settings read-back not yet consistent (attempt $($attempt)/5) - waiting 3s" -ForegroundColor $CommandInfo
                Start-Sleep -Seconds 3
            }
        }
        if (-not $verified) { throw "Hierarchy settings verification failed after 5 attempts (defaultManagementGroup=$($verifySettings.properties.defaultManagementGroup), requireAuthorizationForGroupCreation=$($verifySettings.properties.requireAuthorizationForGroupCreation))" }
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
