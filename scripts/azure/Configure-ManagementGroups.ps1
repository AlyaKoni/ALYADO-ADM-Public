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
    07.12.2026 Konrad Brunner       Temporary elevated access + Hierarchy Settings Administrator for hierarchy settings
    07.12.2026 Konrad Brunner       Help text corrected: DryRun defaults to false (executes sharp)
    07.12.2026 Konrad Brunner       Route Test subscription to Test group when it differs from prod subscription

#>

<#
.SYNOPSIS
Configures Prod and Test management groups, assigns an owner, moves subscriptions and sets tenant hierarchy settings.

.DESCRIPTION
The Configure-ManagementGroups.ps1 script creates the management groups Prod and Test below the
Tenant Root Group, assigns the given user (UPN) as Owner on both groups (no role assignment at the
root scope), moves the configured subscriptions under Prod (the Test subscription under Test when
it differs from the prod subscription) and sets the tenant hierarchy settings:
Prod becomes the default management group for new subscriptions and requireAuthorizationForGroupCreation
is enabled. When the group id parameters are not explicitly passed, existing groups are resolved by
display name directly under the Tenant Root Group and reused instead of creating new GUID groups.
The script is idempotent and runs sharp by default (DryRun = $false); use -DryRun $true for a read-only preview.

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
Optional list of subscription names or IDs to move under their target group (Prod/Test). Overrides the default
$AlyaAllSubscriptions from data/ConfigureEnv.ps1. Pass as a single comma-separated token in
pwsh -File mode. An explicitly empty list moves no subscriptions. In the default list, the Test
subscription is skipped when $AlyaSubscriptionNameTest equals $AlyaSubscriptionName (single-
subscription tenant) - it gets no separate group assignment.

.PARAMETER DryRun
$false (default): the operations are executed for real (sharp).
$true: only read-only operations, all changes are logged as "would" actions.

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

# Move subscriptions under their target group (Prod, or Test for the Test subscription)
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
Write-Host "`nSubscriptions to move (Prod=$($prodGroupId), Test=$($testGroupId)): $($targetSubscriptionNames -join ', ')" -ForegroundColor $CommandInfo

if ($targetSubscriptionNames.Count -gt 0) {
    $allSubscriptions = @(Get-AzSubscription)
    foreach ($subscriptionName in $targetSubscriptionNames) {
        $subscription = $allSubscriptions | Where-Object { $_.Id -eq $subscriptionName -or $_.Name -eq $subscriptionName } | Select-Object -First 1
        if ($null -eq $subscription) { throw "Subscription '$($subscriptionName)' not found in tenant" }
        $subscriptionId = $subscription.Id

        # Route the Test subscription to the Test group when it differs from the prod subscription
        # and the Test group is part of this configuration; everything else goes to Prod.
        $targetGroupId = $prodGroupId
        $isTestSubscription = ($AlyaSubscriptionNameTest -ne $AlyaSubscriptionName) -and ($subscription.Name -eq $AlyaSubscriptionNameTest -or $subscription.Id -eq $AlyaSubscriptionNameTest)
        if ($isTestSubscription -and $createTestGroup) {
            $targetGroupId = $testGroupId
        }

        $alreadyUnderTarget = $false
        $existingSub = Get-AzManagementGroupSubscription -GroupName $targetGroupId -SubscriptionId $subscriptionId -ErrorAction SilentlyContinue
        if ($null -ne $existingSub) { $alreadyUnderTarget = $true }

        $subStatus = ""
        if ($alreadyUnderTarget) {
            if ($targetGroupId -eq $prodGroupId) { $subStatus = "AlreadyUnderProd" } else { $subStatus = "AlreadyUnderTest" }
            Write-Host "  Subscription $($subscription.Name) already under $($targetGroupId)" -ForegroundColor $CommandInfo
        }
        else {
            if ($DryRun) {
                $subStatus = "WouldMove"
                Write-Host "  [DryRun] would move subscription $($subscription.Name) under $($targetGroupId)" -ForegroundColor $CommandInfo
            }
            else {
                $null = New-AzManagementGroupSubscription -GroupName $targetGroupId -SubscriptionId ([Guid]$subscriptionId)
                $subStatus = "Moved"
                Write-Host "  Moved subscription $($subscription.Name) under $($targetGroupId)" -ForegroundColor $CommandInfo
            }
        }
        $subscriptionReports.Add([PSCustomObject]@{
            Name = $subscription.Name
            Id = $subscriptionId
            TargetGroup = $targetGroupId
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

# Temporary elevated access state for the hierarchy settings operation (cleaned up in finally).
$hierarchyUser = $null
$hierarchyElevated = $false
$hierarchySettingsRoleAssigned = $false
$rootManagementGroupScope = "/providers/Microsoft.Management/managementGroups/$($AlyaTenantId)"
try {
    # Elevated access for hierarchy settings (root scope).
    # Configuring hierarchy settings requires Microsoft.Management/managementgroups/settings/write on the
    # root management group, granted only by the built-in role "Hierarchy Settings Administrator".
    # User Access Administrator (elevated access) alone is NOT sufficient, but it enables assigning that
    # role temporarily. Both temporary assignments are removed in the finally block below - no permanent
    # root scope assignment remains (MT.1056/ALY-AZ-001 stays green). DryRun performs no elevation.
    if (-not $DryRun) {
        if ($Context.Account.Type -ne "ServicePrincipal") {
            $hierarchyUser = Get-AzADUser -UserPrincipalName $Context.Account.Id -ErrorAction SilentlyContinue
            if ($null -eq $hierarchyUser) { throw "User '$($Context.Account.Id)' not found - cannot elevate access for hierarchy settings" }
            # Checking tenant setting "Access management for Azure resources" (User Access Administrator at root scope)
            $rootRoleAssignment = @(Get-AzRoleAssignment -Scope "/" -RoleDefinitionName "User Access Administrator" -ObjectId $hierarchyUser.Id -ErrorAction SilentlyContinue | Where-Object { $_.Scope -eq "/" })
            if ($rootRoleAssignment.Count -eq 0) {
                Write-Host "  Enabling access management for Azure resources" -ForegroundColor $CommandInfo
                $elevateResponse = Invoke-AzRestMethod -Method POST -Path "/providers/Microsoft.Authorization/elevateAccess?api-version=2016-07-01"
                if ($elevateResponse.StatusCode -lt 200 -or $elevateResponse.StatusCode -ge 300) {
                    throw "Enabling 'Access management for Azure resources' failed (HTTP $($elevateResponse.StatusCode)): $($elevateResponse.Content). Requires Global Administrator (PIM activation may be pending)."
                }
            }
            $hierarchyElevated = $true
            # Temporarily assign "Hierarchy Settings Administrator" on the root management group
            $settingsRoleAssignment = @(Get-AzRoleAssignment -Scope $rootManagementGroupScope -RoleDefinitionName "Hierarchy Settings Administrator" -ObjectId $hierarchyUser.Id -ErrorAction SilentlyContinue | Where-Object { $_.Scope -eq $rootManagementGroupScope })
            if ($settingsRoleAssignment.Count -eq 0) {
                Write-Host "  Assigning temporary 'Hierarchy Settings Administrator' on root management group" -ForegroundColor $CommandInfo
                $null = New-AzRoleAssignment -ObjectId $hierarchyUser.Id -RoleDefinitionName "Hierarchy Settings Administrator" -Scope $rootManagementGroupScope -ErrorAction Stop
                $hierarchySettingsRoleAssigned = $true
            }
        }
        else {
            Write-Warning "App login (Service Principal): cannot elevate 'Access management for Azure resources'. Hierarchy settings are attempted with the existing permissions of the service principal."
        }
    }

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
} finally {
    # Remove the temporary "Hierarchy Settings Administrator" assignment (only if this run created it).
    # Done before de-elevating, while authorization write is still available.
    if ($hierarchySettingsRoleAssigned) {
        Write-Host "  Removing temporary 'Hierarchy Settings Administrator' from root management group" -ForegroundColor $CommandInfo
        $settingsRoleRetries = 0
        $settingsRoleAssignment = @(Get-AzRoleAssignment -Scope $rootManagementGroupScope -RoleDefinitionName "Hierarchy Settings Administrator" -ObjectId $hierarchyUser.Id -ErrorAction SilentlyContinue | Where-Object { $_.Scope -eq $rootManagementGroupScope })
        while ($settingsRoleAssignment.Count -gt 0 -and $settingsRoleRetries -le 6) {
            $null = Remove-AzRoleAssignment -ObjectId $hierarchyUser.Id -RoleDefinitionName "Hierarchy Settings Administrator" -Scope $rootManagementGroupScope -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 10
            $settingsRoleAssignment = @(Get-AzRoleAssignment -Scope $rootManagementGroupScope -RoleDefinitionName "Hierarchy Settings Administrator" -ObjectId $hierarchyUser.Id -ErrorAction SilentlyContinue | Where-Object { $_.Scope -eq $rootManagementGroupScope })
            $settingsRoleRetries++
        }
        if ($settingsRoleAssignment.Count -gt 0) {
            Write-Warning "Was not able to remove temporary 'Hierarchy Settings Administrator' for user $($hierarchyUser.Id) from root management group"
        }
    }
    # Always reset "Access management for Azure resources" to No (regardless of the prior state).
    if ($hierarchyElevated) {
        Write-Host "  Disabling access management for Azure resources" -ForegroundColor $CommandInfo
        $rootRoleRetries = 0
        $rootRoleAssignment = @(Get-AzRoleAssignment -Scope "/" -RoleDefinitionName "User Access Administrator" -ObjectId $hierarchyUser.Id -ErrorAction SilentlyContinue | Where-Object { $_.Scope -eq "/" })
        while ($rootRoleAssignment.Count -gt 0 -and $rootRoleRetries -le 6) {
            $null = Remove-AzRoleAssignment -Scope "/" -RoleDefinitionName "User Access Administrator" -ObjectId $hierarchyUser.Id -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 10
            $rootRoleAssignment = @(Get-AzRoleAssignment -Scope "/" -RoleDefinitionName "User Access Administrator" -ObjectId $hierarchyUser.Id -ErrorAction SilentlyContinue | Where-Object { $_.Scope -eq "/" })
            $rootRoleRetries++
        }
        if ($rootRoleAssignment.Count -gt 0) {
            Write-Warning "Was not able to disable 'Access management for Azure resources' for user $($hierarchyUser.Id)"
        }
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

# SIG # Begin signature block
# MII2OwYJKoZIhvcNAQcCoII2LDCCNigCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDT+TubyrNab19G
# pWtHU8q/I6TlB45CLpm/LUe9Gq59J6CCFIswggWiMIIEiqADAgECAhB4AxhCRXCK
# Qc9vAbjutKlUMA0GCSqGSIb3DQEBDAUAMEwxIDAeBgNVBAsTF0dsb2JhbFNpZ24g
# Um9vdCBDQSAtIFIzMRMwEQYDVQQKEwpHbG9iYWxTaWduMRMwEQYDVQQDEwpHbG9i
# YWxTaWduMB4XDTIwMDcyODAwMDAwMFoXDTI5MDMxODAwMDAwMFowUzELMAkGA1UE
# BhMCQkUxGTAXBgNVBAoTEEdsb2JhbFNpZ24gbnYtc2ExKTAnBgNVBAMTIEdsb2Jh
# bFNpZ24gQ29kZSBTaWduaW5nIFJvb3QgUjQ1MIICIjANBgkqhkiG9w0BAQEFAAOC
# Ag8AMIICCgKCAgEAti3FMN166KuQPQNysDpLmRZhsuX/pWcdNxzlfuyTg6qE9aND
# m5hFirhjV12bAIgEJen4aJJLgthLyUoD86h/ao+KYSe9oUTQ/fU/IsKjT5GNswWy
# KIKRXftZiAULlwbCmPgspzMk7lA6QczwoLB7HU3SqFg4lunf+RuRu4sQLNLHQx2i
# CXShgK975jMKDFlrjrz0q1qXe3+uVfuE8ID+hEzX4rq9xHWhb71hEHREspgH4nSr
# /2jcbCY+6R/l4ASHrTDTDI0DfFW4FnBcJHggJetnZ4iruk40mGtwEd44ytS+ocCc
# 4d8eAgHYO+FnQ4S2z/x0ty+Eo7+6CTc9Z2yxRVwZYatBg/WsHet3DUZHc86/vZWV
# 7Z0riBD++ljop1fhs8+oWukHJZsSxJ6Acj2T3IyU3ztE5iaA/NLDA/CMDNJF1i7n
# j5ie5gTuQm5nfkIWcWLnBPlgxmShtpyBIU4rxm1olIbGmXRzZzF6kfLUjHlufKa7
# fkZvTcWFEivPmiJECKiFN84HYVcGFxIkwMQxc6GYNVdHfhA6RdktpFGQmKmgBzfE
# ZRqqHGsWd/enl+w/GTCZbzH76kCy59LE+snQ8FB2dFn6jW0XMr746X4D9OeHdZrU
# SpEshQMTAitCgPKJajbPyEygzp74y42tFqfT3tWbGKfGkjrxgmPxLg4kZN8CAwEA
# AaOCAXcwggFzMA4GA1UdDwEB/wQEAwIBhjATBgNVHSUEDDAKBggrBgEFBQcDAzAP
# BgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBQfAL9GgAr8eDm3pbRD2VZQu86WOzAf
# BgNVHSMEGDAWgBSP8Et/qC5FJK5NUPpjmove4t0bvDB6BggrBgEFBQcBAQRuMGww
# LQYIKwYBBQUHMAGGIWh0dHA6Ly9vY3NwLmdsb2JhbHNpZ24uY29tL3Jvb3RyMzA7
# BggrBgEFBQcwAoYvaHR0cDovL3NlY3VyZS5nbG9iYWxzaWduLmNvbS9jYWNlcnQv
# cm9vdC1yMy5jcnQwNgYDVR0fBC8wLTAroCmgJ4YlaHR0cDovL2NybC5nbG9iYWxz
# aWduLmNvbS9yb290LXIzLmNybDBHBgNVHSAEQDA+MDwGBFUdIAAwNDAyBggrBgEF
# BQcCARYmaHR0cHM6Ly93d3cuZ2xvYmFsc2lnbi5jb20vcmVwb3NpdG9yeS8wDQYJ
# KoZIhvcNAQEMBQADggEBAKz3zBWLMHmoHQsoiBkJ1xx//oa9e1ozbg1nDnti2eEY
# XLC9E10dI645UHY3qkT9XwEjWYZWTMytvGQTFDCkIKjgP+icctx+89gMI7qoLao8
# 9uyfhzEHZfU5p1GCdeHyL5f20eFlloNk/qEdUfu1JJv10ndpvIUsXPpYd9Gup7EL
# 4tZ3u6m0NEqpbz308w2VXeb5ekWwJRcxLtv3D2jmgx+p9+XUnZiM02FLL8Mofnre
# kw60faAKbZLEtGY/fadY7qz37MMIAas4/AocqcWXsojICQIZ9lyaGvFNbDDUswar
# AGBIDXirzxetkpNiIHd1bL3IMrTcTevZ38GQlim9wX8wggboMIIE0KADAgECAhB3
# vQ4Ft1kLth1HYVMeP3XtMA0GCSqGSIb3DQEBCwUAMFMxCzAJBgNVBAYTAkJFMRkw
# FwYDVQQKExBHbG9iYWxTaWduIG52LXNhMSkwJwYDVQQDEyBHbG9iYWxTaWduIENv
# ZGUgU2lnbmluZyBSb290IFI0NTAeFw0yMDA3MjgwMDAwMDBaFw0zMDA3MjgwMDAw
# MDBaMFwxCzAJBgNVBAYTAkJFMRkwFwYDVQQKExBHbG9iYWxTaWduIG52LXNhMTIw
# MAYDVQQDEylHbG9iYWxTaWduIEdDQyBSNDUgRVYgQ29kZVNpZ25pbmcgQ0EgMjAy
# MDCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAMsg75ceuQEyQ6BbqYoj
# /SBerjgSi8os1P9B2BpV1BlTt/2jF+d6OVzA984Ro/ml7QH6tbqT76+T3PjisxlM
# g7BKRFAEeIQQaqTWlpCOgfh8qy+1o1cz0lh7lA5tD6WRJiqzg09ysYp7ZJLQ8LRV
# X5YLEeWatSyyEc8lG31RK5gfSaNf+BOeNbgDAtqkEy+FSu/EL3AOwdTMMxLsvUCV
# 0xHK5s2zBZzIU+tS13hMUQGSgt4T8weOdLqEgJ/SpBUO6K/r94n233Hw0b6nskEz
# IHXMsdXtHQcZxOsmd/KrbReTSam35sOQnMa47MzJe5pexcUkk2NvfhCLYc+YVaMk
# oog28vmfvpMusgafJsAMAVYS4bKKnw4e3JiLLs/a4ok0ph8moKiueG3soYgVPMLq
# 7rfYrWGlr3A2onmO3A1zwPHkLKuU7FgGOTZI1jta6CLOdA6vLPEV2tG0leis1Ult
# 5a/dm2tjIF2OfjuyQ9hiOpTlzbSYszcZJBJyc6sEsAnchebUIgTvQCodLm3HadNu
# twFsDeCXpxbmJouI9wNEhl9iZ0y1pzeoVdwDNoxuz202JvEOj7A9ccDhMqeC5LYy
# AjIwfLWTyCH9PIjmaWP47nXJi8Kr77o6/elev7YR8b7wPcoyPm593g9+m5XEEofn
# GrhO7izB36Fl6CSDySrC/blTAgMBAAGjggGtMIIBqTAOBgNVHQ8BAf8EBAMCAYYw
# EwYDVR0lBAwwCgYIKwYBBQUHAwMwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4E
# FgQUJZ3Q/FkJhmPF7POxEztXHAOSNhEwHwYDVR0jBBgwFoAUHwC/RoAK/Hg5t6W0
# Q9lWULvOljswgZMGCCsGAQUFBwEBBIGGMIGDMDkGCCsGAQUFBzABhi1odHRwOi8v
# b2NzcC5nbG9iYWxzaWduLmNvbS9jb2Rlc2lnbmluZ3Jvb3RyNDUwRgYIKwYBBQUH
# MAKGOmh0dHA6Ly9zZWN1cmUuZ2xvYmFsc2lnbi5jb20vY2FjZXJ0L2NvZGVzaWdu
# aW5ncm9vdHI0NS5jcnQwQQYDVR0fBDowODA2oDSgMoYwaHR0cDovL2NybC5nbG9i
# YWxzaWduLmNvbS9jb2Rlc2lnbmluZ3Jvb3RyNDUuY3JsMFUGA1UdIAROMEwwQQYJ
# KwYBBAGgMgECMDQwMgYIKwYBBQUHAgEWJmh0dHBzOi8vd3d3Lmdsb2JhbHNpZ24u
# Y29tL3JlcG9zaXRvcnkvMAcGBWeBDAEDMA0GCSqGSIb3DQEBCwUAA4ICAQAldaAJ
# yTm6t6E5iS8Yn6vW6x1L6JR8DQdomxyd73G2F2prAk+zP4ZFh8xlm0zjWAYCImbV
# YQLFY4/UovG2XiULd5bpzXFAM4gp7O7zom28TbU+BkvJczPKCBQtPUzosLp1pnQt
# pFg6bBNJ+KUVChSWhbFqaDQlQq+WVvQQ+iR98StywRbha+vmqZjHPlr00Bid/XSX
# hndGKj0jfShziq7vKxuav2xTpxSePIdxwF6OyPvTKpIz6ldNXgdeysEYrIEtGiH6
# bs+XYXvfcXo6ymP31TBENzL+u0OF3Lr8psozGSt3bdvLBfB+X3Uuora/Nao2Y8nO
# ZNm9/Lws80lWAMgSK8YnuzevV+/Ezx4pxPTiLc4qYc9X7fUKQOL1GNYe6ZAvytOH
# X5OKSBoRHeU3hZ8uZmKaXoFOlaxVV0PcU4slfjxhD4oLuvU/pteO9wRWXiG7n9dq
# cYC/lt5yA9jYIivzJxZPOOhRQAyuku++PX33gMZMNleElaeEFUgwDlInCI2Oor0i
# xxnJpsoOqHo222q6YV8RJJWk4o5o7hmpSZle0LQ0vdb5QMcQlzFSOTUpEYck08T7
# qWPLd0jV+mL8JOAEek7Q5G7ezp44UCb0IXFl1wkl1MkHAHq4x/N36MXU4lXQ0x72
# f1LiSY25EXIMiEQmM2YBRN/kMw4h3mKJSAfa9TCCB/UwggXdoAMCAQICDCjuDGju
# xOV7dX3H9DANBgkqhkiG9w0BAQsFADBcMQswCQYDVQQGEwJCRTEZMBcGA1UEChMQ
# R2xvYmFsU2lnbiBudi1zYTEyMDAGA1UEAxMpR2xvYmFsU2lnbiBHQ0MgUjQ1IEVW
# IENvZGVTaWduaW5nIENBIDIwMjAwHhcNMjUwMjEzMTYxODAwWhcNMjgwMjA1MDgy
# NzE5WjCCATYxHTAbBgNVBA8MFFByaXZhdGUgT3JnYW5pemF0aW9uMRgwFgYDVQQF
# Ew9DSEUtMjQ1LjIyNi43NDgxEzARBgsrBgEEAYI3PAIBAxMCQ0gxFzAVBgsrBgEE
# AYI3PAIBAhMGQWFyZ2F1MQswCQYDVQQGEwJDSDEPMA0GA1UECBMGQWFyZ2F1MRYw
# FAYDVQQHEw1PYmVyZW50ZmVsZGVuMRQwEgYDVQQJEwtQZnJ1bmR3ZWcgMzEsMCoG
# A1UEChMjQWx5YSBDb25zdWx0aW5nIEluaC4gS29ucmFkIEJydW5uZXIxLDAqBgNV
# BAMTI0FseWEgQ29uc3VsdGluZyBJbmguIEtvbnJhZCBCcnVubmVyMSUwIwYJKoZI
# hvcNAQkBFhZpbmZvQGFseWFjb25zdWx0aW5nLmNoMIICIjANBgkqhkiG9w0BAQEF
# AAOCAg8AMIICCgKCAgEAqrm7S5R5kmdYT3Q2wIa1m1BQW5EfmzvCg+WYiBY94XQT
# AxEACqVq4+3K/ahp+8c7stNOJDZzQyLLcZvtLpLmkj4ZqwgwtoBrKBk3ofkEMD/f
# 46P2IukytvmyUxdM4730Vs6mRvQP+Y6CfsUrWQDgJkiGTldCSH25D3d2eO6PeSdY
# TA3E3kMHBiFI3zxgCq3ZgbdcIn1bUz7wnzxjuAqI7aJ/dIBKDmaNR0+iIhrCFvhD
# o6nZ2Iwj1vAQsSHlHc6SwEvWfNX+Adad3cSiWfj0Bo0GPUKHRayf2pkbOW922shL
# 1yf/30OVyct8rPkMrIKzQhog2R9qJrKJ2xUWwEwiSblWX4DRpdxOROS5PcQB45AH
# hviDcudo30gx8pjwTeCVKkG2XgdqEZoxdAa4ospWn3va+Dn6OumYkUQZ1EkVhDfd
# sbCXAJvYNCbOyx5tPzeZEFP19N5edi6MON9MC/5tZjpcLzsQUgIbHqFfZiQTposx
# /j+7m9WSaK0cDBfYKFOVQJF576yeWaAjMul4gEkXBn6meYNiV/iL8pVcRe+U5cid
# mgdUVveoBPexERaIMz/dIZIqVdLBCgBXcHHoQsPgBq975k8fOLwTQP9NeLVKtPgf
# tnoAWlVn8dIRGdCcOY4eQm7G4b+lSili6HbU+sir3M8pnQa782KRZsf6UruQpqsC
# AwEAAaOCAdkwggHVMA4GA1UdDwEB/wQEAwIHgDCBnwYIKwYBBQUHAQEEgZIwgY8w
# TAYIKwYBBQUHMAKGQGh0dHA6Ly9zZWN1cmUuZ2xvYmFsc2lnbi5jb20vY2FjZXJ0
# L2dzZ2NjcjQ1ZXZjb2Rlc2lnbmNhMjAyMC5jcnQwPwYIKwYBBQUHMAGGM2h0dHA6
# Ly9vY3NwLmdsb2JhbHNpZ24uY29tL2dzZ2NjcjQ1ZXZjb2Rlc2lnbmNhMjAyMDBV
# BgNVHSAETjBMMEEGCSsGAQQBoDIBAjA0MDIGCCsGAQUFBwIBFiZodHRwczovL3d3
# dy5nbG9iYWxzaWduLmNvbS9yZXBvc2l0b3J5LzAHBgVngQwBAzAJBgNVHRMEAjAA
# MEcGA1UdHwRAMD4wPKA6oDiGNmh0dHA6Ly9jcmwuZ2xvYmFsc2lnbi5jb20vZ3Nn
# Y2NyNDVldmNvZGVzaWduY2EyMDIwLmNybDAhBgNVHREEGjAYgRZpbmZvQGFseWFj
# b25zdWx0aW5nLmNoMBMGA1UdJQQMMAoGCCsGAQUFBwMDMB8GA1UdIwQYMBaAFCWd
# 0PxZCYZjxezzsRM7VxwDkjYRMB0GA1UdDgQWBBT5XqSepeGcYSU4OKwKELHy/3vC
# oTANBgkqhkiG9w0BAQsFAAOCAgEAlSgt2/t+Z6P9OglTt1+sobomrQT0Mb97lGDQ
# ZpE364hOTSYkbcqxlRXZ+aINgt2WEe7GPFu+6YoZimCPV4sOfk5NZ6I3ZU+uoTso
# VYpQr3IozYLLNMWEK2WswPHcxx34Il6F59V/wP1RdB73g+4ZprkzsYNqQpXMv3yo
# DsPU9IHP/w3jQRx6Maqlrjn4OCaE3f6XVxDRHv/iFnipQfXUqY2dV9gkoiYL3/dQ
# X6ibUXqjXk6trvZBQr20M+fhhFPYkxfLqu1WdK5UGbkg1MHeWyVBP56cnN6IobNp
# HbGY6Eg0RevcNGiYFZsE9csZPp855t8PVX1YPewvDq2v20wcyxmPcqStJYLzeirM
# Jk0b9UF2hHmIMQRuG/pjn2U5xYNp0Ue0DmCI66irK7LXvziQjFUSa1wdi8RYIXnA
# mrVkGZj2a6/Th1Z4RYEIn1Pc/F4yV9OJAPYN1Mu1LuRiaHDdE77MdhhNW2dniOmj
# 3+nmvWbZfNAI17VybYom4MNB1Cy2gm2615iuO4G6S6kdg8fTaABRh78i8DIgT6LL
# /yMvbDOHhREfFUfowgkx9clsBF1dlAG357pYgAsbS/hqTS0K2jzv38VbhMVuWgtH
# dwO39ACaudnXvAKG9w50/N0DgI54YH/HKWxVyYIltzixRLXN1l+O5MCoXhofW4Qh
# trofETAxgiEGMIIhAgIBATBsMFwxCzAJBgNVBAYTAkJFMRkwFwYDVQQKExBHbG9i
# YWxTaWduIG52LXNhMTIwMAYDVQQDEylHbG9iYWxTaWduIEdDQyBSNDUgRVYgQ29k
# ZVNpZ25pbmcgQ0EgMjAyMAIMKO4MaO7E5Xt1fcf0MA0GCWCGSAFlAwQCAQUAoHww
# EAYKKwYBBAGCNwIBDDECMAAwGQYJKoZIhvcNAQkDMQwGCisGAQQBgjcCAQQwHAYK
# KwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEINkbu2R8
# bJdU5XrBNA+QmkxxDQ/f6Ei8TfVIhctvx27sMA0GCSqGSIb3DQEBAQUABIICAHDu
# pmBwzkYdY+BruTxKf9JJCTl4nQMbcwN/4YURpjw40u/IG4ZtlCSd91NEb6gseTFE
# MH+1t9AMP7GNMeMzUKr3nNfPU65yU97sTGxEuEf5+oNjiIIvrD7O82RrkEmarRQH
# hc9bUwuCB73FKeHSo+E45zoNe2dDLoR++PP4pKacOq1W1U63yy/WCY+qvj4ZdqZc
# O3+/gE7H57M6iv3EqQlqX1omJEeXQjG3D4L8+BOsXYYOzhkUqE/0kBP0DkBvsl9j
# oU71NvF41bbCn9WntYGOue3HM22PbOOM/8rciLafUEa3db2hiEzBRE1zLQjQ2ZpN
# XBRDWjndmPBb7Rp8A3Y5CWW3+f7E4d2KSGmGUoccxjo2zB2aP19YXuB2pWiG3zDH
# e75ZOF0aC5TaIm+/RExXpLk6lK/nJxIZwRBIwoPSDl5L3jWO0ZRk35N0EHYRfUcV
# i5rkuHFYZxB8P4CQGmS6ZNPjZ/Lxf/MmwAtbN2bMCqcY1zpawkxI56CXZ9IpQggX
# 3inwrr/8464BbJg6E3AJako9Iacu4b3PFXHm3zcomba+z2vhoxmmPcLqIwWsEm+i
# SICfnQU83SSrC9U+EEaJgZMEDkMGQyGlCyW2CzwSSfhJnh7PrwirIKxSzqljyC6+
# tzeDVnypakJGp2OFd8a4TsWdiqE3LGKt4oOBVLA0oYId7TCCHekGCisGAQQBgjcD
# AwExgh3ZMIId1QYJKoZIhvcNAQcCoIIdxjCCHcICAQMxDTALBglghkgBZQMEAgIw
# geQGCyqGSIb3DQEJEAEEoIHUBIHRMIHOAgEBBgsrBgEEAaAyAgMCAjAxMA0GCWCG
# SAFlAwQCAQUABCAYJHwnk4SHlJcJkC/mgklV0GDhXGCqy0toE7SSbAzl8gIUYVdR
# 79VDGFNzONyJLdgQoJ5sunwYDzIwMjYxMjAxMDc0MzMxWjADAgEBoF2kWzBZMQsw
# CQYDVQQGEwJCRTEZMBcGA1UEChMQR2xvYmFsU2lnbiBudi1zYTEvMC0GA1UEAxMm
# R2xvYmFsc2lnbiBSNDUgVFNBIGZvciBDb2RlU2lnbiAyMDI2MTCgghlgMIIGijCC
# BHKgAwIBAgIRAIbdZlhVqkp1Nz9GwRvGNnowDQYJKoZIhvcNAQEMBQAwXjELMAkG
# A1UEBhMCQkUxGTAXBgNVBAoTEEdsb2JhbFNpZ24gbnYtc2ExNDAyBgNVBAMTK0ds
# b2JhbFNpZ24gT2ZmbGluZSBSNDUgVGltZXN0YW1waW5nIENBIDIwMjUwHhcNMjYx
# MDIyMDkyNzI4WhcNMzgwMTE3MDAwMDAwWjBZMQswCQYDVQQGEwJCRTEZMBcGA1UE
# ChMQR2xvYmFsU2lnbiBudi1zYTEvMC0GA1UEAxMmR2xvYmFsc2lnbiBSNDUgVFNB
# IGZvciBDb2RlU2lnbiAyMDI2MTAwggGiMA0GCSqGSIb3DQEBAQUAA4IBjwAwggGK
# AoIBgQCfPFHiES65Z5rIUbMftkObBF2NDVWSFgUldV4gCL34MaybU3gX11HfgXmO
# TMSf7uj7nV/tmD5XONg8M/GU5/ibXX1WowFeXWmP0Kog8tsqle1LEp8Um9I/fcsI
# QnH0L9GHms599/aAx6bufG8z5slQdBogu3dx8gM5SDrMBaNqoETGLGL2GhjnU3hS
# sDTvmQNzVldFipsIBk8PjthqfkhFtYGQcF+9Qa35Fsd3CEzTKFy+XRn7L7GHHCvT
# QErRHOdxw5m4AB2rl2+r9bzxLlKHa88E1b5PSrTIrwflY4aXqhWih+1ZnRP2V83f
# QFH1kbDGjhhEa80VW/1h2HLhcXyWfFlRQk09/B8wC9UZEwCRehJLbaCfAf1y/KqO
# S2Ao6cDfPE5ENxXIm6KNRXTPgG1CV2TBbEhfkmKetduLaPi2tEG/+5+qMcnucNAO
# JYTBQ4A6lcdVXAQbKZD3cYa1H113abUdsGwaKJm8tLhnrXT4GvUwNba3NufQoomI
# fmnb/NcCAwEAAaOCAcYwggHCMA4GA1UdDwEB/wQEAwIHgDAWBgNVHSUBAf8EDDAK
# BggrBgEFBQcDCDAMBgNVHRMBAf8EAjAAMB0GA1UdDgQWBBSMpqzuFGrBci3ySycG
# atwuwl5HxjAfBgNVHSMEGDAWgBR3AjsBMQ8edHfDSMjDB2NViKU7ojCBpQYIKwYB
# BQUHAQEEgZgwgZUwQgYIKwYBBQUHMAGGNmh0dHA6Ly9vY3NwLmdsb2JhbHNpZ24u
# Y29tL2dzb2ZmbGluZXI0NXRpbWVzdGFtcGNhMjAyNTBPBggrBgEFBQcwAoZDaHR0
# cDovL3NlY3VyZS5nbG9iYWxzaWduLmNvbS9jYWNlcnQvZ3NvZmZsaW5lcjQ1dGlt
# ZXN0YW1wY2EyMDI1LmNydDBKBgNVHR8EQzBBMD+gPaA7hjlodHRwOi8vY3JsLmds
# b2JhbHNpZ24uY29tL2dzb2ZmbGluZXI0NXRpbWVzdGFtcGNhMjAyNS5jcmwwVgYD
# VR0gBE8wTTAIBgZngQwBBAIwQQYJKwYBBAGgMgEeMDQwMgYIKwYBBQUHAgEWJmh0
# dHBzOi8vd3d3Lmdsb2JhbHNpZ24uY29tL3JlcG9zaXRvcnkvMA0GCSqGSIb3DQEB
# DAUAA4ICAQBD+3HF2/927RAe7SYycVg1Np6s7Nf6GEYVJE0OC26IiS/BuqD+gdOg
# AhKR+Xx41WefiBSQiMLi35arnuGRq5UAo9uUJtwk7iEd9Nvfxz1sTCKM0HeuEgjH
# 0WI6wjtrGshHNC8lKqz/7q/qZR8HTZoKGXvMaSgHUXSQ+9AZURA/nIfLAhB/a98v
# 1/w2XjCUVjUCC5poz0eUj2qeMKxz9h4XZW0cHu34yODeLKZLrxr6d7mn22coVuKH
# VK4UkrFOKcNoZ+JUApXao7uBIRw0MF7956cyRCcHPn1kjVVQ1FT4qDIc8EV92C/m
# J4pAekOv4co6RLE9AE6y3tjvGTxuG6hEObE752Ll3DLOC02UN4AEOxcXsAjcLmO5
# 4XpXdyd4I3ENhoe37hFWjbrIC/z3OMbDBK0pXR7kzw/YlocChy4vzR/qUwGghRAt
# oOeVdfHTK8hkGOzm1sTM7wb812Sy3Bf4k+HMzBhffvqFw8pe3IZfjcAiCxFZd6OJ
# nCBtopWfveDlX/bN2XWSYuC+GFzAEa0jA3pC1WLYryZ3D1LBJ86uCVLgGXaGPDoJ
# cAWR9RGDk7GFiPagFX50UZFUcfBez3A2kK8rpcjWti7UxDM0HKSVlt57sqhw0HQ1
# kVHneqRzDvz5BnElT+5vmxPdqxhB+sdfew0UBmeOjHa9BSuqyx6qDDCCBqAwggSI
# oAMCAQICEQCD2oY3t58MhAyUe4QKUngfMA0GCSqGSIb3DQEBDAUAMFMxCzAJBgNV
# BAYTAkJFMRkwFwYDVQQKExBHbG9iYWxTaWduIG52LXNhMSkwJwYDVQQDEyBHbG9i
# YWxTaWduIFRpbWVzdGFtcGluZyBSb290IFI0NTAeFw0yNTA3MTYwMzA1MDRaFw00
# MTA3MTYwMDAwMDBaMF4xCzAJBgNVBAYTAkJFMRkwFwYDVQQKExBHbG9iYWxTaWdu
# IG52LXNhMTQwMgYDVQQDEytHbG9iYWxTaWduIE9mZmxpbmUgUjQ1IFRpbWVzdGFt
# cGluZyBDQSAyMDI1MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEApHcW
# +O19i+LdAoZFYzS+5X+WYvnWoFqXAfir1hynhUTdH4RW1Db+yOmrQ275jlsQ6bzo
# Z3nN0CMncZX4E0Qhpp6Qvx27+flpfzeMQacD7VciWUiF3TLiu7wT2bBCSENUn3hf
# GMG4PJvYFvO5o4DA1iNvHhG4oSzctodoJfb4c8EjVahCw/NLizB3ra+NWe2gZBSa
# ZKraMxFt676yqx7RcQnjbF4R0OLGovsZt23vU69A5BdoPxdA9zu9rM+qTBsPDVUJ
# exYwEVU0GY7BJ5mUWWniyAPHW0Wv4Azk5t7I0XUIjA3+2OGkr0dVBXVBDyEeGBVr
# YXEdhfVLwuh6HBGJFdIrEY5KoGlpoT+4BBQe4XCH5sv15Uo+M72VKWjPA5Ex3nfF
# JC4P5FW1SR6olCSaIrtnZzc+zgmpSyiD+GcE2udQRQHbDi74enXgazk0+ktpHZ1Z
# 8oTvSaSIREovXSLbH3KC8uFIkXucl7XPH7ZGIrmF9eF4zuoo5FIUnsvV60kLqFDz
# Pk+UbLmgZDUCPlFFBBehaaNvixEymx9ON2KXev+MfK6OZChqGbrOC2wvvAFHyKlT
# ZbVHdqNiu0u5a2T1C9dSTRny1/hxLwcxL9BWPzQLwhsiyXqUzM7uD0lD9+PYMaxU
# YgoVSxqb4xvPCiVqLNabI+WtjEzYfQ0P+6tBTFsCAwEAAaOCAWIwggFeMA4GA1Ud
# DwEB/wQEAwIBhjATBgNVHSUEDDAKBggrBgEFBQcDCDASBgNVHRMBAf8ECDAGAQH/
# AgEAMB0GA1UdDgQWBBR3AjsBMQ8edHfDSMjDB2NViKU7ojAfBgNVHSMEGDAWgBRG
# shx34XsV8KU5oXDe0cQu6m2y3jCBjgYIKwYBBQUHAQEEgYEwfzA3BggrBgEFBQcw
# AYYraHR0cDovL29jc3AuZ2xvYmFsc2lnbi5jb20vdGltZXN0YW1wcm9vdHI0NTBE
# BggrBgEFBQcwAoY4aHR0cDovL3NlY3VyZS5nbG9iYWxzaWduLmNvbS9jYWNlcnQv
# dGltZXN0YW1wcm9vdHI0NS5jcnQwPwYDVR0fBDgwNjA0oDKgMIYuaHR0cDovL2Ny
# bC5nbG9iYWxzaWduLmNvbS90aW1lc3RhbXByb290cjQ1LmNybDARBgNVHSAECjAI
# MAYGBFUdIAAwDQYJKoZIhvcNAQEMBQADggIBADKj7n7RbuRmMZZYXqlMPRJoR6X1
# n//quXGLVfOpFoR9Ya05L94w0ywBjelyGGf+nAB+CZFQ7gUOd2a2bpfpW8Xw5ArM
# +YjPEf8AtC4E6Yr105U1YNjlTSERoWJKc1hkSN5m4dpsYteFykzFQVwX50hYKH3y
# Z6Vcu6Ha0EA5ofzLpi2jK2jbRDCXbFNLi5mO1xKRdB2AzAF0f5C00b4H3d5sCOB8
# njTvAwaTMGEMeTkLWM4Z9Y+3UOtOpo1QuxXbDpXVkLXraG25iL1VtvjxEAy4534n
# UINB9whORicJJSTLba6fOK2f/1QGWEdewWLHAzE+N5oH0QoNRALpJ5JjIfeInvO+
# sQdBidnPuLKJ95HTj7XyMvJhFZjtbHJGlEWx4UgKcuNKLDLXWALfwQDN2Dey3kTf
# d4yw4nQdk1PctLLK3F4L2nnLv94BMkpY+Rfl53oOEN4yTvtwCYP+VDuZrktc7Nac
# oTVxZnKGkv8a1akckdOwQZC+i8Ay1VyzMAX/Tb4+r3c65B7cpAtq3OoUijXUJgvZ
# xci6TX78smL2TYy2tWn+8G4krnXvy2ELR2XYnKEOS4MVmrSCsjM5nxSrghE10VDX
# QbEfa93lhikfFoIuINKzWDLqvu8ZucmxEufxpHjNnnRVXX/Zv5KQq8pu/MQoOz6D
# C74n5+O5bSwvT5sgMIIGozCCBIugAwIBAgIQeEqqgXNmnJAJVOQhyUfrwDANBgkq
# hkiG9w0BAQwFADBMMSAwHgYDVQQLExdHbG9iYWxTaWduIFJvb3QgQ0EgLSBSNjET
# MBEGA1UEChMKR2xvYmFsU2lnbjETMBEGA1UEAxMKR2xvYmFsU2lnbjAeFw0yMDEy
# MDkwMDAwMDBaFw0zNDEyMTAwMDAwMDBaMFMxCzAJBgNVBAYTAkJFMRkwFwYDVQQK
# ExBHbG9iYWxTaWduIG52LXNhMSkwJwYDVQQDEyBHbG9iYWxTaWduIFRpbWVzdGFt
# cGluZyBSb290IFI0NTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBALp0
# M+wn3BI4IRvF02Eo1lq8T9+LzJGEQyRXvGQhvDscHz1PjK0Ht/PF1wLpERSCmqq0
# lHI7cQ0a72hrhXmOr2bqWJgNusF8edL/zbNvMUXQBXQEAHJqJ364Nz86iO2Xg/Wr
# NU0Pn1k79S/fWcV8pTJ2YJbI7e74BH4ZUXKov0RBerx7HjsAm7y64Ja/kP6Nm8Ny
# iwAS+CA6YDj3wcyFivuHeS6hKyDmy6CFkSO2xCgHVCje7BAxT4ryzRQfHt1VHOoo
# MUz5IWqozfOWZ/oBQZvNDwtof7ve8UPqF+Ww3HAis2k2WXRrxuWJKnzlC4Fdqz+P
# uNF2cvN8oqnil0G/zIxF/mHJ9mwHCwAE6BUjT4IqLfbvw/oRNkih0f16OTo0XaMs
# Dpt3UCA0QN2xAzGtX+lih3OWA2H3lLDZXGxP5xTF4fF7DSOczXCMHWreSi2LKrvb
# QhQFB6r7FNwx0/YfbMu+aGZEcE1tF/lx6wVzjpGSdetoXB72RGEYKWLdF2aI7Ci6
# SW/bPnf+uTEfdRwYoqZHvdjuSIU7/bPiDz8qmMaa+oJvsaWlhh1aOvqkbHQPd1Jh
# an+HKd45m4vus0VgMCSXFRIqhTCTJqyWpi3ocG0LqTKtLJsoCnZC8lVhUZiU3u32
# xRdvPBUQsA6tsN7FFvRl0cwvWlYIz5nE8FWRwix5AgMBAAGjggF4MIIBdDAOBgNV
# HQ8BAf8EBAMCAYYwEwYDVR0lBAwwCgYIKwYBBQUHAwgwDwYDVR0TAQH/BAUwAwEB
# /zAdBgNVHQ4EFgQURrIcd+F7FfClOaFw3tHELuptst4wHwYDVR0jBBgwFoAUrmwF
# o5MT4qLn4tcc1sfwf8hnU6AwewYIKwYBBQUHAQEEbzBtMC4GCCsGAQUFBzABhiJo
# dHRwOi8vb2NzcDIuZ2xvYmFsc2lnbi5jb20vcm9vdHI2MDsGCCsGAQUFBzAChi9o
# dHRwOi8vc2VjdXJlLmdsb2JhbHNpZ24uY29tL2NhY2VydC9yb290LXI2LmNydDA2
# BgNVHR8ELzAtMCugKaAnhiVodHRwOi8vY3JsLmdsb2JhbHNpZ24uY29tL3Jvb3Qt
# cjYuY3JsMEcGA1UdIARAMD4wPAYEVR0gADA0MDIGCCsGAQUFBwIBFiZodHRwczov
# L3d3dy5nbG9iYWxzaWduLmNvbS9yZXBvc2l0b3J5LzANBgkqhkiG9w0BAQwFAAOC
# AgEAi0i6Nlc8csXadfnvMvWGvdwSKOOILk82XyaZ7A8BIRCWkjjGcGtt867UDr0l
# 74Z/4omNlaV+KUQDTaqYqPG33OopYyHc7c2ICssQaWF5KUIMI7zpxe9SHi8zN9VP
# ZnpmqUdUM7HdFvLYZHGjMZTlb/ZNS+KEbNDJJWdPyEvQzksF1j37fUH6irHAIeB+
# CLDZZCv56vLHCvTPLgw0YO5su5LwP/F7UhJod1mB9RwupDqMOQMN7eXMr2ZIeWPV
# Sbj/S9IlT0hOkzuTd7CaSGy2oB2zdJ5fvSIEO3w3DYW1w5q73ZxaA420DZ9MdjTV
# ha1Fe7Wfuy6Ju6zIv5JjSMY/yheqDbwAEV+L6ONDhIpDNM39O8Cie9sfuGfIjBXe
# P6Z/xyjvoW9vskHPAiLrAfhLyNJ2byXfXtpoaD17RATCQW5JO6eYVgTt0SYrBJTb
# 5O1mjj2AnaSkVXlQXuP4Gh/AFm+QFTyKpkihDHu6KuCxqYcFRpvtJVU9N2mY7UaZ
# mIVHCh5i2/2c5cFDQo69z2/2jJH9guSf7K3jlVUF80kvbTT3/2fumUC705qAQkDa
# I4lgH4NxkrXp5soK+d3HbLJYQZxmjZsqbx9vVwRDXINdO2mc3jn6hE0183sbbYvx
# bwPBKVLilL97VIvfQHoLcAJ3Py+IBwIAddKvxtYiMhmjO+gwggWDMIIDa6ADAgEC
# Ag5F5rsDgzPDhWVI5v9FUTANBgkqhkiG9w0BAQwFADBMMSAwHgYDVQQLExdHbG9i
# YWxTaWduIFJvb3QgQ0EgLSBSNjETMBEGA1UEChMKR2xvYmFsU2lnbjETMBEGA1UE
# AxMKR2xvYmFsU2lnbjAeFw0xNDEyMTAwMDAwMDBaFw0zNDEyMTAwMDAwMDBaMEwx
# IDAeBgNVBAsTF0dsb2JhbFNpZ24gUm9vdCBDQSAtIFI2MRMwEQYDVQQKEwpHbG9i
# YWxTaWduMRMwEQYDVQQDEwpHbG9iYWxTaWduMIICIjANBgkqhkiG9w0BAQEFAAOC
# Ag8AMIICCgKCAgEAlQfoc8pm+ewUyns89w0I8bRFCyyCtEjG61s8roO4QZIzFKRv
# f+kqzMawiGvFtonRxrL/FM5RFCHsSt0bWsbWh+5NOhUG7WRmC5KAykTec5RO86eJ
# f094YwjIElBtQmYvTbl5KE1SGooagLcZgQ5+xIq8ZEwhHENo1z08isWyZtWQmrcx
# BsW+4m0yBqYe+bnrqqO4v76CY1DQ8BiJ3+QPefXqoh8q0nAue+e8k7ttU+JIfIwQ
# Bzj/ZrJ3YX7g6ow8qrSk9vOVShIHbf2MsonP0KBhd8hYdLDUIzr3XTrKotudCd5d
# RC2Q8YHNV5L6frxQBGM032uTGL5rNrI55KwkNrfw77YcE1eTtt6y+OKFt3OiuDWq
# RfLgnTahb1SK8XJWbi6IxVFCRBWU7qPFOJabTk5aC0fzBjZJdzC8cTflpuwhCHX8
# 5mEWP3fV2ZGXhAps1AJNdMAU7f05+4PyXhShBLAL6f7uj+FuC7IIs2FmCWqxBjpl
# llnA8DX9ydoojRoRh3CBCqiadR2eOoYFAJ7bgNYl+dwFnidZTHY5W+r5paHYgw/R
# /98wEfmFzzNI9cptZBQselhP00sIScWVZBpjDnk99bOMylitnEJFeW4OhxlcVLFl
# tr+Mm9wT6Q1vuC7cZ27JixG1hBSKABlwg3mRl5HUGie/Nx4yB9gUYzwoTK8CAwEA
# AaNjMGEwDgYDVR0PAQH/BAQDAgEGMA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0OBBYE
# FK5sBaOTE+Ki5+LXHNbH8H/IZ1OgMB8GA1UdIwQYMBaAFK5sBaOTE+Ki5+LXHNbH
# 8H/IZ1OgMA0GCSqGSIb3DQEBDAUAA4ICAQCDJe3o0f2VUs2ewASgkWnmXNCE3tyt
# ok/oR3jWZZipW6g8h3wCitFutxZz5l/AVJjVdL7BzeIRka0jGD3d4XJElrSVXsB7
# jpl4FkMTVlezorM7tXfcQHKso+ubNT6xCCGh58RDN3kyvrXnnCxMvEMpmY4w06wh
# 4OMd+tgHM3ZUACIquU0gLnBo2uVT/INc053y/0QMRGby0uO9RgAabQK6JV2NoTFR
# 3VRGHE3bmZbvGhwEXKYV73jgef5d2z6qTFX9mhWpb+Gm+99wMOnD7kJG7cKTBYn6
# fWN7P9BxgXwA6JiuDng0wyX7rwqfIGvdOxOPEoziQRpIenOgd2nHtlx/gsge/lgb
# KCuobK1ebcAF0nu364D+JTf+AptorEJdw+71zNzwUHXSNmmc5nsE324GabbeCglI
# WYfrexRgemSqaUPvkcdM7BjdbO9TLYyZ4V7ycj7PVMi9Z+ykD0xF/9O5MCMHTI8Q
# v4aW2ZlatJlXHKTMuxWJU7osBQ/kxJ4ZsRg01Uyduu33H68klQR4qAO77oHl2l98
# i0qhkHQlp7M+S8gsVr3HyO844lyS8Hn3nIS6dC1hASB+ftHyTwdZX4stQ1LrRgyU
# 4fVmR3l31VRbH60kN8tFWk6gREjI2LCZxRWECfbWSUnAZbjmGnFuoKjxguhFPmzW
# AtcKZ4MFWsmkEDGCA2EwggNdAgEBMHMwXjELMAkGA1UEBhMCQkUxGTAXBgNVBAoT
# EEdsb2JhbFNpZ24gbnYtc2ExNDAyBgNVBAMTK0dsb2JhbFNpZ24gT2ZmbGluZSBS
# NDUgVGltZXN0YW1waW5nIENBIDIwMjUCEQCG3WZYVapKdTc/RsEbxjZ6MAsGCWCG
# SAFlAwQCAqCCAUEwGgYJKoZIhvcNAQkDMQ0GCyqGSIb3DQEJEAEEMCsGCSqGSIb3
# DQEJNDEeMBwwCwYJYIZIAWUDBAICoQ0GCSqGSIb3DQEBDAUAMD8GCSqGSIb3DQEJ
# BDEyBDB/TQHgk/BIjdJXV2TIadZwYDl7QaXrKizrvGL85tlmUxLIjCVF3UBx6Vos
# WUVdlYQwgbQGCyqGSIb3DQEJEAIvMYGkMIGhMIGeMIGbBCCghDHv7c8v8oswvL+j
# UVXYRDXjMG40Mj0WjWCq88NCFDB3MGKkYDBeMQswCQYDVQQGEwJCRTEZMBcGA1UE
# ChMQR2xvYmFsU2lnbiBudi1zYTE0MDIGA1UEAxMrR2xvYmFsU2lnbiBPZmZsaW5l
# IFI0NSBUaW1lc3RhbXBpbmcgQ0EgMjAyNQIRAIbdZlhVqkp1Nz9GwRvGNnowDQYJ
# KoZIhvcNAQEMBQAEggGATbnO2MTIF8iRcXjcap8c0gTY+JOqoHUaXQMzcua+x0q7
# +ofZHz74pA1uXOgQFZhWiKVDbIF3+ZBy1j4bUid67DVdWTwN1bbTOlV8yI+nB4UG
# 1gGnvQKEuvNjXtYPdsBgkRvGPatJqwAvWYjv7hZIZoN7IWZaRbJXwj/N2jsdHcKH
# 0KGFe/Pc+nHUk7zM1o9gLFnuNgITXGCroVzIBw+XrjT4NwSdu6jqV9anVuahsiL5
# J1JzLbZ47Oz7SWOnl6pm4zsTOXxkE+19Gf1ZgdKJX8i3jbRN3xhxx2Bv59cRbgrk
# dtG8IWokjI9IDX3H07cECW9P3YCJTgrwJeGEaJF5w9vTo0PWNqPKscCjlY7eeCRB
# P+JpaU8xuLqjCPguC6rN8ugpdyX57Yjlf3nNu8/x6H5Pj/s053CQwoMR5Ajp+p+P
# JIjWPp6BkiD5iGSgWymCFI9T0iKY2AmCCYYTGbGqtydE2jM61dXoX8RuGLJHS48W
# owXYPnQEQRpYmZKI6JQ6
# SIG # End signature block
