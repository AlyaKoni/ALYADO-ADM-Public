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
    07.11.2026 Konrad Brunner       Initial Version
    07.11.2026 Konrad Brunner       Added subscription deactivation warnings at the end
    17.11.2026 Konrad Brunner       Fixed validateMoveResources call (source resource group via ResourceId, targetResourceGroup in body) and added target resource group check with interactive creation prompt before validation
    17.11.2026 Konrad Brunner       Added run modes Prepare (sync permissions, providers, create/sync target RGs, validate) and Move (effective migration); validation prints per-resource error details from ErrorDetails; removed the interactive target resource group creation prompt
    17.11.2026 Konrad Brunner       Fixed New-AzRoleAssignment calls: RoleDefinitionId expects the role definition GUID, not the full ARM role definition path
    17.11.2026 Konrad Brunner       Provider registration check per resource group location (Get-AzResourceProvider -Location, first entry) instead of the unfiltered multi-entry result
    17.11.2026 Konrad Brunner       Move mode executes the post-move fix scripts (audit logging, Defender, data collection rules, alerts) as child processes once all resource groups were moved, and warns about the DCR associations to renew manually
    17.11.2026 Konrad Brunner       Empty resource groups: no move/validate attempt anymore (InvalidResourceId); Prepare creates/syncs the target, Move skips them with status EmptyNothingToMove and they do not block the post-move step
    17.11.2026 Konrad Brunner       Added read-only old subscription reference scan in Move mode (Resource Graph query, web/function app settings, automation runbook contents) with findings output and JSON export
    17.11.2026 Konrad Brunner       Post-move scripts: pre-install their modules in the parent, mirror and log their output, print the output tail on failure; summary is the last output again
    17.11.2026 Konrad Brunner       Prepare mode ignores DryRun and always executes (all prepare operations are idempotent and non-destructive); removed the prepare dry run branches
    17.11.2026 Konrad Brunner       Replaced the per resource group provider registration with a subscription wide provider sync from SubOld to SubNew (new Step 3, batch registration with polling)
    17.11.2026 Konrad Brunner       Fixed Resource Graph scan: Search-AzGraph returns a response wrapper object, the data rows are read from its Data property (-First 1000)

#>

<#
.SYNOPSIS
Moves all resource groups from one Azure subscription (SubOld) to another (SubNew) in two run modes (Prepare/Move), preserving RBAC role assignments, tags and delete locks.

.DESCRIPTION
The Move-Subscription.ps1 script migrates resource groups from a source subscription (SubOld) to a
target subscription (SubNew) of the same tenant. The migration runs in two modes: first -Mode
Prepare, then -Mode Move.

Both modes:
1. All role assignments on the subscription scope of SubOld are copied to SubNew (idempotent).
2. All resource groups of SubOld are inventoried: location, tags, resource locks and RBAC role
   assignments are collected and exported to a JSON inventory file (written to the log directory
   before any change happens).
3. All resource providers registered in SubOld are synced to SubNew: the missing registrations
   are fired as a batch and awaited with polling (cross subscription moves and the
   monitoring/security configuration fail on unregistered providers, e.g. Microsoft.Insights).
   In a Move dry run the missing providers are only listed.

Mode Prepare (run first), for each resource group:
4a. The target resource group of the same name is created in SubNew (location and tags of the
    source resource group) or, if it already exists, its tags are synced.
4b. Role assignments on the resource group scope are synced to the target resource group.
4c. The move is validated upfront using Invoke-AzResourceAction with the action
    validateMoveResources, including the per-resource validation error details returned by the
    service. Not all Azure resource types support moves between subscriptions.

Mode Move (run after a successful Prepare), for each resource group:
4a. All delete locks (level CanNotDelete) are removed, because they block the move. Other lock
    levels (ReadOnly) are kept and reported - they may block the move too.
4b. The move is validated upfront (including the per-resource error details). The target resource
    group must exist in SubNew, which is created by Mode Prepare.
4c. All resources of the resource group are moved with Move-AzResource to a resource group of
    the same name in SubNew.
4d. RBAC is verified on the target: role assignments from the inventory that are missing on the
    new scope are recreated.
4e. The removed delete locks are recreated on the new scope.
5. After the migration completed (all resource groups moved, none left to move), the post-move
   fix scripts are executed as separate child
   processes: tenant and subscription audit logging, Defender onboarding, monitoring data
   collection rules, alert action groups, Log Analytics security and standard alerts, resource
   health alerts and service health alerts. In a Move dry run these scripts are only announced
   ("would run"). Data collection rule associations are NOT renewed by these scripts; the
   script warns that they must be re-created manually.
6. After the post-move fixes, SubNew is scanned READ-ONLY for remaining references to the old
   subscription (the script changes nothing): an Azure Resource Graph query over properties,
   identity and tags of all resources (note: Resource Graph may truncate very large properties
   payloads), the SiteConfig.AppSettings of all web and function apps and the contents of all
   automation runbooks (matched line numbers only, contents are never printed). Findings are
   printed and exported as a JSON file next to the inventory file. In a Move dry run the scan
   is only announced.

Empty resource groups can't be moved (ARM only moves resources, not resource groups themselves).
Mode Prepare creates/syncs the equivalent empty target resource group in SubNew, and Mode Move
skips empty resource groups with the status EmptyNothingToMove; the empty source resource group
is removed together with SubOld.

Mode Move defaults to DryRun mode ($true): every change is only logged as a "would" action; use
-DryRun $false to execute the migration. Mode Prepare ignores -DryRun and always executes for
real, because all its operations are idempotent and non-destructive, and a dry run could not
perform a meaningful move validation (the target resource groups wouldn't exist yet).

.PARAMETER SubOld
Subscription ID (GUID) or exact subscription name of the source subscription.

.PARAMETER SubNew
Subscription ID (GUID) or exact subscription name of the target subscription.

.PARAMETER Mode
Prepare: syncs subscription and resource group permissions, syncs all registered resource
providers from SubOld to SubNew, creates/syncs the target resource groups and validates the
moves. Run this mode first.
Move: executes the effective migration (remove delete locks, validate, move the resources,
restore RBAC and delete locks). Requires a completed real Prepare run.

.PARAMETER DryRun
$true (default): only read-only operations, all changes are logged but not executed. This only
applies to Mode Move. Mode Prepare ignores -DryRun and always executes for real, because all
prepare operations are idempotent and non-destructive, and a dry run could not perform a
meaningful move validation (the target resource groups wouldn't exist yet).
$false: the operations of the selected mode are executed for real.

.PARAMETER PassThru
$true: returns a report object with all inventoried, copied, moved, restored and failed items.
Default is $false (no return value, log output only).

.INPUTS
None. The script does not accept pipeline input.

.OUTPUTS
None by default. With -PassThru $true a report object is returned. A transcript log and a JSON
inventory file are written in every case.

.EXAMPLE
PS> .\Move-Subscription.ps1 -SubOld "Old Subscription" -SubNew "New Subscription" -Mode Prepare

Runs the preparation for real (Prepare ignores -DryRun): creates/syncs the target resource
groups (location, tags, RBAC), syncs the registered resource providers from SubOld to SubNew and
validates all moves, printing per-resource validation error details.

.EXAMPLE
PS> .\Move-Subscription.ps1 -SubOld "Old Subscription" -SubNew "New Subscription" -Mode Move

Runs a move dry run: validates all moves and logs every action the real migration would perform.

.EXAMPLE
PS> .\Move-Subscription.ps1 -SubOld "Old Subscription" -SubNew "New Subscription" -Mode Move -DryRun $false -PassThru $true

Executes the real migration and returns the report object.

.NOTES
Copyright          : (c) Alya Consulting, 2019-2026
Author             : Konrad Brunner
License            : GNU General Public License v3.0 or later (https://www.gnu.org/licenses/gpl-3.0.txt)
Base Configuration : https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration.
#>

[CmdletBinding()]
Param(
    [Parameter(Mandatory = $true)]
    [string]$SubOld,
    [Parameter(Mandatory = $true)]
    [string]$SubNew,
    [Parameter(Mandatory = $true)]
    [ValidateSet("Prepare", "Move")]
    [string]$Mode,
    [string[]]$IgnoreResourceGroups,
    [bool]$DryRun = $true,
    [bool]$PassThru = $false
)

# Loading configuration
. $PSScriptRoot\..\..\01_ConfigureEnv.ps1

# Starting Transcript
Start-Transcript -Path "$($AlyaLogs)\scripts\azure\Move-Subscription-$($AlyaTimeString).log" -IncludeInvocationHeader -Force | Out-Null

# Checking modules
Write-Host "Checking modules" -ForegroundColor $CommandInfo
Install-ModuleIfNotInstalled "Az.Accounts"
Install-ModuleIfNotInstalled "Az.Resources"
Install-ModuleIfNotInstalled "Az.ResourceGraph"
Install-ModuleIfNotInstalled "Az.Websites"
Install-ModuleIfNotInstalled "Az.Automation"
# Modules of the post-move scripts: checked/installed here already, so a post-move script
# can't fail updating a module that is already loaded in its own session
Install-ModuleIfNotInstalled "Az.Monitor"
Install-ModuleIfNotInstalled "Az.OperationalInsights"
Install-ModuleIfNotInstalled "Az.Security"
Install-ModuleIfNotInstalled "Az.Storage"

# Logins
LoginTo-Az

# =============================================================
# Azure stuff
# =============================================================

Write-Host "`n`n=====================================================" -ForegroundColor $CommandInfo
Write-Host "Azure | Move-Subscription | AZURE" -ForegroundColor $CommandInfo
Write-Host "=====================================================`n" -ForegroundColor $CommandInfo

# Getting context
$Context = Get-AzContext
if (-Not $Context)
{
    Write-Error "Can't get Az context! Not logged in?" -ErrorAction Continue
    Stop-Transcript
    Exit 1
}

# =============================================================
# Helper functions
# =============================================================

function Resolve-SubscriptionParam
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory = $true)]
        [string]$Value,
        [Parameter(Mandatory = $true)]
        [string]$ParamName,
        [Parameter(Mandatory = $true)]
        [object[]]$Subscriptions
    )
    $parsed = $Value -as [Guid]
    $match = @()
    if ($null -ne $parsed)
    {
        $match = @($Subscriptions | Where-Object { ([Guid]$_.Id) -eq $parsed })
    }
    if ($match.Count -eq 0)
    {
        $match = @($Subscriptions | Where-Object { $_.Name -eq $Value })
    }
    if ($match.Count -eq 1)
    {
        return $match[0]
    }
    if ($match.Count -gt 1)
    {
        throw "Parameter $($ParamName): value '$($Value)' matches multiple subscriptions. Please use the subscription ID."
    }
    throw "Parameter $($ParamName): subscription '$($Value)' was not found or is not accessible with the current login."
}

function Get-NewScopeInTargetSubscription
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory = $true)]
        [string]$OldScope,
        [Parameter(Mandatory = $true)]
        [string]$TargetSubscriptionScope
    )
    return [regex]::Replace($OldScope, "^/subscriptions/[^/]+", $TargetSubscriptionScope, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
}

function Get-LockScopeFromLockId
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory = $true)]
        [string]$LockId
    )
    $marker = "/providers/Microsoft.Authorization/locks/"
    $idx = $LockId.IndexOf($marker, [System.StringComparison]::OrdinalIgnoreCase)
    if ($idx -lt 0)
    {
        throw "Unable to parse lock scope from lock ID '$($LockId)'."
    }
    return $LockId.Substring(0, $idx)
}

function Get-JsonPropertyValue
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [object]$InputObject,
        [Parameter(Mandatory = $true)]
        [string]$Name
    )
    if ($null -eq $InputObject)
    {
        return $null
    }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $property)
    {
        return $null
    }
    return $property.Value
}

function Get-MoveValidationErrorDetails
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [string]$ErrorDetailsMessage
    )
    $detailEntries = [System.Collections.Generic.List[object]]::new()
    if ([string]::IsNullOrWhiteSpace($ErrorDetailsMessage))
    {
        return $detailEntries
    }
    $parsedJson = $null
    try
    {
        $parsedJson = $ErrorDetailsMessage | ConvertFrom-Json
    }
    catch
    {
        return $detailEntries
    }
    $rootError = Get-JsonPropertyValue -InputObject $parsedJson -Name "error"
    if ($null -eq $rootError)
    {
        $rootError = $parsedJson
    }
    $detailQueue = [System.Collections.Generic.Queue[object]]::new()
    $rootDetails = Get-JsonPropertyValue -InputObject $rootError -Name "details"
    if ($null -ne $rootDetails)
    {
        foreach ($rootDetail in @($rootDetails))
        {
            $detailQueue.Enqueue($rootDetail)
        }
    }
    while ($detailQueue.Count -gt 0)
    {
        $currentEntry = $detailQueue.Dequeue()
        if ($null -eq $currentEntry)
        {
            continue
        }
        $entryCode = [string](Get-JsonPropertyValue -InputObject $currentEntry -Name "code")
        $entryMessage = [string](Get-JsonPropertyValue -InputObject $currentEntry -Name "message")
        $entryTarget = [string](Get-JsonPropertyValue -InputObject $currentEntry -Name "target")
        if (-Not [string]::IsNullOrWhiteSpace($entryCode) -Or -Not [string]::IsNullOrWhiteSpace($entryMessage))
        {
            $detailEntries.Add([PSCustomObject]@{
                Code    = $entryCode
                Message = $entryMessage
                Target  = $entryTarget
            })
        }
        $nestedDetails = Get-JsonPropertyValue -InputObject $currentEntry -Name "details"
        if ($null -ne $nestedDetails)
        {
            foreach ($nestedDetail in @($nestedDetails))
            {
                $detailQueue.Enqueue($nestedDetail)
            }
        }
    }
    return $detailEntries
}

function Invoke-MoveValidationStep
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory = $true)]
        [string]$RgName,
        [Parameter(Mandatory = $true)]
        [string]$RgScopeOld,
        [Parameter(Mandatory = $true)]
        [string]$RgScopeNew,
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]]$ResourceIds,
        [Parameter(Mandatory = $true)]
        [object]$RgReport,
        [Parameter(Mandatory = $true)]
        [object]$Report
    )
    Write-Host "  Validating move of $($ResourceIds.Count) resource(s) to SubNew" -ForegroundColor $CommandInfo
    $moveParameters = @{
        resources           = $ResourceIds
        targetResourceGroup = $RgScopeNew
    }
    try
    {
        $null = Invoke-AzResourceAction -ResourceId $RgScopeOld -Action "validateMoveResources" -ApiVersion "2021-04-01" -Parameters $moveParameters -Force -ErrorAction Stop
        $RgReport.ValidationOk = $true
        Write-Host "  Validation succeeded - all resource types support the move" -ForegroundColor Green
    }
    catch
    {
        $RgReport.ValidationMessage = $_.Exception.Message
        Write-Host "  ERROR: move validation failed: $($_.Exception.Message)" -ForegroundColor Red
        $errorDetailsMessage = $null
        if ($null -ne $_.ErrorDetails)
        {
            $errorDetailsMessage = "$($_.ErrorDetails.Message)"
        }
        $validationDetails = @(Get-MoveValidationErrorDetails -ErrorDetailsMessage $errorDetailsMessage)
        if ($validationDetails.Count -eq 0)
        {
            Write-Host "    No validation error details returned by the service" -ForegroundColor Yellow
        }
        foreach ($detail in $validationDetails)
        {
            $detailLine = ""
            if (-Not [string]::IsNullOrWhiteSpace($detail.Code))
            {
                $detailLine = "[$($detail.Code)] "
            }
            if (-Not [string]::IsNullOrWhiteSpace($detail.Target))
            {
                $detailLine += "$($detail.Target): "
            }
            $detailLine += $detail.Message
            $null = $RgReport.ValidationErrors.Add($detailLine)
            $null = $Report.Errors.Add("Resource group '$($RgName)': validation error detail: $($detailLine)")
            Write-Host "    DETAIL: $($detailLine)" -ForegroundColor Red
        }
    }
}

function Get-ReferenceMatchSnippet
{
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Text,
        [Parameter(Mandatory = $true)]
        [string]$Pattern
    )
    $matchIndex = $Text.IndexOf($Pattern, [System.StringComparison]::OrdinalIgnoreCase)
    if ($matchIndex -lt 0)
    {
        return ""
    }
    $snippetStart = [Math]::Max(0, $matchIndex - 20)
    $snippetLength = [Math]::Min($Text.Length - $snippetStart, $Pattern.Length + 40)
    return "..." + $Text.Substring($snippetStart, $snippetLength) + "..."
}

# =============================================================
# Resolving subscriptions
# =============================================================

Write-Host "Resolving subscriptions" -ForegroundColor $CommandInfo
$allSubs = @(Get-AzSubscription)
try
{
    $oldSub = Resolve-SubscriptionParam -Value $SubOld -ParamName "SubOld" -Subscriptions $allSubs
    $newSub = Resolve-SubscriptionParam -Value $SubNew -ParamName "SubNew" -Subscriptions $allSubs
}
catch
{
    Write-Error $_.Exception.Message -ErrorAction Continue
    Stop-Transcript
    Exit 1
}
Write-Host "  SubOld: $($oldSub.Name) ($($oldSub.Id))" -ForegroundColor $CommandInfo
Write-Host "  SubNew: $($newSub.Name) ($($newSub.Id))" -ForegroundColor $CommandInfo
if ($oldSub.Id -eq $newSub.Id)
{
    Write-Error "SubOld and SubNew resolve to the same subscription!" -ErrorAction Continue
    Stop-Transcript
    Exit 1
}
if ($oldSub.TenantId -ne $newSub.TenantId)
{
    Write-Error "SubOld and SubNew belong to different tenants! Cross tenant moves are not supported by this script." -ErrorAction Continue
    Stop-Transcript
    Exit 1
}
if ($Mode -eq "Prepare")
{
    if ($DryRun)
    {
        Write-Host "Prepare mode ignores -DryRun: all prepare operations are idempotent and non-destructive, and a dry run could not perform a meaningful move validation. Running for real." -ForegroundColor Yellow
    }
    $DryRun = $false
    Write-Host "Running in REAL PREPARE mode - target resource groups will be created/synced, permissions copied and required providers registered!" -ForegroundColor Yellow
}
elseif ($DryRun)
{
    Write-Host "Running in DRY RUN mode (MOVE) - read-only operations only, no changes will be made" -ForegroundColor Yellow
}
else
{
    Write-Host "Running in REAL MOVE mode - role assignments will be copied, delete locks removed and resource groups moved!" -ForegroundColor Yellow
}

$subScopeOld = "/subscriptions/$($oldSub.Id)"
$subScopeNew = "/subscriptions/$($newSub.Id)"

$report = [PSCustomObject]@{
    Timestamp                   = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    DryRun                      = $DryRun
    Mode                        = $Mode
    SubOld                      = "$($oldSub.Name) ($($oldSub.Id))"
    SubNew                      = "$($newSub.Name) ($($newSub.Id))"
    SubscriptionRoleAssignments = [System.Collections.Generic.List[object]]::new()
    ResourceGroups              = [System.Collections.Generic.List[object]]::new()
    ProvidersRegistered         = [System.Collections.Generic.List[string]]::new()
    ProvidersFailed             = [System.Collections.Generic.List[string]]::new()
    PostMoveScripts             = [System.Collections.Generic.List[object]]::new()
    ReferenceFindings           = [System.Collections.Generic.List[object]]::new()
    Errors                      = [System.Collections.Generic.List[string]]::new()
}

# =============================================================
# Step 1: Copy subscription level role assignments
# =============================================================

Write-Host "`n=====================================================" -ForegroundColor $CommandInfo
Write-Host "Step 1: Subscription level role assignments" -ForegroundColor $CommandInfo
Write-Host "=====================================================" -ForegroundColor $CommandInfo

Set-AzContext -SubscriptionId $oldSub.Id | Out-Null

$allAssignments = @()
try
{
    $allAssignments = @(Get-AzRoleAssignment -Scope $subScopeOld -ErrorAction Stop)
}
catch
{
    Write-Error "Unable to read role assignments of SubOld: $($_.Exception.Message)" -ErrorAction Continue
    Stop-Transcript
    Exit 1
}
$subScopeOldLower = $subScopeOld.ToLower()
$subAssignments = @($allAssignments | Where-Object { $_.Scope.ToLower() -eq $subScopeOldLower })
Write-Host "  Found $($allAssignments.Count) role assignment(s) in SubOld, $($subAssignments.Count) on subscription scope" -ForegroundColor $CommandInfo

foreach ($assignment in $subAssignments)
{
    $roleGuid = $assignment.RoleDefinitionId.Split("/")[-1]
    $status = "Planned"
    if ($DryRun)
    {
        Write-Host "  DRY RUN: would copy role '$($assignment.RoleDefinitionName)' of '$($assignment.DisplayName)' ($($assignment.ObjectType), $($assignment.ObjectId)) to SubNew" -ForegroundColor Cyan
    }
    else
    {
        $newParams = @{
            ObjectId         = $assignment.ObjectId
            RoleDefinitionId = $roleGuid
            Scope            = $subScopeNew
        }
        if ($assignment.CanDelegate)
        {
            $newParams["AllowDelegation"] = $true
        }
        if (-Not [string]::IsNullOrEmpty($assignment.Condition))
        {
            $newParams["Condition"] = $assignment.Condition
            $newParams["ConditionVersion"] = $assignment.ConditionVersion
        }
        try
        {
            $null = New-AzRoleAssignment @newParams -ErrorAction Stop
            $status = "Copied"
            Write-Host "  Copied role '$($assignment.RoleDefinitionName)' of '$($assignment.DisplayName)' ($($assignment.ObjectType), $($assignment.ObjectId))" -ForegroundColor Green
        }
        catch
        {
            $message = $_.Exception.Message
            if ($message -match "Conflict|already exists|Already assigned|RoleAssignmentExists")
            {
                $status = "Exists"
                Write-Host "  Already exists: role '$($assignment.RoleDefinitionName)' of '$($assignment.DisplayName)' ($($assignment.ObjectId))" -ForegroundColor Yellow
            }
            else
            {
                $status = "Failed"
                $report.Errors.Add("Subscription role assignment '$($assignment.RoleDefinitionName)' for '$($assignment.ObjectId)': $($message)")
                Write-Host "  ERROR copying role '$($assignment.RoleDefinitionName)' of '$($assignment.DisplayName)' ($($assignment.ObjectId)): $($message)" -ForegroundColor Red
            }
        }
    }
    $report.SubscriptionRoleAssignments.Add([PSCustomObject]@{
        ObjectId           = $assignment.ObjectId
        DisplayName        = $assignment.DisplayName
        ObjectType         = $assignment.ObjectType
        RoleDefinitionName = $assignment.RoleDefinitionName
        Status             = $status
    })
}

# =============================================================
# Step 2: Inventory of all resource groups (locks and RBAC)
# =============================================================

Write-Host "`n=====================================================" -ForegroundColor $CommandInfo
Write-Host "Step 2: Inventory of resource groups" -ForegroundColor $CommandInfo
Write-Host "=====================================================" -ForegroundColor $CommandInfo

$rgs = @(Get-AzResourceGroup)
Write-Host "  Found $($rgs.Count) resource group(s) in SubOld" -ForegroundColor $CommandInfo

$rgInventory = [System.Collections.Generic.List[object]]::new()
foreach ($rg in $rgs)
{
    $rgName = $rg.ResourceGroupName
    if ($IgnoreResourceGroups -contains $rgName) {
        Write-Host "  Skipping ignored resource group '$rgName'" -ForegroundColor Yellow
        continue
    }
    $rgScopeOld = "$($subScopeOld)/resourceGroups/$($rgName)"
    $rgScopeOldLower = $rgScopeOld.ToLower()

    $locks = @(Get-AzResourceLock -ResourceGroupName $rgName -AtScope -ErrorAction SilentlyContinue)
    $lockEntries = [System.Collections.Generic.List[object]]::new()
    foreach ($lock in $locks)
    {
        $lockIdValue = $lock.LockId
        if ([string]::IsNullOrEmpty($lockIdValue))
        {
            $lockIdValue = $lock.Id
        }
        $lockNameValue = $lock.LockName
        if ([string]::IsNullOrEmpty($lockNameValue))
        {
            $lockNameValue = $lock.Name
        }
        $lockLevelValue = $lock.LockLevel
        if ([string]::IsNullOrEmpty($lockLevelValue) -and $null -ne $lock.Properties)
        {
            $lockLevelValue = $lock.Properties.Level
        }
        $lockNotesValue = $lock.LockNotes
        if ([string]::IsNullOrEmpty($lockNotesValue) -and $null -ne $lock.Properties)
        {
            $lockNotesValue = $lock.Properties.Notes
        }
        $lockEntries.Add([PSCustomObject]@{
            LockId   = $lockIdValue
            LockName = $lockNameValue
            Level    = "$lockLevelValue"
            Notes    = $lockNotesValue
        })
    }

    $rgAssignments = @($allAssignments | Where-Object {
        $scopeLower = $_.Scope.ToLower()
        ($scopeLower -eq $rgScopeOldLower) -or ($scopeLower.StartsWith("$($rgScopeOldLower)/"))
    })
    $assignmentEntries = [System.Collections.Generic.List[object]]::new()
    foreach ($assignment in $rgAssignments)
    {
        $assignmentEntries.Add([PSCustomObject]@{
            ObjectId           = $assignment.ObjectId
            DisplayName        = $assignment.DisplayName
            ObjectType         = $assignment.ObjectType
            RoleDefinitionId   = $assignment.RoleDefinitionId
            RoleDefinitionName = $assignment.RoleDefinitionName
            Scope              = $assignment.Scope
            CanDelegate        = [bool]$assignment.CanDelegate
            Condition          = $assignment.Condition
            ConditionVersion   = $assignment.ConditionVersion
        })
    }

    Write-Host "  $($rgName): $($lockEntries.Count) lock(s), $($assignmentEntries.Count) role assignment(s)" -ForegroundColor $CommandInfo

    $rgInventory.Add([PSCustomObject]@{
        ResourceGroupName  = $rgName
        ResourceGroupScope = $rgScopeOld
        Location           = $rg.Location
        Tags               = $rg.Tags
        Locks              = $lockEntries
        RoleAssignments    = $assignmentEntries
    })
}

# Exporting the inventory as JSON before any change happens
$inventoryPath = "$($AlyaLogs)\scripts\azure\Move-Subscription-$($AlyaTimeString)-Inventory.json"
$inventoryExport = [PSCustomObject]@{
    Timestamp                   = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    DryRun                      = $DryRun
    Mode                        = $Mode
    SubOld                      = "$($oldSub.Name) ($($oldSub.Id))"
    SubNew                      = "$($newSub.Name) ($($newSub.Id))"
    SubscriptionRoleAssignments = @($subAssignments | ForEach-Object {
        [PSCustomObject]@{
            ObjectId           = $_.ObjectId
            DisplayName        = $_.DisplayName
            ObjectType         = $_.ObjectType
            RoleDefinitionId   = $_.RoleDefinitionId
            RoleDefinitionName = $_.RoleDefinitionName
            Scope              = $_.Scope
        }
    })
    ResourceGroups              = $rgInventory
}
$inventoryExport | ConvertTo-Json -Depth 10 | Out-File -FilePath $inventoryPath -Encoding UTF8
Write-Host "  Inventory exported to $($inventoryPath)" -ForegroundColor $CommandInfo
$referenceScanPath = ""

# =============================================================
# Step 3: Resource provider sync (SubOld -> SubNew)
# =============================================================

Write-Host "`n=====================================================" -ForegroundColor $CommandInfo
Write-Host "Step 3: Resource provider sync" -ForegroundColor $CommandInfo
Write-Host "=====================================================" -ForegroundColor $CommandInfo

Set-AzContext -SubscriptionId $oldSub.Id | Out-Null
$sourceProviders = @(Get-AzResourceProvider -ListAvailable | Where-Object { $_.RegistrationState -eq "Registered" } | ForEach-Object { $_.ProviderNamespace } | Sort-Object -Unique)
Write-Host "  Found $($sourceProviders.Count) registered resource provider(s) in SubOld" -ForegroundColor $CommandInfo

Set-AzContext -SubscriptionId $newSub.Id | Out-Null
$targetProviderStates = @{}
foreach ($targetProvider in @(Get-AzResourceProvider -ListAvailable))
{
    $targetProviderStates[$targetProvider.ProviderNamespace] = "$($targetProvider.RegistrationState)"
}
$missingProviders = [System.Collections.Generic.List[string]]::new()
foreach ($sourceProvider in $sourceProviders)
{
    $targetProviderState = "unknown"
    if ($targetProviderStates.ContainsKey($sourceProvider))
    {
        $targetProviderState = $targetProviderStates[$sourceProvider]
    }
    if ($targetProviderState -ne "Registered")
    {
        $missingProviders.Add($sourceProvider)
    }
}
Write-Host "  $($missingProviders.Count) of them are not registered in SubNew yet" -ForegroundColor $CommandInfo

if ($missingProviders.Count -gt 0)
{
    if ($DryRun)
    {
        Write-Host "  DRY RUN: would register the following provider(s) in SubNew: $($missingProviders -join ", ")" -ForegroundColor Cyan
    }
    else
    {
        # Firing all registrations first (they run asynchronously), then waiting for them together
        $pendingProviders = [System.Collections.Generic.List[string]]::new()
        foreach ($missingProvider in $missingProviders)
        {
            try
            {
                $null = Register-AzResourceProvider -ProviderNamespace $missingProvider -ErrorAction Stop
                $pendingProviders.Add($missingProvider)
            }
            catch
            {
                $null = $report.ProvidersFailed.Add($missingProvider)
                $providerMessage = "Provider registration failed for '$($missingProvider)': $($_.Exception.Message)"
                $report.Errors.Add($providerMessage)
                Write-Host "  ERROR: $($providerMessage)" -ForegroundColor Red
            }
        }
        for ($providerRetry = 0; $providerRetry -lt 40 -And $pendingProviders.Count -gt 0; $providerRetry++)
        {
            $currentProviderStates = @{}
            foreach ($currentProvider in @(Get-AzResourceProvider -ListAvailable))
            {
                $currentProviderStates[$currentProvider.ProviderNamespace] = "$($currentProvider.RegistrationState)"
            }
            $stillPendingProviders = [System.Collections.Generic.List[string]]::new()
            foreach ($pendingProvider in $pendingProviders)
            {
                $currentProviderState = "unknown"
                if ($currentProviderStates.ContainsKey($pendingProvider))
                {
                    $currentProviderState = $currentProviderStates[$pendingProvider]
                }
                if ($currentProviderState -eq "Registered")
                {
                    $null = $report.ProvidersRegistered.Add($pendingProvider)
                    Write-Host "  Provider '$($pendingProvider)' registered in SubNew" -ForegroundColor Green
                }
                else
                {
                    $stillPendingProviders.Add($pendingProvider)
                }
            }
            $pendingProviders = $stillPendingProviders
            if ($pendingProviders.Count -gt 0)
            {
                Write-Host "  Waiting for $($pendingProviders.Count) provider(s) to register ($($providerRetry + 1)/40) ..." -ForegroundColor $CommandInfo
                Start-Sleep -Seconds 15
            }
        }
        foreach ($timeoutProvider in $pendingProviders)
        {
            $null = $report.ProvidersFailed.Add($timeoutProvider)
            $providerMessage = "Provider '$($timeoutProvider)' did not reach the state 'Registered' in SubNew within the wait time"
            $report.Errors.Add($providerMessage)
            Write-Host "  ERROR: $($providerMessage)" -ForegroundColor Red
        }
        Write-Host "  Provider sync completed: $($report.ProvidersRegistered.Count) registered, $($report.ProvidersFailed.Count) failed" -ForegroundColor $CommandInfo
    }
}
else
{
    Write-Host "  All providers of SubOld are already registered in SubNew" -ForegroundColor Green
}
Set-AzContext -SubscriptionId $oldSub.Id | Out-Null

# =============================================================
# Step 4: Prepare or move resource groups (mode dependent)
# =============================================================

$step4Title = "Moving resource groups"
if ($Mode -eq "Prepare")
{
    $step4Title = "Preparing resource groups"
}
Write-Host "`n=====================================================" -ForegroundColor $CommandInfo
Write-Host "Step 4: $($step4Title)" -ForegroundColor $CommandInfo
Write-Host "=====================================================" -ForegroundColor $CommandInfo

foreach ($rgEntry in $rgInventory)
{
    $rgName = $rgEntry.ResourceGroupName
    $rgScopeOld = $rgEntry.ResourceGroupScope
    $rgScopeNew = Get-NewScopeInTargetSubscription -OldScope $rgScopeOld -TargetSubscriptionScope $subScopeNew

    Write-Host "`n-----------------------------------------------------" -ForegroundColor $CommandInfo
    Write-Host "Resource group: $($rgName)" -ForegroundColor $CommandInfo
    Write-Host "-----------------------------------------------------" -ForegroundColor $CommandInfo

    $rgReport = [PSCustomObject]@{
        ResourceGroupName          = $rgName
        LocksInventoried           = $rgEntry.Locks.Count
        DeleteLocksPlanned         = 0
        DeleteLocksRemoved         = 0
        OtherLocksKept             = 0
        RoleAssignmentsInventoried = $rgEntry.RoleAssignments.Count
        ValidationOk               = $false
        ValidationSkipped          = $false
        ValidationMessage          = ""
        ValidationErrors           = [System.Collections.Generic.List[string]]::new()
        TargetRgCreated            = $false
        TagsSynced                 = $false
        RgRoleAssignmentsSynced    = 0
        Moved                      = $false
        ResourcesMoved             = 0
        RoleAssignmentsMissing     = 0
        RoleAssignmentsRestored    = 0
        LocksRestored              = 0
        Status                     = "Pending"
        Errors                     = [System.Collections.Generic.List[string]]::new()
    }

    try
    {
        Set-AzContext -SubscriptionId $oldSub.Id | Out-Null

        $deleteLocks = @($rgEntry.Locks | Where-Object { $_.Level -eq "CanNotDelete" })
        $otherLocks = @($rgEntry.Locks | Where-Object { $_.Level -ne "CanNotDelete" })
        $rgReport.DeleteLocksPlanned = $deleteLocks.Count
        $rgReport.OtherLocksKept = $otherLocks.Count
        foreach ($otherLock in $otherLocks)
        {
            Write-Host "  WARNING: keeping lock '$($otherLock.LockName)' with level '$($otherLock.Level)' - it may block the move" -ForegroundColor Yellow
        }

        # Collecting the resources of the resource group
        $resources = @(Get-AzResource -ResourceGroupName $rgName)
        $resourceIds = @($resources | ForEach-Object { $_.ResourceId })
        $rgIsEmpty = $resourceIds.Count -eq 0
        if ($rgIsEmpty)
        {
            Write-Host "  Resource group is empty - there are no resources to move (the target resource group is created/synced by -Mode Prepare)" -ForegroundColor Yellow
        }

        if ($Mode -eq "Prepare")
        {
            # =========================================================
            # Prepare: create/sync target RG, sync permissions and providers, validate
            # =========================================================
            Set-AzContext -SubscriptionId $newSub.Id | Out-Null
            $existingTargetRg = Get-AzResourceGroup -Name $rgName -ErrorAction SilentlyContinue
            $sourceTags = @{}
            if ($null -ne $rgEntry.Tags)
            {
                $sourceTags = $rgEntry.Tags
            }

            # Creating or syncing the target resource group (location and tags)
            if ($null -eq $existingTargetRg)
            {
                Write-Host "  Creating target resource group '$($rgName)' in SubNew (location: $($rgEntry.Location))" -ForegroundColor $CommandInfo
                $null = New-AzResourceGroup -Name $rgName -Location $rgEntry.Location -Tag $sourceTags -ErrorAction Stop
                $rgReport.TargetRgCreated = $true
                $rgReport.TagsSynced = $true
                Write-Host "  Target resource group created" -ForegroundColor Green
            }
            else
            {
                Write-Host "  Target resource group '$($rgName)' exists in SubNew" -ForegroundColor $CommandInfo
                Write-Host "  Syncing tags to target resource group '$($rgName)'" -ForegroundColor $CommandInfo
                $null = Set-AzResourceGroup -Id $rgScopeNew -Tag $sourceTags -ErrorAction Stop
                $rgReport.TagsSynced = $true
            }

            # Syncing the resource group level role assignments
            $rgScopeAssignments = @($rgEntry.RoleAssignments | Where-Object { $_.Scope.ToLower() -eq $rgScopeOld.ToLower() })
            if ($rgScopeAssignments.Count -gt 0)
            {
                $prepareTargetAssignments = @(Get-AzRoleAssignment -Scope $rgScopeNew -ErrorAction SilentlyContinue)
                foreach ($invAssignment in $rgScopeAssignments)
                {
                    $invRoleGuid = $invAssignment.RoleDefinitionId.Split("/")[-1]
                    $existing = @($prepareTargetAssignments | Where-Object {
                        ($_.Scope.ToLower() -eq $rgScopeNew.ToLower()) -and
                        ($_.ObjectId -eq $invAssignment.ObjectId) -and
                        ($_.RoleDefinitionId.Split("/")[-1] -eq $invRoleGuid)
                    })
                    if ($existing.Count -gt 0)
                    {
                        Write-Host "  RBAC ok: '$($invAssignment.RoleDefinitionName)' for '$($invAssignment.DisplayName)' ($($invAssignment.ObjectId)) already exists on '$($rgScopeNew)'" -ForegroundColor Green
                        continue
                    }
                    $syncParams = @{
                        ObjectId         = $invAssignment.ObjectId
                        RoleDefinitionId = $invRoleGuid
                        Scope            = $rgScopeNew
                    }
                    if ($invAssignment.CanDelegate)
                    {
                        $syncParams["AllowDelegation"] = $true
                    }
                    if (-Not [string]::IsNullOrEmpty($invAssignment.Condition))
                    {
                        $syncParams["Condition"] = $invAssignment.Condition
                        $syncParams["ConditionVersion"] = $invAssignment.ConditionVersion
                    }
                    try
                    {
                        $null = New-AzRoleAssignment @syncParams -ErrorAction Stop
                        $rgReport.RgRoleAssignmentsSynced++
                        Write-Host "  RBAC synced: '$($invAssignment.RoleDefinitionName)' for '$($invAssignment.DisplayName)' ($($invAssignment.ObjectId)) on '$($rgScopeNew)'" -ForegroundColor Green
                    }
                    catch
                    {
                        $syncMessage = $_.Exception.Message
                        if ($syncMessage -match "Conflict|already exists|Already assigned|RoleAssignmentExists")
                        {
                            Write-Host "  Already exists: role '$($invAssignment.RoleDefinitionName)' for '$($invAssignment.DisplayName)' ($($invAssignment.ObjectId)) on '$($rgScopeNew)'" -ForegroundColor Yellow
                        }
                        else
                        {
                            $rbacSyncErrorMessage = "RBAC sync failed for '$($invAssignment.RoleDefinitionName)' ($($invAssignment.ObjectId)) on '$($rgScopeNew)': $($syncMessage)"
                            $rgReport.Errors.Add($rbacSyncErrorMessage)
                            $report.Errors.Add("Resource group '$($rgName)': $($rbacSyncErrorMessage)")
                            Write-Host "  ERROR: $($rbacSyncErrorMessage)" -ForegroundColor Red
                        }
                    }
                }
            }

            Set-AzContext -SubscriptionId $oldSub.Id | Out-Null

            # Validating the move (the target resource group has just been created/synced)
            if ($rgIsEmpty)
            {
                $rgReport.ValidationSkipped = $true
                $rgReport.ValidationMessage = "Validation skipped - resource group '$($rgName)' is empty, there is nothing to move"
                Write-Host "  $($rgReport.ValidationMessage)" -ForegroundColor Yellow
            }
            else
            {
                Invoke-MoveValidationStep -RgName $rgName -RgScopeOld $rgScopeOld -RgScopeNew $rgScopeNew -ResourceIds $resourceIds -RgReport $rgReport -Report $report
            }

            if (-Not $rgReport.ValidationSkipped -And -Not $rgReport.ValidationOk)
            {
                $rgReport.Status = "ValidationFailed"
                $report.Errors.Add("Resource group '$($rgName)': move validation failed: $($rgReport.ValidationMessage)")
                $report.ResourceGroups.Add($rgReport)
                continue
            }

            $rgReport.Status = "Prepared"
            if ($rgIsEmpty)
            {
                $rgReport.Status = "PreparedEmpty"
            }
            elseif ($rgReport.Errors.Count -gt 0)
            {
                $rgReport.Status = "PreparedWithErrors"
            }
            $report.ResourceGroups.Add($rgReport)
            continue
        }

        # =========================================================
        # Move: remove locks, validate, move, restore RBAC and locks
        # =========================================================

        if ($rgIsEmpty)
        {
            Set-AzContext -SubscriptionId $newSub.Id | Out-Null
            $existingTargetRg = Get-AzResourceGroup -Name $rgName -ErrorAction SilentlyContinue
            Set-AzContext -SubscriptionId $oldSub.Id | Out-Null
            $rgReport.Status = "EmptyNothingToMove"
            if ($null -eq $existingTargetRg -And -Not $DryRun)
            {
                $rgReport.Status = "EmptyTargetMissing"
                $emptyMessage = "Resource group '$($rgName)' is empty, but the target resource group does not exist in SubNew - run the script with -Mode Prepare first"
                $report.Errors.Add("Resource group '$($rgName)': $($emptyMessage)")
                Write-Host "  ERROR: $($emptyMessage)" -ForegroundColor Red
            }
            elseif ($null -eq $existingTargetRg)
            {
                Write-Host "  Resource group '$($rgName)' is empty - nothing to move; the target resource group would be created by a real -Mode Prepare run" -ForegroundColor Yellow
            }
            else
            {
                Write-Host "  Resource group '$($rgName)' is empty - nothing to move; the target resource group exists in SubNew. The empty source resource group is removed together with SubOld." -ForegroundColor Yellow
            }
            $report.ResourceGroups.Add($rgReport)
            continue
        }

        # Removing delete locks
        foreach ($lock in $deleteLocks)
        {
            if ($DryRun)
            {
                Write-Host "  DRY RUN: would remove delete lock '$($lock.LockName)' ($($lock.LockId))" -ForegroundColor Cyan
            }
            else
            {
                Write-Host "  Removing delete lock '$($lock.LockName)' ($($lock.LockId))" -ForegroundColor $CommandInfo
                $null = Remove-AzResourceLock -LockId $lock.LockId -Force -ErrorAction Stop
                $rgReport.DeleteLocksRemoved++
            }
        }

        # Checking the target resource group in SubNew (created by -Mode Prepare)
        Set-AzContext -SubscriptionId $newSub.Id | Out-Null
        $existingTargetRg = Get-AzResourceGroup -Name $rgName -ErrorAction SilentlyContinue
        Set-AzContext -SubscriptionId $oldSub.Id | Out-Null
        if ($null -eq $existingTargetRg)
        {
            $rgReport.ValidationMessage = "Target resource group '$($rgName)' does not exist in SubNew - run the script with -Mode Prepare first"
            $rgReport.Status = "ValidationFailed"
            $report.Errors.Add("Resource group '$($rgName)': $($rgReport.ValidationMessage)")
            Write-Host "  ERROR: $($rgReport.ValidationMessage)" -ForegroundColor Red
            $report.ResourceGroups.Add($rgReport)
            continue
        }

        # Validating the move upfront
        Invoke-MoveValidationStep -RgName $rgName -RgScopeOld $rgScopeOld -RgScopeNew $rgScopeNew -ResourceIds $resourceIds -RgReport $rgReport -Report $report

        if (-Not $rgReport.ValidationOk)
        {
            $rgReport.Status = "ValidationFailed"
            $report.Errors.Add("Resource group '$($rgName)': move validation failed: $($rgReport.ValidationMessage)")
            $report.ResourceGroups.Add($rgReport)
            continue
        }

        if ($DryRun)
        {
            Write-Host "  DRY RUN: would move $($resourceIds.Count) resource(s) from '$($rgScopeOld)' to '$($rgScopeNew)'" -ForegroundColor Cyan
            Write-Host "  DRY RUN: would verify $($rgReport.RoleAssignmentsInventoried) role assignment(s) and restore missing ones" -ForegroundColor Cyan
            Write-Host "  DRY RUN: would restore $($deleteLocks.Count) delete lock(s)" -ForegroundColor Cyan
            $rgReport.Status = "DryRunOk"
            $report.ResourceGroups.Add($rgReport)
            continue
        }

        # Moving the resources
        Write-Host "  Moving resource group to SubNew" -ForegroundColor $CommandInfo
        $null = Move-AzResource -DestinationSubscriptionId $newSub.Id -DestinationResourceGroupName $rgName -ResourceId $resourceIds -Force -ErrorAction Stop
        $rgReport.Moved = $true
        $rgReport.ResourcesMoved = $resourceIds.Count
        Write-Host "  Move completed" -ForegroundColor Green

        # Waiting for the resource group to appear in the target subscription
        Set-AzContext -SubscriptionId $newSub.Id | Out-Null
        $targetRgFound = $false
        for ($retry = 0; $retry -lt 30; $retry++)
        {
            $targetRg = Get-AzResourceGroup -Name $rgName -ErrorAction SilentlyContinue
            if ($targetRg)
            {
                $targetRgFound = $true
                break
            }
            Write-Host "  Waiting for resource group to appear in SubNew ($($retry + 1)/30) ..." -ForegroundColor $CommandInfo
            Start-Sleep -Seconds 20
        }
        if (-Not $targetRgFound)
        {
            $rgReport.Status = "MoveUnconfirmed"
            $moveUnconfirmedMessage = "Resource group '$($rgName)' did not appear in SubNew within the wait time - RBAC and locks were NOT restored. Please check the move manually and use the inventory JSON file."
            $rgReport.Errors.Add($moveUnconfirmedMessage)
            $report.Errors.Add($moveUnconfirmedMessage)
            Write-Host "  ERROR: $($moveUnconfirmedMessage)" -ForegroundColor Red
            $report.ResourceGroups.Add($rgReport)
            continue
        }

        # Verifying and restoring RBAC
        Write-Host "  Verifying RBAC on the target scope" -ForegroundColor $CommandInfo
        $targetAssignments = @(Get-AzRoleAssignment -Scope $rgScopeNew -ErrorAction SilentlyContinue)
        foreach ($invAssignment in $rgEntry.RoleAssignments)
        {
            $invScopeNew = Get-NewScopeInTargetSubscription -OldScope $invAssignment.Scope -TargetSubscriptionScope $subScopeNew
            $invScopeNewLower = $invScopeNew.ToLower()
            $invRoleGuid = $invAssignment.RoleDefinitionId.Split("/")[-1]
            $existing = @($targetAssignments | Where-Object {
                ($_.Scope.ToLower() -eq $invScopeNewLower) -and
                ($_.ObjectId -eq $invAssignment.ObjectId) -and
                ($_.RoleDefinitionId.Split("/")[-1] -eq $invRoleGuid)
            })
            if ($existing.Count -gt 0)
            {
                Write-Host "  RBAC ok: '$($invAssignment.RoleDefinitionName)' for '$($invAssignment.DisplayName)' ($($invAssignment.ObjectId)) on '$($invScopeNew)'" -ForegroundColor Green
                continue
            }
            $rgReport.RoleAssignmentsMissing++
            $restoreParams = @{
                ObjectId         = $invAssignment.ObjectId
                RoleDefinitionId = $invRoleGuid
                Scope            = $invScopeNew
            }
            if ($invAssignment.CanDelegate)
            {
                $restoreParams["AllowDelegation"] = $true
            }
            if (-Not [string]::IsNullOrEmpty($invAssignment.Condition))
            {
                $restoreParams["Condition"] = $invAssignment.Condition
                $restoreParams["ConditionVersion"] = $invAssignment.ConditionVersion
            }
            try
            {
                $null = New-AzRoleAssignment @restoreParams -ErrorAction Stop
                $rgReport.RoleAssignmentsRestored++
                Write-Host "  RBAC restored: '$($invAssignment.RoleDefinitionName)' for '$($invAssignment.DisplayName)' ($($invAssignment.ObjectId)) on '$($invScopeNew)'" -ForegroundColor Green
            }
            catch
            {
                $rbacRestoreMessage = "RBAC restore failed for '$($invAssignment.RoleDefinitionName)' ($($invAssignment.ObjectId)) on '$($invScopeNew)': $($_.Exception.Message)"
                $rgReport.Errors.Add($rbacRestoreMessage)
                $report.Errors.Add("Resource group '$($rgName)': $($rbacRestoreMessage)")
                Write-Host "  ERROR: $($rbacRestoreMessage)" -ForegroundColor Red
            }
        }

        # Restoring the removed delete locks
        foreach ($lock in $deleteLocks)
        {
            try
            {
                $lockScopeOld = Get-LockScopeFromLockId -LockId $lock.LockId
                $lockScopeNew = Get-NewScopeInTargetSubscription -OldScope $lockScopeOld -TargetSubscriptionScope $subScopeNew
                $existingLock = Get-AzResourceLock -Scope $lockScopeNew -ErrorAction SilentlyContinue
                if ($existingLock)
                {
                    Write-Host "  Lock already exists: '$($lock.LockName)' on '$($lockScopeNew)'" -ForegroundColor Yellow
                    continue
                }
                $lockParams = @{
                    LockName  = $lock.LockName
                    LockLevel = "CanNotDelete"
                    Scope     = $lockScopeNew
                    Force     = $true
                }
                if (-Not [string]::IsNullOrEmpty($lock.Notes))
                {
                    $lockParams["LockNotes"] = $lock.Notes
                }
                $null = New-AzResourceLock @lockParams -ErrorAction Stop
                $rgReport.LocksRestored++
                Write-Host "  Lock restored: '$($lock.LockName)' (CanNotDelete) on '$($lockScopeNew)'" -ForegroundColor Green
            }
            catch
            {
                $lockRestoreMessage = "Lock restore failed for '$($lock.LockName)': $($_.Exception.Message)"
                $rgReport.Errors.Add($lockRestoreMessage)
                $report.Errors.Add("Resource group '$($rgName)': $($lockRestoreMessage)")
                Write-Host "  ERROR: $($lockRestoreMessage)" -ForegroundColor Red
            }
        }

        $rgReport.Status = "Moved"
        if ($rgReport.Errors.Count -gt 0)
        {
            $rgReport.Status = "MovedWithErrors"
        }
    }
    catch
    {
        $rgFailureMessage = $_.Exception.Message
        $rgReport.Errors.Add($rgFailureMessage)
        $rgReport.Status = "Failed"
        $report.Errors.Add("Resource group '$($rgName)': $($rgFailureMessage)")
        Write-Host "  ERROR: $($rgFailureMessage)" -ForegroundColor Red
    }
    finally
    {
        if (-Not $DryRun)
        {
            Set-AzContext -SubscriptionId $oldSub.Id | Out-Null
        }
    }
    $report.ResourceGroups.Add($rgReport)
}

# =============================================================
# Step 5: Post-move fixes (only in Move mode)
# =============================================================

if ($Mode -eq "Move")
{
    Write-Host "`n=====================================================" -ForegroundColor $CommandInfo
    Write-Host "Step 5: Post-move fixes" -ForegroundColor $CommandInfo
    Write-Host "=====================================================" -ForegroundColor $CommandInfo

    $postMoveScripts = @(
        "$($AlyaScripts)\tenant\Set-AzureAadAuditLogging.ps1",
        "$($AlyaScripts)\tenant\Set-AzureSubAuditLogging.ps1",
        "$($AlyaScripts)\security\Onboard-SubscriptionsToDefender.ps1",
        "$($AlyaScripts)\azure\Create-MonitoringDataCollectionRules.ps1",
        "$($AlyaScripts)\azure\Create-AzureLogAnalyticsAlertActionGroups.ps1",
        "$($AlyaScripts)\azure\Create-AzureLogAnalyticsSecurityAlerts.ps1",
        "$($AlyaScripts)\azure\Create-AzureLogAnalyticsStandardAlerts.ps1",
        "$($AlyaScripts)\azure\Create-AzureResourceHealthAlerts.ps1",
        "$($AlyaScripts)\azure\Create-AzureServiceHealthAlerts.ps1"
    )

    $notMovedCount = @($report.ResourceGroups | Where-Object { -Not $_.Moved -And $_.Status -ne "EmptyNothingToMove" }).Count
    if ($notMovedCount -gt 0 -And -Not $DryRun)
    {
        Write-Host "  Migration incomplete: $($notMovedCount) resource group(s) were not moved - skipping the post-move scripts" -ForegroundColor Yellow
    }
    else
    {
        $psExecutable = (Get-Process -Id $PID).Path
        foreach ($postMoveScript in $postMoveScripts)
        {
            $postMoveScriptName = Split-Path -Path $postMoveScript -Leaf
            if (-Not (Test-Path -Path $postMoveScript))
            {
                $postMoveMessage = "Post-move script '$($postMoveScriptName)' was not found - skipped"
                $report.Errors.Add($postMoveMessage)
                Write-Host "  WARNING: $($postMoveMessage)" -ForegroundColor Yellow
                $report.PostMoveScripts.Add([PSCustomObject]@{
                    Script = $postMoveScriptName
                    Status = "Missing"
                })
                continue
            }
            if ($DryRun)
            {
                Write-Host "  DRY RUN: would run post-move script '$($postMoveScriptName)'" -ForegroundColor Cyan
                $report.PostMoveScripts.Add([PSCustomObject]@{
                    Script = $postMoveScriptName
                    Status = "Planned"
                })
                continue
            }
            Write-Host "`n  Running post-move script '$($postMoveScriptName)' ..." -ForegroundColor $CommandInfo
            $postMoveOutputLines = [System.Collections.Generic.List[string]]::new()
            & $psExecutable -NoProfile -ExecutionPolicy Bypass -File $postMoveScript 2>&1 | ForEach-Object {
                $postMoveOutputLine = "$_"
                $postMoveOutputLines.Add($postMoveOutputLine)
                Write-Host "    | $($postMoveOutputLine)"
            }
            $postMoveExitCode = $LASTEXITCODE
            $postMoveLogPath = "$($AlyaLogs)\scripts\azure\Move-Subscription-$($AlyaTimeString)-PostMove-$($postMoveScriptName).log"
            $postMoveOutputLines | Out-File -FilePath $postMoveLogPath -Encoding UTF8
            if ($postMoveExitCode -ne 0)
            {
                $postMoveMessage = "Post-move script '$($postMoveScriptName)' failed with exit code $($postMoveExitCode) - output log: $($postMoveLogPath)"
                $report.Errors.Add($postMoveMessage)
                Write-Host "  ERROR: $($postMoveMessage)" -ForegroundColor Red
                $postMoveTailCount = [Math]::Min(40, $postMoveOutputLines.Count)
                if ($postMoveTailCount -gt 0)
                {
                    Write-Host "  Last $($postMoveTailCount) output line(s) of '$($postMoveScriptName)':" -ForegroundColor Red
                    foreach ($postMoveTailLine in ($postMoveOutputLines | Select-Object -Last $postMoveTailCount))
                    {
                        Write-Host "    | $($postMoveTailLine)" -ForegroundColor Red
                    }
                }
                $report.PostMoveScripts.Add([PSCustomObject]@{
                    Script   = $postMoveScriptName
                    Status   = "Failed"
                    ExitCode = $postMoveExitCode
                    LogFile  = $postMoveLogPath
                })
            }
            else
            {
                Write-Host "  Post-move script '$($postMoveScriptName)' completed" -ForegroundColor Green
                $report.PostMoveScripts.Add([PSCustomObject]@{
                    Script   = $postMoveScriptName
                    Status   = "Executed"
                    ExitCode = $postMoveExitCode
                    LogFile  = $postMoveLogPath
                })
            }
        }
    }

    # DCR associations are not handled by the post-move scripts
    Write-Warning "DCR associations (data collection rule associations on the servers) are NOT renewed by the post-move scripts - please re-create them manually to point to the new data collection rule IDs."
}

# =============================================================
# Step 6: Old subscription reference scan (only in Move mode, read-only)
# =============================================================

if ($Mode -eq "Move")
{
    Write-Host "`n=====================================================" -ForegroundColor $CommandInfo
    Write-Host "Step 6: Old subscription reference scan" -ForegroundColor $CommandInfo
    Write-Host "=====================================================" -ForegroundColor $CommandInfo

    if ($DryRun)
    {
        Write-Host "  DRY RUN: would scan SubNew for references to the old subscription '$($oldSub.Id)' / '$($oldSub.Name)' (Resource Graph query, web/function app settings, automation runbook contents) - read-only, no changes" -ForegroundColor Cyan
    }
    else
    {
        Write-Host "  Scanning SubNew for references to the old subscription '$($oldSub.Id)' / '$($oldSub.Name)' - read-only, no changes will be made" -ForegroundColor $CommandInfo
        Set-AzContext -SubscriptionId $newSub.Id | Out-Null

        # Resource Graph query over all resources of SubNew
        Write-Host "  Searching all resources via Azure Resource Graph ..." -ForegroundColor $CommandInfo
        $graphQuery = "Resources | where tostring(properties) contains '$($oldSub.Id)' or tostring(identity) contains '$($oldSub.Id)' or tostring(tags) contains '$($oldSub.Id)' | project name, type, resourceGroup, id"
        try
        {
            # Search-AzGraph returns a response wrapper object - the data rows are in its Data property
            $graphResponse = Search-AzGraph -Query $graphQuery -Subscription $newSub.Id -First 1000
            $graphResults = @($graphResponse.Data)
            if ($graphResults.Count -ge 1000)
            {
                Write-Host "    WARNING: the Resource Graph result was truncated at 1000 row(s)" -ForegroundColor Yellow
            }
            Write-Host "    Resource Graph: $($graphResults.Count) resource(s) found" -ForegroundColor $CommandInfo
            foreach ($graphHit in $graphResults)
            {
                $null = $report.ReferenceFindings.Add([PSCustomObject]@{
                    Source   = "ResourceGraph"
                    Resource = "$($graphHit.name) ($($graphHit.type))"
                    Property = "properties/identity/tags"
                    Match    = $oldSub.Id
                    Detail   = "$($graphHit.id)"
                })
                Write-Host "    FIND: [ResourceGraph] '$($graphHit.name)' ($($graphHit.type)) in resource group '$($graphHit.resourceGroup)': $($graphHit.id)" -ForegroundColor Yellow
            }
        }
        catch
        {
            $graphScanMessage = "Resource Graph scan failed: $($_.Exception.Message)"
            $report.Errors.Add($graphScanMessage)
            Write-Host "    ERROR: $($graphScanMessage)" -ForegroundColor Red
        }

        # Web and function app settings
        Write-Host "  Searching web/function app settings ..." -ForegroundColor $CommandInfo
        try
        {
            $webApps = @(Get-AzWebApp)
            Write-Host "    Found $($webApps.Count) web/function app(s) in SubNew" -ForegroundColor $CommandInfo
            foreach ($webApp in $webApps)
            {
                $site = Get-AzWebApp -ResourceGroupName $webApp.ResourceGroup -Name $webApp.Name
                if ($null -eq $site.SiteConfig)
                {
                    continue
                }
                $appSettings = @($site.SiteConfig.AppSettings)
                foreach ($appSetting in $appSettings)
                {
                    $settingValue = "$($appSetting.Value)"
                    $matchPattern = $null
                    if ($settingValue.IndexOf($oldSub.Id, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
                    {
                        $matchPattern = $oldSub.Id
                    }
                    elseif ($settingValue.IndexOf($oldSub.Name, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
                    {
                        $matchPattern = $oldSub.Name
                    }
                    if ($null -eq $matchPattern)
                    {
                        continue
                    }
                    $settingSnippet = Get-ReferenceMatchSnippet -Text $settingValue -Pattern $matchPattern
                    $null = $report.ReferenceFindings.Add([PSCustomObject]@{
                        Source   = "AppSetting"
                        Resource = "$($site.Name) ($($site.Kind))"
                        Property = "SiteConfig.AppSettings['$($appSetting.Name)']"
                        Match    = $matchPattern
                        Detail   = $settingSnippet
                    })
                    Write-Host "    FIND: [AppSetting] '$($site.Name)' ($($site.Kind)), setting '$($appSetting.Name)': $($settingSnippet)" -ForegroundColor Yellow
                }
            }
        }
        catch
        {
            $webAppScanMessage = "Web/function app scan failed: $($_.Exception.Message)"
            $report.Errors.Add($webAppScanMessage)
            Write-Host "    ERROR: $($webAppScanMessage)" -ForegroundColor Red
        }

        # Automation runbook contents
        Write-Host "  Searching automation runbook contents ..." -ForegroundColor $CommandInfo
        try
        {
            $automationAccounts = @(Get-AzAutomationAccount)
            Write-Host "    Found $($automationAccounts.Count) automation account(s) in SubNew" -ForegroundColor $CommandInfo
            foreach ($automationAccount in $automationAccounts)
            {
                $runbooks = @(Get-AzAutomationRunbook -ResourceGroupName $automationAccount.ResourceGroupName -AutomationAccountName $automationAccount.AutomationAccountName)
                foreach ($runbook in $runbooks)
                {
                    try
                    {
                        $runbookContentResponse = Invoke-AzRestMethod -Method Get -Path "$($runbook.Id)/content?api-version=2019-06-01"
                        $runbookContent = "$($runbookContentResponse.Content)"
                    }
                    catch
                    {
                        Write-Host "    WARNING: unable to read the content of runbook '$($runbook.Name)': $($_.Exception.Message)" -ForegroundColor Yellow
                        continue
                    }
                    $matchedLines = [System.Collections.Generic.List[int]]::new()
                    $contentLines = @($runbookContent -split "`n")
                    for ($lineIndex = 0; $lineIndex -lt $contentLines.Count; $lineIndex++)
                    {
                        if ($contentLines[$lineIndex].IndexOf($oldSub.Id, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -Or $contentLines[$lineIndex].IndexOf($oldSub.Name, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
                        {
                            $matchedLines.Add($lineIndex + 1)
                        }
                    }
                    if ($matchedLines.Count -eq 0)
                    {
                        continue
                    }
                    $runbookDetail = "Matched line(s): $($matchedLines -join ", ")"
                    $null = $report.ReferenceFindings.Add([PSCustomObject]@{
                        Source   = "RunbookContent"
                        Resource = "$($automationAccount.AutomationAccountName)/$($runbook.Name)"
                        Property = "Runbook content"
                        Match    = "$($oldSub.Id) / $($oldSub.Name)"
                        Detail   = $runbookDetail
                    })
                    Write-Host "    FIND: [RunbookContent] '$($automationAccount.AutomationAccountName)/$($runbook.Name)': $($runbookDetail)" -ForegroundColor Yellow
                }
            }
        }
        catch
        {
            $automationScanMessage = "Automation runbook scan failed: $($_.Exception.Message)"
            $report.Errors.Add($automationScanMessage)
            Write-Host "    ERROR: $($automationScanMessage)" -ForegroundColor Red
        }

        # Scan summary and export
        Write-Host "  Scan completed: $($report.ReferenceFindings.Count) reference finding(s)" -ForegroundColor $CommandInfo
        if ($report.ReferenceFindings.Count -gt 0)
        {
            Write-Warning "Old subscription references were found - please review and fix them manually. This script does NOT change anything."
        }
        $referenceScanPath = "$($AlyaLogs)\scripts\azure\Move-Subscription-$($AlyaTimeString)-ReferenceScan.json"
        $referenceScanExport = [PSCustomObject]@{
            Timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
            SubOld    = "$($oldSub.Name) ($($oldSub.Id))"
            SubNew    = "$($newSub.Name) ($($newSub.Id))"
            Findings  = $report.ReferenceFindings
        }
        $referenceScanExport | ConvertTo-Json -Depth 10 | Out-File -FilePath $referenceScanPath -Encoding UTF8
        Write-Host "  Reference scan exported to $($referenceScanPath)" -ForegroundColor $CommandInfo
        Set-AzContext -SubscriptionId $oldSub.Id | Out-Null
    }
}

# Final warnings (only after a real move)
if ($Mode -eq "Move" -And -Not $DryRun)
{
    Write-Warning "Please deactivate now the subscription $($SubOld)."
    Write-Warning "Wait 30 days and then delete it."
}

# =============================================================
# Summary
# =============================================================

Write-Host "`n=====================================================" -ForegroundColor $CommandInfo
Write-Host "Summary" -ForegroundColor $CommandInfo
Write-Host "=====================================================" -ForegroundColor $CommandInfo

$modeText = "REAL $($Mode.ToUpper())"
if ($DryRun)
{
    $modeText = "DRY RUN $($Mode.ToUpper())"
}
$copiedCount = @($report.SubscriptionRoleAssignments | Where-Object { $_.Status -in @("Copied", "Planned", "Exists") }).Count
$movedCount = @($report.ResourceGroups | Where-Object { $_.Moved }).Count
$emptyCount = @($report.ResourceGroups | Where-Object { $_.Status -in @("EmptyNothingToMove", "PreparedEmpty") }).Count
$postMoveExecutedCount = @($report.PostMoveScripts | Where-Object { $_.Status -eq "Executed" }).Count
$postMovePlannedCount = @($report.PostMoveScripts | Where-Object { $_.Status -eq "Planned" }).Count
$postMoveFailedCount = @($report.PostMoveScripts | Where-Object { $_.Status -in @("Failed", "Missing") }).Count
$preparedCount = @($report.ResourceGroups | Where-Object { $_.Status -in @("Prepared", "PreparedWithErrors") }).Count
$targetRgsCreatedCount = @($report.ResourceGroups | Where-Object { $_.TargetRgCreated }).Count
$providersRegisteredCount = $report.ProvidersRegistered.Count
$providersFailedCount = $report.ProvidersFailed.Count
$failedCount = @($report.ResourceGroups | Where-Object { $_.Status -in @("Failed", "ValidationFailed", "MoveUnconfirmed", "MovedWithErrors", "PreparedWithErrors", "EmptyTargetMissing") }).Count
Write-Host "  Mode: $($modeText)" -ForegroundColor $CommandInfo
Write-Host "  Subscription role assignments copied/planned: $($copiedCount)" -ForegroundColor $CommandInfo
Write-Host "  Resource groups processed: $($report.ResourceGroups.Count)" -ForegroundColor $CommandInfo
Write-Host "  Target resource groups created: $($targetRgsCreatedCount)" -ForegroundColor $CommandInfo
Write-Host "  Resource providers registered: $($providersRegisteredCount)" -ForegroundColor $CommandInfo
if ($providersFailedCount -gt 0)
{
    Write-Host "  Resource providers failed to register: $($providersFailedCount)" -ForegroundColor Yellow
}
Write-Host "  Resource groups prepared: $($preparedCount)" -ForegroundColor $CommandInfo
Write-Host "  Resource groups moved: $($movedCount)" -ForegroundColor $CommandInfo
Write-Host "  Empty resource groups (nothing to move): $($emptyCount)" -ForegroundColor $CommandInfo
if ($Mode -eq "Move" -And -Not $DryRun)
{
    Write-Host "  Old subscription reference findings: $($report.ReferenceFindings.Count)" -ForegroundColor $CommandInfo
}
Write-Host "  Post-move scripts executed: $($postMoveExecutedCount), planned: $($postMovePlannedCount), failed/missing: $($postMoveFailedCount)" -ForegroundColor $CommandInfo
Write-Host "  Resource groups with errors: $($failedCount)" -ForegroundColor $CommandInfo
Write-Host "  Total errors: $($report.Errors.Count)" -ForegroundColor $CommandInfo
foreach ($errorLine in $report.Errors)
{
    Write-Host "  ERROR: $($errorLine)" -ForegroundColor Red
}
Write-Host "  Inventory file: $($inventoryPath)" -ForegroundColor $CommandInfo
if (-Not [string]::IsNullOrEmpty($referenceScanPath))
{
    Write-Host "  Reference scan file: $($referenceScanPath)" -ForegroundColor $CommandInfo
}

if ($PassThru)
{
    $report
}

# Stopping Transcript
Stop-Transcript

# SIG # Begin signature block
# MII2OwYJKoZIhvcNAQcCoII2LDCCNigCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCqDyogS0ABBQNG
# UejE5KLwSIb6RGeXGrG8aRcDkqHIF6CCFIswggWiMIIEiqADAgECAhB4AxhCRXCK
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
# KwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIJJiRAmA
# WPmsMvb6EJu36kUQAl346SJLTTYw1VrzC3nfMA0GCSqGSIb3DQEBAQUABIICAI4c
# RJvfebjHGYsmSSW429CV2RBNbu2qf7n4NNwXKYK2Tp3RnZ/cfXdx6mrocL+i9Gk7
# nHRTzzWy9Zd61517Vp/QMes39mrteYQmG9Qt8sSLSvhtrhBXhE5zy/e9R8Ebin/w
# wFJMCBO+J8Y42WRN91dU+OYKVt0vXXPEFT+7HJwmQz8u3cDsu6O5+F7irQEG+2Ii
# Z8PLHbXMZCFXVFuNOhJG4ZY2H/47NfPKOnfWcOM7XX209XUtNLTDarjwNEG2KcMx
# 6N5xdzEegKaAzgsnkY04EYqb2K1yIjpU7LMmskREuAnqv6gSzebS0KSGq17n5Qee
# C2eeZkAZPKB0f12RjIElankfnikQbRPdzMyvQLT0XMP4AZ/KvFURp00G3Mn4G5Go
# TjhfWF/X/I3mIy0WOMmNelTh2vboHsYcj8/RCho2fs1OMLpM8QXbAIsAh6s0Cp6+
# yJjCAUKIob46WupwADyTeznbgoEH8QON8mNIBgx1jwH5VV+5jgS5oBKN4mV07BHS
# Dli5oWDvkeMdODUk/aUEqs64G171lFQlwFTDrFttYUnBYvTbd/6XHRxrJqA9gi2s
# ZS+UFILiuHxLFitzTsH5ORcRwnV/F/rRiIE3zV8W5cyttCvDg7xJmTbxuU/LJNXo
# dIpDS2p7xgnX8BUp9UlI+aFhmhs6+TkBaHOGeUC/oYId7TCCHekGCisGAQQBgjcD
# AwExgh3ZMIId1QYJKoZIhvcNAQcCoIIdxjCCHcICAQMxDTALBglghkgBZQMEAgIw
# geQGCyqGSIb3DQEJEAEEoIHUBIHRMIHOAgEBBgsrBgEEAaAyAgMCAjAxMA0GCWCG
# SAFlAwQCAQUABCAet6mHIALWrHflt2KzvMZlkUPGnsceS5n3vOmJw6btzwIUV3Ma
# XMDjOZyXfea64bvM5ipbE0sYDzIwMjYxMTIzMTc0NzI2WjADAgEBoF2kWzBZMQsw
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
# BDEyBDCL1vPqOuVDPHF+4mRUBl46ki5s6Xu8cep+HgcaoK7+/akFSyGJsagTJHuy
# U+bBvOwwgbQGCyqGSIb3DQEJEAIvMYGkMIGhMIGeMIGbBCCghDHv7c8v8oswvL+j
# UVXYRDXjMG40Mj0WjWCq88NCFDB3MGKkYDBeMQswCQYDVQQGEwJCRTEZMBcGA1UE
# ChMQR2xvYmFsU2lnbiBudi1zYTE0MDIGA1UEAxMrR2xvYmFsU2lnbiBPZmZsaW5l
# IFI0NSBUaW1lc3RhbXBpbmcgQ0EgMjAyNQIRAIbdZlhVqkp1Nz9GwRvGNnowDQYJ
# KoZIhvcNAQEMBQAEggGAZExe+B457/AYud0FQ9HdUT3gnjEudXAT3sbwZ4jG+JeK
# mR99TQSqIMampS4PaVexkGCf2Fk4zmnBSmmjGTer+wESxLOGVL6RgnClC6/mLyHC
# LjvoyOhmHBMpwlrgNHKOj8k+7Pm5u62cY7oIUhkUM/OS1hWc53ljcju6rY490XsW
# UrWIAZdWUtTktKn4778/sgNZG0S0sOr+rKnAIsz4M3DACuKqHS6fM9AH9GaJesfF
# V1OglMwqz7A72JDqqTVyEpV+7x/7NJBZqMHV90QwgtKe2AfiudExwXdK0KqiiiFR
# /VV4gDlrICi/RyQMu7zF3uKBzngWCRpt4UZbMHS42rmJvfKEjx+6JrTxir/67BpU
# 2xHCD36lCLkyZ4B2zouUGi5Yxmwx75IuBWKH74NMNom2jaeB7VnZQhMw74SE4YYN
# rMUvnZDNxz4PH/CLu+9sgqQtbTVw/neAfsNcR4FtQWfA8OnFYJyI2jvMiyjad2y7
# CWeft0YTakCOahAEeUcc
# SIG # End signature block
