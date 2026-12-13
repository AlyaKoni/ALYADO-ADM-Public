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
    27.02.2020 Konrad Brunner       Initial Version
    30.06.2022 Konrad Brunner       Change from REST to AzureAdPreview
    24.04.2023 Konrad Brunner       Switched to Graph, removed MSOL
    27.04.2023 Konrad Brunner       Calling script to disable security defaults
    23.07.2023 Konrad Brunner       Power BI Administrator sometimes not there
    13.09.2023 Konrad Brunner       Handling OnPrem groups
    08.11.2023 Konrad Brunner       Key Authentication
    05.03.2024 Konrad Brunner       Excluding Intune Apps
    26.08.2025 Konrad Brunner       Get-MgBetaIdentityConditionalAccessPolicy fix
    28.01.2026 Konrad Brunner       Added new policies and other stuff
    06.02.2026 Konrad Brunner       Added powershell documentation
    09.12.2026 Konrad Brunner       Added device code flow block policy, fixed legacy auth block grant controls
    09.12.2026 Konrad Brunner       Ensure group definitions and auto-create missing groups

#>

<#
.SYNOPSIS
Configures and manages Azure AD Conditional Access Policies using Microsoft Graph PowerShell modules.

.DESCRIPTION
The Set-ConditionalAccessPolicies.ps1 script automates the configuration, creation, and update of Azure AD Conditional Access Policies in a tenant according to the Alya Consulting base configuration standards. It connects to Microsoft Graph, retrieves existing conditional access policies, and applies rules for MFA enforcement, device compliance, session control, and authentication strength, plus blocking of legacy authentication and device code flow. The device code flow block policy is always created in report-only mode. The script also handles inclusion and exclusion of specific user groups, roles, and applications. It supports report-only mode and can optionally update existing policies. Additionally, it checks for required modules, disables Microsoft-managed policies, and ensures security defaults are turned off. Missing group definitions (NoMfaDefaults, MfaDisabled, LegacyAuth, DeviceCode) are automatically added to data\ConfigureEnv.ps1, and missing security groups are created without members.

.PARAMETER ReportOnly
Specifies whether the policies should be created in report-only mode. If set to $true, policies are enabled for reporting but not enforced. Default is $true.

.PARAMETER UpdateExistingPolicies
Specifies whether existing conditional access policies should be updated. If set to $true, any existing policies will be updated with the current configuration. Default is $false.

.INPUTS
None. The script does not accept pipeline input.

.OUTPUTS
None. The script writes progress and status information to the console and generates a log file.

.EXAMPLE
PS> .\Set-ConditionalAccessPolicies.ps1 -ReportOnly $false -UpdateExistingPolicies $true

.NOTES
Copyright          : (c) Alya Consulting, 2019-2026
Author             : Konrad Brunner
License            : GNU General Public License v3.0 or later (https://www.gnu.org/licenses/gpl-3.0.txt)
Base Configuration : https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration.
#>

[CmdletBinding()]
Param(
    [bool]$ReportOnly = $true,
    [bool]$UpdateExistingPolicies = $false
)

# Reading configuration
. $PSScriptRoot\..\..\01_ConfigureEnv.ps1

# Starting Transcript
Start-Transcript -Path "$($AlyaLogs)\scripts\security\Set-ConditionalAccessPolicies-$($AlyaTimeString).log" | Out-Null

# Checking license for Entra ID P1
if ($HasEntraIdP1Enabled -ne $true)
{
    Write-Warning "Entra ID P1 license is not enabled. Conditional Access policies require Entra ID P1." -ForegroundColor $CommandError
    exit
}

# Checking modules
Write-Host "Checking modules" -ForegroundColor $CommandInfo
Install-ModuleIfNotInstalled "Microsoft.Graph.Authentication"
Install-ModuleIfNotInstalled "Microsoft.Graph.Beta.Users"
Install-ModuleIfNotInstalled "Microsoft.Graph.Beta.Groups"
Install-ModuleIfNotInstalled "Microsoft.Graph.Beta.Identity.DirectoryManagement"
Install-ModuleIfNotInstalled "Microsoft.Graph.Beta.Identity.SignIns"
Install-ModuleIfNotInstalled "Microsoft.Graph.Beta.Identity.Governance"
Install-ModuleIfNotInstalled "Microsoft.Graph.Beta.Applications"

# Get-MgBetaIdentityConditionalAccessPolicy fix
# This cmdlet is sometimes there and sometimes not. If not, we use Get-MgIdentityConditionalAccessPolicy
$GetMgCAP = "Get-MgBetaIdentityConditionalAccessPolicy"
$NewMgCAP = "New-MgBetaIdentityConditionalAccessPolicy"
$UpdMgCAP = "Update-MgBetaIdentityConditionalAccessPolicy"
$cmd = Get-Command -Name $GetMgCAP -ErrorAction SilentlyContinue
if (-Not $cmd)
{
    Install-ModuleIfNotInstalled "Microsoft.Graph.Identity.SignIns"
    $GetMgCAP = "Get-MgIdentityConditionalAccessPolicy"
    $NewMgCAP = "New-MgIdentityConditionalAccessPolicy"
    $UpdMgCAP = "Update-MgIdentityConditionalAccessPolicy"
}

# Logins
LoginTo-MgGraph -Scopes @("Directory.ReadWrite.All","Policy.ReadWrite.ConditionalAccess","Policy.Read.All","Application.Read.All")

# =============================================================
# Azure stuff
# =============================================================

Write-Host "`n`n=====================================================" -ForegroundColor $CommandInfo
Write-Host "Tenant | Set-ConditionalAccessPolicies | Graph" -ForegroundColor $CommandInfo
Write-Host "=====================================================`n" -ForegroundColor $CommandInfo

# Ensuring group definitions in ConfigureEnv.ps1
Write-Host "Ensuring group definitions in ConfigureEnv.ps1" -ForegroundColor $CommandInfo
$configureEnvPath = ConvertTo-PlatformPath "$AlyaData\ConfigureEnv.ps1"
$groupDefs = @(
    @{ Variable = "AlyaNoMfaDefaultsGroupName"; Definition = '$AlyaNoMfaDefaultsGroupName = "$($AlyaCompanyNameShortM365)SG-ADM-NOMFADEFAULTS"'; Value = "$($AlyaCompanyNameShortM365)SG-ADM-NOMFADEFAULTS" },
    @{ Variable = "AlyaMfaDisabledGroupName"; Definition = '$AlyaMfaDisabledGroupName = "$($AlyaCompanyNameShortM365)SG-ADM-MFADISABLED"'; Value = "$($AlyaCompanyNameShortM365)SG-ADM-MFADISABLED" },
    @{ Variable = "AlyaLegacyAuthEnabledGroupName"; Definition = '$AlyaLegacyAuthEnabledGroupName = "$($AlyaCompanyNameShortM365)SG-ADM-LEGACYAUTHENABLED"'; Value = "$($AlyaCompanyNameShortM365)SG-ADM-LEGACYAUTHENABLED" },
    @{ Variable = "AlyaDeviceCodeAuthEnabledGroupName"; Definition = '$AlyaDeviceCodeAuthEnabledGroupName = "$($AlyaCompanyNameShortM365)SG-ADM-DEVICEAUTHENABLED"'; Value = "$($AlyaCompanyNameShortM365)SG-ADM-DEVICEAUTHENABLED" }
)
$missingDefs = @()
foreach ($def in $groupDefs)
{
    $currentValue = Get-Variable -Name $def.Variable -ValueOnly -ErrorAction SilentlyContinue
    if ($null -eq $currentValue -or $currentValue -eq "" -or $currentValue -eq "PleaseSpecify")
    {
        $missingDefs += $def
    }
}
if ($missingDefs.Count -gt 0)
{
    if (-Not (Test-Path $configureEnvPath))
    {
        throw "ConfigureEnv.ps1 not found at '$configureEnvPath'. Cannot ensure group definitions!"
    }
    $envContent = [System.IO.File]::ReadAllText($configureEnvPath)
    $envNewline = "`n"
    if ($envContent.Contains("`r`n")) { $envNewline = "`r`n" }
    $toInsert = @()
    foreach ($def in $missingDefs)
    {
        $pattern = '(?m)^\s*\$' + $def.Variable + '\s*=[^\r\n]*'
        $existing = [regex]::Match($envContent, $pattern)
        if ($existing.Success)
        {
            if ($existing.Value -match "PleaseSpecify" -or $existing.Value -match '=\s*(""|'''')\s*(#.*)?$')
            {
                $envContent = $envContent.Remove($existing.Index, $existing.Length).Insert($existing.Index, $def.Definition)
                Set-Variable -Name $def.Variable -Value $def.Value -Scope Script
                Write-Host "Ensured group definition $($def.Variable) = $($def.Value)" -ForegroundColor $CommandInfo
            }
            else
            {
                $fileValue = $existing.Value.Substring($existing.Value.IndexOf("=") + 1).Trim()
                $fileValue = ($fileValue -replace "#.*$", "").Trim()
                $fileValue = $fileValue.Trim('"').Trim("'")
                $fileValue = $ExecutionContext.InvokeCommand.ExpandString($fileValue)
                Set-Variable -Name $def.Variable -Value $fileValue -Scope Script
                Write-Host "Adopted group definition $($def.Variable) = $fileValue from ConfigureEnv.ps1" -ForegroundColor $CommandInfo
            }
        }
        else
        {
            $toInsert += $def.Definition
            Set-Variable -Name $def.Variable -Value $def.Value -Scope Script
            Write-Host "Ensured group definition $($def.Variable) = $($def.Value)" -ForegroundColor $CommandInfo
        }
    }
    if ($toInsert.Count -gt 0)
    {
        $insertText = $envNewline + ($toInsert -join $envNewline)
        $anchor = [regex]::Match($envContent, '(?m)^\s*\$AlyaKeyAuthEnabledGroupName\s*=[^\r\n]*')
        if ($anchor.Success)
        {
            $envContent = $envContent.Insert($anchor.Index + $anchor.Length, $insertText)
        }
        else
        {
            $section = [regex]::Match($envContent, '(?m)^<#\s*GROUP SETTINGS\s*#>')
            if (-Not $section.Success)
            {
                throw "Neither `$AlyaKeyAuthEnabledGroupName nor '<# GROUP SETTINGS #>' found in '$configureEnvPath'. Cannot ensure group definitions!"
            }
            $afterSection = $envContent.Substring($section.Index + $section.Length)
            $nextHeader = [regex]::Match($afterSection, '(?m)^<#[^\r\n]*#>')
            if ($nextHeader.Success)
            {
                $sectionBody = $afterSection.Substring(0, $nextHeader.Index)
                $insertPos = $section.Index + $section.Length + $sectionBody.TrimEnd().Length
                $envContent = $envContent.Insert($insertPos, $insertText)
            }
            else
            {
                $envContent = $envContent.TrimEnd() + $insertText + $envNewline
            }
        }
    }
    $bytes = [System.IO.File]::ReadAllBytes($configureEnvPath)
    $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
    [System.IO.File]::WriteAllText($configureEnvPath, $envContent, [System.Text.UTF8Encoding]::new($hasBom))
    Write-Host "Updated $configureEnvPath" -ForegroundColor $CommandInfo
}

# Checking intune apps
Write-Host "Checking intune apps" -ForegroundColor $CommandInfo
$IntuneApp = Get-MgBetaServicePrincipal -Filter "DisplayName eq 'Microsoft Intune'"
if (-Not $IntuneApp) { $IntuneApp = Get-MgBetaServicePrincipal -Filter "DisplayName eq 'Microsoft.Intune'" }
$EnrollmentApp = Get-MgBetaServicePrincipal -Filter "DisplayName eq 'Microsoft Intune Enrollment'"
$ExcludeApps = @($IntuneApp.AppId)
if ($EnrollmentApp) { $ExcludeApps += $EnrollmentApp.AppId }

# Checking no mfa group
Write-Host "Checking MFA exclude group" -ForegroundColor $CommandInfo
$GrpRslt = Get-MgBetaGroup -Filter "DisplayName eq '$($AlyaMfaDisabledGroupName)'"
if (-Not $GrpRslt)
{
    Write-Warning "Group '$AlyaMfaDisabledGroupName' not found. Creating it now."
    $GrpRslt = New-MgBetaGroup -Description "MFA is disabled for members in this group" -DisplayName $AlyaMfaDisabledGroupName -GroupTypes @() -MailNickname $AlyaMfaDisabledGroupName -MailEnabled:$false -SecurityEnabled:$true
    if (-Not $GrpRslt)
    {
        throw "Group '$AlyaMfaDisabledGroupName' could not be created!"
    }
}
$ExcludeGroupIdNoMfaCloud = $GrpRslt.Id

# Checking no mfa defaults group
Write-Host "Checking MFA defaults exclude group" -ForegroundColor $CommandInfo
$GrpRslt = Get-MgBetaGroup -Filter "DisplayName eq '$($AlyaNoMfaDefaultsGroupName)'"
if (-Not $GrpRslt)
{
    Write-Warning "Group '$AlyaNoMfaDefaultsGroupName' not found. Creating it now."
    $GrpRslt = New-MgBetaGroup -Description "MFA defaults are disabled for members in this group" -DisplayName $AlyaNoMfaDefaultsGroupName -GroupTypes @() -MailNickname $AlyaNoMfaDefaultsGroupName -MailEnabled:$false -SecurityEnabled:$true
    if (-Not $GrpRslt)
    {
        throw "Group '$AlyaNoMfaDefaultsGroupName' could not be created!"
    }
}

$ExcludeGroupIdNoMfaOnPrem = $null
if ($AlyaMfaDisabledGroupNameOnPrem -and $AlyaMfaDisabledGroupNameOnPrem -ne "PleaseSpecify")
{
    $GrpRslt = Get-MgBetaGroup -Filter "DisplayName eq '$($AlyaMfaDisabledGroupNameOnPrem)'"
    if (-Not $GrpRslt)
    {
        Write-Host "No MFA group '$AlyaMfaDisabledGroupNameOnPrem' not found" -ForegroundColor $CommandError
        exit 2
    }
    $ExcludeGroupIdNoMfaOnPrem = $GrpRslt.Id
}

$GroupIdMfa = $null
if ($AlyaMfaEnabledGroupName -and $AlyaMfaEnabledGroupName -ne "PleaseSpecify")
{
    $GrpRslt = Get-MgBetaGroup -Filter "DisplayName eq '$($AlyaMfaEnabledGroupName)'"
    if (-Not $GrpRslt)
    {
        Write-Host "No MFA group '$AlyaMfaEnabledGroupName' not found" -ForegroundColor $CommandError
        exit 2
    }
    $GroupIdMfa = $GrpRslt.Id
}

$GroupIdMfaOnPrem = $null
if ($AlyaMfaEnabledGroupNameOnPrem -and $AlyaMfaEnabledGroupNameOnPrem -ne "PleaseSpecify")
{
    $GrpRslt = Get-MgBetaGroup -Filter "DisplayName eq '$($AlyaMfaEnabledGroupNameOnPrem)'"
    if (-Not $GrpRslt)
    {
        Write-Host "No MFA group '$AlyaMfaEnabledGroupNameOnPrem' not found" -ForegroundColor $CommandError
        exit 2
    }
    $GroupIdMfaOnPrem = $GrpRslt.Id
}

# Getting role assignments
Write-Host "Getting role assignments" -ForegroundColor $CommandInfo
$roleDefs = @(
    "Application Administrator",
    "Application Developer",
    "Attack Payload Author",
    "Attack Simulation Administrator",
    "Authentication Administrator",
    "Authentication Extensibility Administrator",
    "Authentication Policy Administrator",
    "Azure AD Joined Device Local Administrator",
    "Azure DevOps Administrator",
    "Azure Information Protection Administrator",
    "Billing Administrator",
    "Cloud Application Administrator",
    "Cloud Device Administrator",
    "Compliance Administrator",
    "Conditional Access Administrator",
    "Domain Name Administrator",
    "Dynamics 365 Administrator",
    "Edge Administrator",
    "Entra Backup Administrator",
    "Exchange Administrator",
    "Exchange Recipient Administrator",
    "Fabric Administrator",
    "Global Administrator",
    "Global Secure Access Administrator",
    "Groups Administrator",
    "Helpdesk Administrator",
    "Hybrid Identity Administrator",
    "Identity Governance Administrator",
    "Intune Administrator",
    "Kaizala Administrator",
    "License Administrator",
    "Microsoft 365 Backup Administrator",
    "Microsoft Graph Data Connect Administrator",
    "Office Apps Administrator",
    "Password Administrator",
    "Power Platform Administrator",
    "Printer Administrator",
    "Privileged Authentication Administrator",
    "Privileged Role Administrator",
    "Search Administrator",
    "Security Administrator",
    "Security Operator",
    "Service Support Administrator",
    "SharePoint Administrator",
    "SharePoint Advanced Management Administrator",
    "Skype for Business Administrator",
    "Teams Administrator",
    "User Administrator",
    "Windows 365 Administrator"
)
$IncludeRoleIds = @()
$ExcludeRoleIds = @()
$allRoles = Get-MgBetaRoleManagementDirectoryRoleDefinition -All
foreach($roleName in $roleDefs)
{
    $role = $allRoles | Where-Object { $_.Displayname -eq $roleName }
    if (-Not $role)
    {
        Write-Warning "Role $roleName not found!"
    }
    else {
        $IncludeRoleIds += $role.Id
    }
}
$ExcludeRoleIds = $IncludeRoleIds
$syncrole = $allRoles | Where-Object { $_.Displayname -eq "Directory Synchronization Accounts" }
$ExcludeRoleIds += $syncrole.Id

# Getting actual access policies
Write-Host "Getting actual access policies" -ForegroundColor $CommandInfo
$ActPolicies = & $GetMgCAP -All

# Specifying processing state
$procState = "Enabled"
if ($ReportOnly) { $procState = "EnabledForReportingButNotEnforced" }

# Checking groups to exclude
Write-Host "Checking groups to exclude" -ForegroundColor $CommandInfo
$ExcludeGroupIds = @()
foreach($groupName in $AlyaMfaDisabledForGroups)
{
    if ($groupName -eq "PleaseSpecify") { continue }
    $GrpRslt = Get-MgBetaGroup -Filter "DisplayName eq '$($groupName)'"
    if (-Not $GrpRslt)
    {
        throw "Group $groupName not found!"
    }
    $ExcludeGroupIds += $GrpRslt.Id
}
$ExcludeGroupIds += $ExcludeGroupIdNoMfaCloud
if ($null -ne $ExcludeGroupIdNoMfaOnPrem) { $ExcludeGroupIds += $ExcludeGroupIdNoMfaOnPrem }

# Checking key group to exclude
Write-Host "Checking key group to exclude" -ForegroundColor $CommandInfo
$IncludeKeyGroupIds = @()
if ($null -ne $AlyaKeyAuthEnabledGroupName -and $AlyaKeyAuthEnabledGroupName -ne "PleaseSpecify")
{
    $GrpRslt = Get-MgBetaGroup -Filter "DisplayName eq '$($AlyaKeyAuthEnabledGroupName)'"
    if (-Not $GrpRslt)
    {
        throw "Group $AlyaKeyAuthEnabledGroupName not found!"
    }
    $ExcludeGroupIds += $GrpRslt.Id
    $IncludeKeyGroupIds += $GrpRslt.Id
}

# Checking groups to exclude
Write-Host "Checking groups to exclude" -ForegroundColor $CommandInfo
$ExcludeLegAuthGroupId = @()
$GrpRslt = Get-MgBetaGroup -Filter "DisplayName eq '$($AlyaLegacyAuthEnabledGroupName)'"
if (-Not $GrpRslt)
{
    Write-Warning "Group '$AlyaLegacyAuthEnabledGroupName' not found. Creating it now."
    $GrpRslt = New-MgBetaGroup -Description "Legacy Auth is not blocked by conditional Access for members in this group" -DisplayName $AlyaLegacyAuthEnabledGroupName -GroupTypes @() -MailNickname $AlyaLegacyAuthEnabledGroupName -MailEnabled:$false -SecurityEnabled:$true
    if (-Not $GrpRslt)
    {
        throw "Group '$AlyaLegacyAuthEnabledGroupName' could not be created!"
    }
}
$ExcludeLegAuthGroupId += $GrpRslt.Id

# Checking device code group to exclude
Write-Host "Checking device code group to exclude" -ForegroundColor $CommandInfo
$ExcludeDeviceCodeGroupId = @()
$GrpRslt = Get-MgBetaGroup -Filter "DisplayName eq '$($AlyaDeviceCodeAuthEnabledGroupName)'"
if (-Not $GrpRslt)
{
    Write-Warning "Group '$AlyaDeviceCodeAuthEnabledGroupName' not found. Creating it now."
    $GrpRslt = New-MgBetaGroup -Description "Device Auth is not blocked by conditional Access for members in this group" -DisplayName $AlyaDeviceCodeAuthEnabledGroupName -GroupTypes @() -MailNickname $AlyaDeviceCodeAuthEnabledGroupName -MailEnabled:$false -SecurityEnabled:$true
    if (-Not $GrpRslt)
    {
        throw "Group '$AlyaDeviceCodeAuthEnabledGroupName' could not be created!"
    }
}
$ExcludeDeviceCodeGroupId += $GrpRslt.Id

# Getting AuthenticationStrengthPolicy
Write-Host "Getting AuthenticationStrengthPolicy" -ForegroundColor $CommandInfo
$authenticationStrengthPolicy = Get-MgBetaPolicyAuthenticationStrengthPolicy | Where-Object { $_.DisplayName -eq "Phishing-resistant MFA or TAP" }
if (-Not $authenticationStrengthPolicy)
{
    $authenticationStrengthPolicy = Get-MgBetaPolicyAuthenticationStrengthPolicy | Where-Object { $_.DisplayName -eq "Phishing-resistant MFA" }
    if (-Not $authenticationStrengthPolicy) {
        throw "AuthenticationStrengthPolicy 'Phishing-resistant MFA or TAP' nor 'Phishing-resistant MFA' found!"
    }
    else {
        Write-Warning "Authentication strength 'Phishing-resistant MFA or TAP' not found. Using 'Phishing-resistant MFA' instead."
    }
}

# Checking specific key access policy
Write-Host "Checking specific key access policy" -ForegroundColor $CommandInfo
if ($null -ne $AlyaKeyAuthEnabledGroupName -and $AlyaKeyAuthEnabledGroupName -ne "PleaseSpecify")
{
    $conditions = @{ 
        Applications = @{
            includeApplications = "All"
            excludeApplications = $ExcludeApps
        }
        Users = @{
            includeGroups = $IncludeKeyGroupIds
        }
        Platforms = @{
            includePlatforms = @("windows", "macOS", "linux")
        }
    }
    $grantcontrols  = @{
        AuthenticationStrength = @{
            Id = $authenticationStrengthPolicy.Id
        }
        Operator = "OR"
    }
    $policyObj = $ActPolicies | Where-Object { $_.DisplayName -eq "KEY: Required for specific users" }
    if (-Not $policyObj)
    {
        Write-Warning "Conditional access policy not found. Creating the policy 'KEY: Required for specific users'"
        $policyObj = & $NewMgCAP `
            -DisplayName "KEY: Required for specific users" `
            -State $procState `
            -Conditions $conditions `
            -GrantControls $grantcontrols
    }
    else
    {
        if ($UpdateExistingPolicies)
        {
            Write-Host "Updating policy $PolicyName"
            $policyObj = & $UpdMgCAP -ConditionalAccessPolicyId $policyObj.Id `
                -DisplayName "KEY: Required for specific users" `
                -Conditions $conditions `
                -GrantControls $grantcontrols
        }
    }
}
else
{
    Write-Warning "$AlyaKeyAuthEnabledGroupName`is not set in ConfigureEnv.ps1. Skipping!"
}

# Checking all admins access policy
Write-Host "Checking all admins MFA access policy" -ForegroundColor $CommandInfo
$conditions = @{ 
    Applications = @{
        includeApplications = "All"
        excludeApplications = $ExcludeApps
    }
    Users = @{
        includeRoles = $IncludeRoleIds
        excludeGroups = $ExcludeGroupIds
    }
}
$grantcontrols  = @{
    BuiltInControls = @("mfa")
    Operator = "OR"
}
$policyObj = $ActPolicies | Where-Object { $_.DisplayName -eq "MFA: Required for all admins" }
if (-Not $policyObj)
{
    Write-Warning "Conditional access policy not found. Creating the policy 'MFA: Required for all admins'"
    $policyObj = & $NewMgCAP `
        -DisplayName "MFA: Required for all admins" `
        -State $procState `
        -Conditions $conditions `
        -GrantControls $grantcontrols
}
else
{
    if ($UpdateExistingPolicies)
    {
        Write-Host "Updating policy $PolicyName"
        $policyObj = & $UpdMgCAP -ConditionalAccessPolicyId $policyObj.Id `
            -DisplayName "MFA: Required for all admins" `
            -Conditions $conditions `
            -GrantControls $grantcontrols
    }
}

# Checking all users MFA access policy
Write-Host "Checking all users MFA access policy" -ForegroundColor $CommandInfo
if ($null -eq $GroupIdMfa)
{
    $conditions = @{ 
        Applications = @{
            includeApplications = "All"
            excludeApplications = $ExcludeApps
        }
        Users = @{
            includeUsers = "All"
            excludeRoles = $ExcludeRoleIds
            excludeGroups = $ExcludeGroupIds
        }
    }
}
else
{
    $IncludeGroupIds = @()
    $IncludeGroupIds += $GroupIdMfa
    if ($null -ne $GroupIdMfaOnPrem) { $IncludeGroupIds += $GroupIdMfaOnPrem }
    $conditions = @{ 
        Applications = @{
            includeApplications = "All"
            excludeApplications = $ExcludeApps
        }
        Users = @{
            includeGroups = $IncludeGroupIds
            excludeRoles = $ExcludeRoleIds
            excludeGroups = $ExcludeGroupIds
        }
    }
}
$grantcontrols  = @{
    BuiltInControls = @("mfa")
    Operator = "OR"
}
$policyObj = $ActPolicies | Where-Object { $_.DisplayName -eq "MFA: Required for all users" }
if (-Not $policyObj)
{
    Write-Warning "Conditional access policy not found. Creating the policy 'MFA: Required for all users'"
    $policyObj = & $NewMgCAP `
        -DisplayName "MFA: Required for all users" `
        -State $procState `
        -Conditions $conditions `
        -GrantControls $grantcontrols
}
else
{
    if ($UpdateExistingPolicies)
    {
        Write-Host "Updating policy $PolicyName"
        $policyObj = & $UpdMgCAP -ConditionalAccessPolicyId $policyObj.Id `
            -DisplayName "MFA: Required for all users" `
            -Conditions $conditions `
            -GrantControls $grantcontrols
    }
}

# Checking all admins session policy
Write-Host "Checking all admins session policy" -ForegroundColor $CommandInfo
$excludeGroups = @($ExcludeGroupIdNoMfaCloud)
if ($null -ne $ExcludeGroupIdNoMfaOnPrem) { $excludeGroups += $ExcludeGroupIdNoMfaOnPrem }
$conditions = @{ 
    Applications = @{
        includeApplications = "All"
    }
    Users = @{
        includeRoles = $IncludeRoleIds
        excludeGroups = $excludeGroups
    }
}
$sessioncontrols  = @{
    SignInFrequency = @{
        isEnabled = $true
        type = "days"
        value = "1"
    }
    PersistentBrowser = @{
        isEnabled = $true
        mode = "Always"
    }
}
$policyObj = $ActPolicies | Where-Object { $_.DisplayName -eq "SESSION: For all admins" }
if (-Not $policyObj)
{
    Write-Warning "Conditional access policy not found. Creating the policy 'SESSION: For all admins'"
    $policyObj = & $NewMgCAP `
        -DisplayName "SESSION: For all admins" `
        -State $procState `
        -Conditions $conditions `
        -SessionControls $sessioncontrols
}
else
{
    if ($UpdateExistingPolicies)
    {
        Write-Host "Updating policy $PolicyName"
        $policyObj = & $UpdMgCAP -ConditionalAccessPolicyId $policyObj.Id `
            -DisplayName "SESSION: For all admins" `
            -Conditions $conditions `
            -SessionControls $sessioncontrols
    }
}

# Checking all users session policy
Write-Host "Checking all users session policy" -ForegroundColor $CommandInfo
$conditions = @{ 
    Applications = @{
        includeApplications = "All"
    }
    Users = @{
        includeUsers = "All"
        excludeRoles = $ExcludeRoleIds
        excludeGroups = $ExcludeGroupIds
    }
}
$sessioncontrols  = @{
    SignInFrequency = @{
        isEnabled = $true
        type = "days"
        value = "30"
    }
    PersistentBrowser = @{
        isEnabled = $true
        mode = "Always"
    }
}
$policyObj = $ActPolicies | Where-Object { $_.DisplayName -eq "SESSION: For all users" }
if (-Not $policyObj)
{
    Write-Warning "Conditional access policy not found. Creating the policy 'SESSION: For all users'"
    $policyObj = & $NewMgCAP `
        -DisplayName "SESSION: For all users" `
        -State $procState `
        -Conditions $conditions `
        -SessionControls $sessioncontrols
}
else
{
    if ($UpdateExistingPolicies)
    {
        Write-Host "Updating policy $PolicyName"
        $policyObj = & $UpdMgCAP -ConditionalAccessPolicyId $policyObj.Id `
            -DisplayName "SESSION: For all users" `
            -Conditions $conditions `
            -SessionControls $sessioncontrols
    }
}

# Checking block legacy authentication policy
Write-Host "Checking block legacy authentication policy" -ForegroundColor $CommandInfo
$conditions = @{ 
    Applications = @{
        includeApplications = "All"
    }
    Users = @{
        includeUsers = "All"
        excludeGroups = $ExcludeLegAuthGroupId
    }
    ClientAppTypes = @(
        "other",
        "exchangeActiveSync"
    )
}
$grantcontrols  = @{
    BuiltInControls = @("block")
    Operator = "OR"
}
$policyObj = $ActPolicies | Where-Object { $_.DisplayName -eq "AUTH: Block legacy authentication" }
if (-Not $policyObj)
{
    Write-Warning "Conditional access policy not found. Creating the policy 'AUTH: Block legacy authentication'"
    $policyObj = & $NewMgCAP `
        -DisplayName "AUTH: Block legacy authentication" `
        -State $procState `
        -Conditions $conditions `
        -GrantControls $grantcontrols
}
else
{
    if ($UpdateExistingPolicies)
    {
        Write-Host "Updating policy $PolicyName"
        $policyObj = & $UpdMgCAP -ConditionalAccessPolicyId $policyObj.Id `
            -DisplayName "AUTH: Block legacy authentication" `
            -Conditions $conditions `
            -GrantControls $grantcontrols
    }
}

# Checking block device code flow policy
Write-Host "Checking block device code flow policy" -ForegroundColor $CommandInfo
$conditions = @{ 
    Applications = @{
        includeApplications = "All"
        excludeApplications = @("01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9") # Device Registration Service
    }
    Users = @{
        includeUsers = "All"
        excludeGroups = $ExcludeDeviceCodeGroupId
    }
    AuthenticationFlows = @{
        TransferMethods = "deviceCodeFlow"
    }
}
$grantcontrols  = @{
    BuiltInControls = @("block")
    Operator = "OR"
}
$policyObj = $ActPolicies | Where-Object { $_.DisplayName -eq "AUTH: Block device code flow" }
if (-Not $policyObj)
{
    Write-Warning "Conditional access policy not found. Creating the policy 'AUTH: Block device code flow'"
    $policyObj = & $NewMgCAP `
        -DisplayName "AUTH: Block device code flow" `
        -State "EnabledForReportingButNotEnforced" `
        -Conditions $conditions `
        -GrantControls $grantcontrols
}
else
{
    if ($UpdateExistingPolicies)
    {
        Write-Host "Updating policy 'AUTH: Block device code flow'"
        $policyObj = & $UpdMgCAP -ConditionalAccessPolicyId $policyObj.Id `
            -DisplayName "AUTH: Block device code flow" `
            -Conditions $conditions `
            -GrantControls $grantcontrols
    }
}

# Checking all users device compliance policy
Write-Host "Checking all users device compliance policy" -ForegroundColor $CommandInfo
$conditions = @{ 
    Applications = @{
        includeApplications = "All"
        excludeApplications = $ExcludeApps
    }
    Users = @{
        includeUsers = "All"
    }
}
$grantcontrols  = @{
    BuiltInControls = @("compliantDevice")
    Operator = "OR"
}
$policyObj = $ActPolicies | Where-Object { $_.DisplayName -eq "DEV: Requires Compliance" }
if (-Not $policyObj)
{
    Write-Warning "Conditional access policy not found. Creating the policy 'DEV: Requires Compliance'"
    $policyObj = & $NewMgCAP `
        -DisplayName "DEV: Requires Compliance" `
        -State "EnabledForReportingButNotEnforced" `
        -Conditions $conditions `
        -GrantControls $grantcontrols
}
else
{
    if ($UpdateExistingPolicies)
    {
        Write-Host "Updating policy $PolicyName"
        $policyObj = & $UpdMgCAP -ConditionalAccessPolicyId $policyObj.Id `
            -DisplayName "DEV: Requires Compliance" `
            -Conditions $conditions `
            -GrantControls $grantcontrols
    }
}

# Checking all users session timeout policy
Write-Host "Checking all users session timeoutpolicy" -ForegroundColor $CommandInfo
$conditions = @{ 
    Applications = @{
        includeApplications = "All"
    }
    Users = @{
        includeUsers = "All"
    }
}
$sessioncontrols  = @{
    ApplicationEnforcedRestrictions = @{
        isEnabled = $true
    }
}
$policyObj = $ActPolicies | Where-Object { $_.DisplayName -eq "SESSION: Timeout" }
if (-Not $policyObj)
{
    Write-Warning "Conditional access policy not found. Creating the policy 'SESSION: Timeout'"
    $policyObj = & $NewMgCAP `
        -DisplayName "SESSION: Timeout" `
        -State $procState `
        -Conditions $conditions `
        -SessionControls $sessioncontrols
}
else
{
    if ($UpdateExistingPolicies)
    {
        Write-Host "Updating policy $PolicyName"
        $policyObj = & $UpdMgCAP -ConditionalAccessPolicyId $policyObj.Id `
            -DisplayName "SESSION: Timeout" `
            -Conditions $conditions `
            -SessionControls $sessioncontrols
    }
}

# Checking risky sign-in session policy
if ($HasEntraIdP2Enabled -eq $true)
{
    Write-Host "Checking risky sign-in session policy" -ForegroundColor $CommandInfo
    $conditions = @{ 
        Applications = @{
            includeApplications = "All"
        }
        Users = @{
            includeUsers = "All"
        }
        SignInRiskLevels = @("high")
    }
    $sessioncontrols  = @{
        SignInFrequency = @{
            isEnabled = $true
            frequencyInterval = "everyTime"
        }
    }
    $policyObj = $ActPolicies | Where-Object { $_.DisplayName -eq "RISK: SSPR on risky sign-ins" }
    if (-Not $policyObj)
    {
        Write-Warning "Conditional access policy not found. Creating the policy 'RISK: SSPR on risky sign-ins'"
        $policyObj = & $NewMgCAP `
            -DisplayName "RISK: SSPR on risky sign-ins" `
            -State $procState `
            -Conditions $conditions `
            -SessionControls $sessioncontrols
    }
    else
    {
        if ($UpdateExistingPolicies)
        {
            Write-Host "Updating policy $PolicyName"
            $policyObj = & $UpdMgCAP -ConditionalAccessPolicyId $policyObj.Id `
                -DisplayName "RISK: SSPR on risky sign-ins" `
                -Conditions $conditions `
                -SessionControls $sessioncontrols
        }
    }
}

# Disabling microsoft managed policies
Write-Host "Disabling microsoft managed policies" -ForegroundColor $CommandInfo
$msftPolicies = $ActPolicies | Where-Object { $_.DisplayName -like "Microsoft-managed:*" }
foreach($policy in $msftPolicies)
{
    if ($policy.State -ne "disabled" -and $policy.State -ne "EnabledForReportingButNotEnforced")
    {
        Write-Host "Disabling policy $($policy.DisplayName)" -ForegroundColor $CommandInfo
        if ($UpdateExistingPolicies)
        {
            $policyObj = & $UpdMgCAP -ConditionalAccessPolicyId $policy.Id `
                -State "disabled"
        }
    }
}

# Disabling security defaults
Write-Host "Disabling security defaults" -ForegroundColor $CommandInfo
& "$AlyaScripts\tenant\Set-SecurityDefaultsDisabled.ps1"

# Stopping Transcript
Stop-Transcript

# SIG # Begin signature block
# MII2OwYJKoZIhvcNAQcCoII2LDCCNigCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDoEak85B8ERSDU
# k60TUyuvCnEPPoyWTpCiZR92b9ykLaCCFIswggWiMIIEiqADAgECAhB4AxhCRXCK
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
# f1LiSY25EXIMiEQmM2YBRN/kMw4h3mKJSAfa9TCCB/UwggXdoAMCAQICDB/ud0g6
# 04YfM/tV5TANBgkqhkiG9w0BAQsFADBcMQswCQYDVQQGEwJCRTEZMBcGA1UEChMQ
# R2xvYmFsU2lnbiBudi1zYTEyMDAGA1UEAxMpR2xvYmFsU2lnbiBHQ0MgUjQ1IEVW
# IENvZGVTaWduaW5nIENBIDIwMjAwHhcNMjUwMjA0MDgyNzE5WhcNMjgwMjA1MDgy
# NzE5WjCCATYxHTAbBgNVBA8MFFByaXZhdGUgT3JnYW5pemF0aW9uMRgwFgYDVQQF
# Ew9DSEUtMjQ1LjIyNi43NDgxEzARBgsrBgEEAYI3PAIBAxMCQ0gxFzAVBgsrBgEE
# AYI3PAIBAhMGQWFyZ2F1MQswCQYDVQQGEwJDSDEPMA0GA1UECBMGQWFyZ2F1MRYw
# FAYDVQQHEw1PYmVyZW50ZmVsZGVuMRQwEgYDVQQJEwtQZnJ1bmR3ZWcgMzEsMCoG
# A1UEChMjQWx5YSBDb25zdWx0aW5nIEluaC4gS29ucmFkIEJydW5uZXIxLDAqBgNV
# BAMTI0FseWEgQ29uc3VsdGluZyBJbmguIEtvbnJhZCBCcnVubmVyMSUwIwYJKoZI
# hvcNAQkBFhZpbmZvQGFseWFjb25zdWx0aW5nLmNoMIICIjANBgkqhkiG9w0BAQEF
# AAOCAg8AMIICCgKCAgEAzMcA2ZZU2lQmzOPQ63/+1NGNBCnCX7Q3jdxNEMKmotOD
# 4ED6gVYDU/RLDs2SLghFwdWV23B72R67rBHteUnuYHI9vq5OO2BWiwqVG9kmfq4S
# /gJXhZrh0dOXQEBe1xHsdCcxgvYOxq9MDczDtVBp7HwYrECxrJMvF6fhV0hqb3wp
# 8nKmrVa46Av4sUXwB6xXfiTkZn7XjHWSEPpCC1c2aiyp65Kp0W4SuVlnPUPEZJqt
# f2phU7+yR2/P84ICKjK1nz0dAA23Gmwc+7IBwOM8tt6HQG4L+lbuTHO8VpHo6GYJ
# QWTEE/bP0ZC7SzviIKQE1SrqRTFM1Rawh8miCuhYeOpOOoEXXOU5Ya/sX9ZlYxKX
# vYkPbEdx+QF4vPzSv/Gmx/RrDDmgMIEc6kDXrHYKD36HVuibHKYffPsRUWkTjUc4
# yMYgcMKb9otXAQ0DbaargIjYL0kR1ROeFuuQbd72/2ImuEWuZo4XwT3S8zf4rmmY
# F8T4xO2k6IKJnTLl4HFomvvL5Kv6xiUCD1kJ/uv8tY/3AwPBfxfkUbCN9KYVu5X2
# mMIVpqWCZ1OuuQBnaH+m6OIMZxP7rVN1RbsHvZnOvCGlukAozmplxKCyrfwNFaO7
# spNY6rQb3TcP6XzB8A6FLVcgV8RQZykJInUhVkqx4B1484oLNOTTwWj3BjiLAoMC
# AwEAAaOCAdkwggHVMA4GA1UdDwEB/wQEAwIHgDCBnwYIKwYBBQUHAQEEgZIwgY8w
# TAYIKwYBBQUHMAKGQGh0dHA6Ly9zZWN1cmUuZ2xvYmFsc2lnbi5jb20vY2FjZXJ0
# L2dzZ2NjcjQ1ZXZjb2Rlc2lnbmNhMjAyMC5jcnQwPwYIKwYBBQUHMAGGM2h0dHA6
# Ly9vY3NwLmdsb2JhbHNpZ24uY29tL2dzZ2NjcjQ1ZXZjb2Rlc2lnbmNhMjAyMDBV
# BgNVHSAETjBMMEEGCSsGAQQBoDIBAjA0MDIGCCsGAQUFBwIBFiZodHRwczovL3d3
# dy5nbG9iYWxzaWduLmNvbS9yZXBvc2l0b3J5LzAHBgVngQwBAzAJBgNVHRMEAjAA
# MEcGA1UdHwRAMD4wPKA6oDiGNmh0dHA6Ly9jcmwuZ2xvYmFsc2lnbi5jb20vZ3Nn
# Y2NyNDVldmNvZGVzaWduY2EyMDIwLmNybDAhBgNVHREEGjAYgRZpbmZvQGFseWFj
# b25zdWx0aW5nLmNoMBMGA1UdJQQMMAoGCCsGAQUFBwMDMB8GA1UdIwQYMBaAFCWd
# 0PxZCYZjxezzsRM7VxwDkjYRMB0GA1UdDgQWBBTpsiC/962CRzcMNg4tiYGr9Ubd
# 2jANBgkqhkiG9w0BAQsFAAOCAgEAHUdaTxX5PlIXXqquyClCSobZaP1rH4a2OzVy
# /fAHsVv1RtHmQnGE6qFcGomAF33g3B+JvitW9sPoXuIPrjnWSnXKzEmpc3mXbQmW
# 2H3Bh6zNXULENnniCb16RD0WockSw3eSH9VGcxAazRQqX6FbG3mt4CaaRZiPnWT0
# MP6pBPKOL6LE/vDOtvfPmcaVdofzmJYUhLtlfi1wiRlfHipIpQ3MFeiD1rWXwQq/
# pFL9zlcctWFE7U49lbHK4dQWASTRpcM6ZeIkzYVEeV8ot/4A0XSx1RasewnuTcex
# U0bcV0hLQ4FZ8cow0neGTGYbW4Y96XB9UFW++dfubzOI0DtpMjm5o1dUVHkq+Ehf
# 6AMOGaM56A6fbTjOjOSBJJUeQJKl/9JZA0hOwhhUFAZXyd8qIXhOMBAqZui+dzEC
# p9LnR+34c+KVJzsWt8x3Kf5zFmv2EnoidpoinpvGw4mtAMCobgui8UGx3P4aBo9m
# UF5qE6YwQqPOQK7B4xmXxYRt8okBZp6o2yLfDZW2hUcSsUPjgferbqnNpWy6q+Ku
# aJRsz+cnZXLZGPfEaVRns0sXSy81GXujo8ycWyJtNiymOJHZTWYTZgrIAa9fy/Jl
# N6m6GM1jEhX4/8dvx6CrT5jD+oUac/cmS7gHyNWFpcnUAgqZDP+OsuxxOzxmutof
# dgNBzMUxgiEGMIIhAgIBATBsMFwxCzAJBgNVBAYTAkJFMRkwFwYDVQQKExBHbG9i
# YWxTaWduIG52LXNhMTIwMAYDVQQDEylHbG9iYWxTaWduIEdDQyBSNDUgRVYgQ29k
# ZVNpZ25pbmcgQ0EgMjAyMAIMH+53SDrThh8z+1XlMA0GCWCGSAFlAwQCAQUAoHww
# EAYKKwYBBAGCNwIBDDECMAAwGQYJKoZIhvcNAQkDMQwGCisGAQQBgjcCAQQwHAYK
# KwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIDZ04ZCC
# t9Jes772/nr3dS/Rkm6mMoyCMpyxcVApaOrtMA0GCSqGSIb3DQEBAQUABIICAK6r
# aaX5D82qAN8wrKSmSvzlvdgzglAlhlbjm/X/IwR7y7VonDGEkAWWLQhoLhobGzDd
# tbQjcXgCUzGAlM+PIFJF4Z9OvhBCBNA/MjzJ+r4hbfiVyTOwWrLKED0fELAqS5dz
# qm4naEkGat5lXRHJvWo+wJvXrXWxskSFWB42x2HkZjZgY6J7wz/AgSYlYgD1sL2J
# 3ZAOxt+HvMt1+QXiztBUnNjbD+yi+3I9yuTdzCucP3NxKDvLxd1RZX+Vlo4c0st+
# D2AeqWF5Wgb3XZCemwJmOoZdeeOCTb8DOb2glsXUWKKD9lZT1fV3jkf3DHtSrJzu
# FxAexbzLgxSi+1wbdDZNSTNql9I4NL3L2Qpo/NZKQonLGD3HxIW3cNQmhsvYx5sq
# +H0IKKKaBeQfIjKQhKOzARvfocVMHemkHV13i/ui3CxQEEbZESVUb15870F6sDJs
# YzXuIrglh8wz4ZyUN2eQgPJcF6Q/dgo+J/qHtiFVRjHkzoNA+kotgey2N4XHoKQ9
# tfkVjd2VIlNynV8RwbFTW7gXAq8R3bGaJ13rjJpY6MqSoZLCBxukq2VKSuVXLhhv
# tZKmM6Niurb0QXVY1AiaQGod6F54VWRqMo4pqBw9YnWo6dFozNhhr3aLup8n64sm
# gkL5OSZGFR8xLkgYk21ZqhXWcJBW/Ch84KDG5E15oYId7TCCHekGCisGAQQBgjcD
# AwExgh3ZMIId1QYJKoZIhvcNAQcCoIIdxjCCHcICAQMxDTALBglghkgBZQMEAgIw
# geQGCyqGSIb3DQEJEAEEoIHUBIHRMIHOAgEBBgsrBgEEAaAyAgMCAjAxMA0GCWCG
# SAFlAwQCAQUABCCBA2mKp6vki9J548OG9PMrnyy3+vyjZ6+VzXKy492HwAIUcFDp
# 16kvRCSI1SctS7kMNvUkZs8YDzIwMjYxMjA5MDkzNDMxWjADAgEBoF2kWzBZMQsw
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
# BDEyBDCkQ3GXGJ6OZzbB9uU1jFtkL3Gph0dss2ZHtiJ1IHxw9r/gB7ZrReVL1DUy
# RdnvMI4wgbQGCyqGSIb3DQEJEAIvMYGkMIGhMIGeMIGbBCCghDHv7c8v8oswvL+j
# UVXYRDXjMG40Mj0WjWCq88NCFDB3MGKkYDBeMQswCQYDVQQGEwJCRTEZMBcGA1UE
# ChMQR2xvYmFsU2lnbiBudi1zYTE0MDIGA1UEAxMrR2xvYmFsU2lnbiBPZmZsaW5l
# IFI0NSBUaW1lc3RhbXBpbmcgQ0EgMjAyNQIRAIbdZlhVqkp1Nz9GwRvGNnowDQYJ
# KoZIhvcNAQEMBQAEggGAC1coCa8CHsx4x3nnKqeumHEb2UxaDA8T6AKHcTRUXMmL
# NBMSTs+r1sP84ZN5tSq0ye6ET2sz7mvodxcn4jDuQGu0eIzyrYRR1k2juv9OcL7i
# RLbKIwoKtjJxXJbWpQeWLuVtCaeiVWmOt19s7HLBQlB4pIH8hkjRX7fR5559yPa2
# GtqdaNOIU7LOlzMvcpR/aH+XYcOkvK1VCqw1hFynCFWFTZmXSgaGIi5uzxWxO/zi
# plAWJsXqFlLtdsG1trLOFYwFmzP8qr9bUjdrijr5CHavItjGQkwUWX1twukqrggF
# HjAyPvcrAHXINpnsNtcTC3EVGe07tHFR0mi9vMrQztbsKR2kO/rC4/rwJ0R8jIME
# sECgmZUJhCOxXg2L+56CS4OKlMZw6qxFqXzQtOoGBOANueqnc17kfkEMcdFmdN/B
# zPxk1YXbISqzua/cCMLBv2lMdVQK8CY9njcEt3DEm5XdQY4QDyVovr8m0V0GUoBu
# dDz9tWTm8AiOooqnpP+Q
# SIG # End signature block
