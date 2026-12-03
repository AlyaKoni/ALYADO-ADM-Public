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
    07.11.2023 Konrad Brunner       Initial Version
    19.03.2025 Konrad Brunner       New param configureAllowedKeys
    06.02.2026 Konrad Brunner       Added powershell documentation
    18.10.2026 Konrad Brunner       Fixed group checks, added MFA group nesting
    30.10.2026 Konrad Brunner       Added isAttestationEnforced parameter
    31.10.2026 Konrad Brunner       Added secure passkey profile for fido2, profile targeting
    25.11.2026 Konrad Brunner       Auto-create key auth group when missing
    01.12.2026 Konrad Brunner       Tolerant membership check in SystemCredentialPreferences: warning instead of terminating error when group members cannot be read or no members exist

#>

<#
.SYNOPSIS
Configures authentication method policies in Azure AD using Microsoft Graph.

.DESCRIPTION
The Set-AuthenticationMethods.ps1 script automates the configuration and enforcement of authentication method policies in Azure Active Directory. It verifies and ensures the correct setup of policies for authentication methods such as FIDO2, Microsoft Authenticator, Email, Temporary Access Pass, OATH, SMS, and Voice. It also checks and updates system credential preferences and authentication strength policies as required. When the group name AlyaKeyAuthEnabledGroupName is configured, an additional FIDO2 passkey profile named "Secure passkey profile" (device-bound passkeys only, attestation enforcement always enabled) is created or updated and exclusively assigned to that group via include targets, while the "all_users" include target is restricted to the default passkey profile. Key restrictions are applied to both passkey profiles when configureAllowedKeys is used. The script uses Microsoft Graph Beta modules and requires appropriate permissions to make the necessary modifications.

.PARAMETER minimalConfig
Determines whether to apply only a minimal configuration. When set to true, only essential authentication methods are configured.

.PARAMETER unsecureConfig
When set to true, enables less secure methods (SMS and voice) in addition to standard authentication methods.

.PARAMETER conditionalAccessEnabled
Specifies whether conditional access is enabled. When true, system credential preferences are configured to exclude groups lacking MFA.

.PARAMETER configureAllowedKeys
Indicates if allowed key restrictions for FIDO2 devices should be configured. When true, key restrictions are enforced with allowed keys; otherwise, restrictions are disabled.

.PARAMETER isAttestationEnforced
Specifies whether attestation is enforced for FIDO2 devices. When true, attestation is required; otherwise, it is not enforced.

.INPUTS
None. The script does not accept pipeline input.

.OUTPUTS
None. The script writes informational and warning messages to the console and the log file.

.EXAMPLE
PS> .\Set-AuthenticationMethods.ps1 -minimalConfig $false -unsecureConfig $true -conditionalAccessEnabled $true -configureAllowedKeys $true

.NOTES
Copyright          : (c) Alya Consulting, 2019-2026
Author             : Konrad Brunner
License            : GNU General Public License v3.0 or later (https://www.gnu.org/licenses/gpl-3.0.txt)
Base Configuration : https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration.
#>

[CmdletBinding()]
Param(
    [bool]$minimalConfig = $true,
    [bool]$unsecureConfig = $false,
    [bool]$conditionalAccessEnabled = $true,
    [bool]$configureAllowedKeys = $false,
    [bool]$isAttestationEnforced = $false,
    [bool]$allowPasskeySync = $false
)

# Reading configuration
. $PSScriptRoot\..\..\01_ConfigureEnv.ps1

# Starting Transcript
Start-Transcript -Path "$($AlyaLogs)\scripts\security\Set-AuthenticationMethods-$($AlyaTimeString).log" | Out-Null

# Checking modules
Write-Host "Checking modules" -ForegroundColor $CommandInfo
Install-ModuleIfNotInstalled "Microsoft.Graph.Authentication"
Install-ModuleIfNotInstalled "Microsoft.Graph.Beta.Groups"
Install-ModuleIfNotInstalled "Microsoft.Graph.Beta.Reports"
Install-ModuleIfNotInstalled "Microsoft.Graph.Beta.Identity.SignIns"

# Logins
LoginTo-MgGraph -Scopes @("Directory.ReadWrite.All","Policy.Read.All","Policy.ReadWrite.AuthenticationMethod")

# =============================================================
# Graph stuff
# =============================================================

Write-Host "`n`n=====================================================" -ForegroundColor $CommandInfo
Write-Host "Tenant | Set-AuthenticationMethods | Graph" -ForegroundColor $CommandInfo
Write-Host "=====================================================`n" -ForegroundColor $CommandInfo

# Checking configuration
if ($configureAllowedKeys)
{
    if ($null -eq $AlyaKeyAuthEnabledKeys -or $AlyaKeyAuthEnabledKeys -eq "PleaseSpecify")
    {
        $AlyaKeyAuthEnabledKeys = @("d8522d9f-575b-4866-88a9-ba99fa02f35b")
    }
    $windowsHelloKeys = @("08987058-cadc-4b81-b6e1-30de50dcbe96","9ddd1817-af5a-4672-a2b9-3e3dd95000a9","6028b017-b1d4-4c02-b4b3-afcdafc96bb2")
    # 08987058-cadc-4b81-b6e1-30de50dcbe96   Windows Hello Hardware
    # 9ddd1817-af5a-4672-a2b9-3e3dd95000a9   Windows Hello VBS Hardware
    # 6028b017-b1d4-4c02-b4b3-afcdafc96bb2   Windows Hello Software
    foreach ($key in $windowsHelloKeys) {
        if ($AlyaKeyAuthEnabledKeys -notcontains $key) {
            Write-Host "  fido2 aaGuid $key for Windows Hello was missing in AlyaKeyAuthEnabledKeys. Added now."
            $AlyaKeyAuthEnabledKeys += $key
        }
    }
    $authenticatorKeys = @("de1e552d-db1d-4423-a619-566b625cdc84","90a3ccdf-635c-4729-a248-9b709135078f")
    # de1e552d-db1d-4423-a619-566b625cdc84   Microsoft Authenticator for Android
    # 90a3ccdf-635c-4729-a248-9b709135078f   Microsoft Authenticator for iOS
    foreach ($key in $authenticatorKeys) {
        if ($AlyaKeyAuthEnabledKeys -notcontains $key) {
            Write-Host "  fido2 aaGuid $key for Microsoft Authenticator was missing in AlyaKeyAuthEnabledKeys. Added now."
            $AlyaKeyAuthEnabledKeys += $key
        }
    }
}

# Getting AuthenticationMethodPolicy
Write-Host "Getting AuthenticationMethodPolicy" -ForegroundColor $CommandInfo
$authenticationMethodPolicy = Get-MgBetaPolicyAuthenticationMethodPolicy
$Fido2AMC = $authenticationMethodPolicy.AuthenticationMethodConfigurations | Where-Object { $_.Id -eq "Fido2" }
$defaultPasskeyProfileId = $Fido2AMC.AdditionalProperties.defaultPasskeyProfile
$defaultPasskeyProfile = $Fido2AMC.AdditionalProperties.passkeyProfiles | Where-Object { $_.id -eq $defaultPasskeyProfileId }
$MicrosoftAuthenticatorAMC = $authenticationMethodPolicy.AuthenticationMethodConfigurations | Where-Object { $_.Id -eq "MicrosoftAuthenticator" }
$SmsAMC = $authenticationMethodPolicy.AuthenticationMethodConfigurations | Where-Object { $_.Id -eq "Sms" }
$TemporaryAccessPassAMC = $authenticationMethodPolicy.AuthenticationMethodConfigurations | Where-Object { $_.Id -eq "TemporaryAccessPass" }
$VoiceAMC = $authenticationMethodPolicy.AuthenticationMethodConfigurations | Where-Object { $_.Id -eq "Voice" }
$EmailAMC = $authenticationMethodPolicy.AuthenticationMethodConfigurations | Where-Object { $_.Id -eq "Email" }
$HardwareOathAMC = $authenticationMethodPolicy.AuthenticationMethodConfigurations | Where-Object { $_.Id -eq "HardwareOath" }
$SoftwareOathAMC = $authenticationMethodPolicy.AuthenticationMethodConfigurations | Where-Object { $_.Id -eq "SoftwareOath" }
# $X509CertificateAMC = $authenticationMethodPolicy.AuthenticationMethodConfigurations | Where-Object { $_.Id -eq "X509Certificate" }
# $VerifiableCredentialsAMC = $authenticationMethodPolicy.AuthenticationMethodConfigurations | Where-Object { $_.Id -eq "VerifiableCredentials" }
# $QRCodePinAMC = $authenticationMethodPolicy.AuthenticationMethodConfigurations | Where-Object { $_.Id -eq "QRCodePin" }
# $FederatedIdentityCredentialAMC = $authenticationMethodPolicy.AuthenticationMethodConfigurations | Where-Object { $_.Id -eq "FederatedIdentityCredential" }

# Checking temporary access pass policy
Write-Host "Checking temporary access pass policy" -ForegroundColor $CommandInfo
$params = @{
    "@odata.type" = "#microsoft.graph.temporaryAccessPassAuthenticationMethodConfiguration"
    State = "enabled"
}
$dirty = $false
if ($TemporaryAccessPassAMC.State -ne "enabled") {
    Write-Warning "  temporary access pass policy wasn't enabled. Enabling it now."
    $dirty = $true
} else {
    Write-Host "  temporary access pass policy was already enabled."
}
if ($dirty) {
    Update-MgBetaPolicyAuthenticationMethodPolicyAuthenticationMethodConfiguration  `
        -AuthenticationMethodConfigurationId $TemporaryAccessPassAMC.Id `
        -BodyParameter $params
}

# Checking mail policy
Write-Host "Checking mail policy" -ForegroundColor $CommandInfo
$params = @{
    "@odata.type" = "#microsoft.graph.emailAuthenticationMethodConfiguration"
    State = "enabled"
    AllowExternalIdToUseEmailOtp = "enabled"
}
$dirty = $false
if ($EmailAMC.State -ne "enabled") {
    Write-Warning "  mail policy wasn't enabled. Enabling it now."
    $dirty = $true
} else {
    Write-Host "  mail policy was already enabled."
}
if ($EmailAMC.AdditionalProperties.allowExternalIdToUseEmailOtp -ne "enabled") {
    Write-Warning "  mail policy setting allowExternalIdToUseEmailOtp wasn't enabled. Enabling it now."
    $dirty = $true
} else {
    Write-Host "  mail policy setting allowExternalIdToUseEmailOtp was already enabled."
}
if ($dirty) {
    Update-MgBetaPolicyAuthenticationMethodPolicyAuthenticationMethodConfiguration  `
        -AuthenticationMethodConfigurationId $EmailAMC.Id `
        -BodyParameter $params
}

# Checking fido2 policy
Write-Host "Checking fido2 policy" -ForegroundColor $CommandInfo
$passkeyProfiles = @($Fido2AMC.AdditionalProperties.passkeyProfiles)
$defaultPasskeyProfileId = $Fido2AMC.AdditionalProperties.defaultPasskeyProfile
$defaultPasskeyProfile = $passkeyProfiles |
    Where-Object { $_.id -eq $defaultPasskeyProfileId } |
    Select-Object -First 1

if (-not $defaultPasskeyProfile)
{
    throw "Default FIDO2 passkey profile '$defaultPasskeyProfileId' was not found."
}
$passkeyTypes = "deviceBound"
if ($allowPasskeySync)
{
    $passkeyTypes = "deviceBound,synced"
}
$attestationEnforcement = "disabled"
if ($isAttestationEnforced)
{
    $attestationEnforcement = "registrationOnly"
}
$desiredAaGuids = @()
if ($configureAllowedKeys)
{
    $desiredAaGuids = @(
        $AlyaKeyAuthEnabledKeys |
            Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
            ForEach-Object { $_.ToString().ToLowerInvariant() } |
            Sort-Object -Unique
    )
}
$updatedDefaultPasskeyProfile = @{
    "@odata.type"          = "#microsoft.graph.passkeyProfile"
    Id                     = $defaultPasskeyProfile.id
    Name                   = $defaultPasskeyProfile.name
    PasskeyTypes           = $passkeyTypes
    AttestationEnforcement = $attestationEnforcement
    KeyRestrictions        = @{
        "@odata.type"   = "#microsoft.graph.fido2KeyRestrictions"
        IsEnforced      = $configureAllowedKeys
        EnforcementType = "allow"
        AaGuids         = $desiredAaGuids
    }
}
$securePasskeyProfileName = "Secure passkey profile"
$configureSecurePasskeyProfile = ($null -ne $AlyaKeyAuthEnabledGroupName -and $AlyaKeyAuthEnabledGroupName -ne "PleaseSpecify")
$securePasskeyProfile = $null
$securePasskeyProfileId = $null
$updatedSecurePasskeyProfile = $null
$keyAuthGroup = $null
if ($configureSecurePasskeyProfile)
{
    $securePasskeyProfile = $passkeyProfiles |
        Where-Object { $_.name -eq $securePasskeyProfileName } |
        Select-Object -First 1
    $securePasskeyProfileId = [guid]::NewGuid().ToString()
    if ($securePasskeyProfile)
    {
        $securePasskeyProfileId = $securePasskeyProfile.id
    }
    $updatedSecurePasskeyProfile = @{
        "@odata.type"          = "#microsoft.graph.passkeyProfile"
        Id                     = $securePasskeyProfileId
        Name                   = $securePasskeyProfileName
        PasskeyTypes           = "deviceBound"
        AttestationEnforcement = "registrationOnly"
        KeyRestrictions        = @{
            "@odata.type"   = "#microsoft.graph.fido2KeyRestrictions"
            IsEnforced      = $configureAllowedKeys
            EnforcementType = "allow"
            AaGuids         = $desiredAaGuids
        }
    }
    # Getting key auth group for the secure passkey profile target
    $keyAuthGroup = @(Get-MgBetaGroup -Filter "displayName eq '$AlyaKeyAuthEnabledGroupName'") | Select-Object -First 1
    if (-Not $keyAuthGroup)
    {
        Write-Warning "  Group $AlyaKeyAuthEnabledGroupName not found. Creating it now."
        $keyAuthGroup = New-MgBetaGroup -Description "KEY sign-in is enabled for members in this group" -DisplayName $AlyaKeyAuthEnabledGroupName -GroupTypes @() -MailNickname $AlyaKeyAuthEnabledGroupName -MailEnabled:$false -SecurityEnabled:$true
        if (-Not $keyAuthGroup)
        {
            throw "Group `$AlyaKeyAuthEnabledGroupName='$AlyaKeyAuthEnabledGroupName' could not be created!"
        }
    }
}
$updatedPasskeyProfiles = @()
foreach ($passkeyProfile in $passkeyProfiles)
{
    if ($passkeyProfile.id -eq $defaultPasskeyProfileId)
    {
        $updatedPasskeyProfiles += $updatedDefaultPasskeyProfile
    }
    elseif ($null -ne $securePasskeyProfile -and $passkeyProfile.id -eq $securePasskeyProfile.id)
    {
        $updatedPasskeyProfiles += $updatedSecurePasskeyProfile
    }
    else
    {
        $updatedPasskeyProfiles += $passkeyProfile
    }
}
if ($null -ne $updatedSecurePasskeyProfile -and -not $securePasskeyProfile)
{
    $updatedPasskeyProfiles += $updatedSecurePasskeyProfile
}
# Building fido2 include targets: all_users gets the default passkey profile only,
# the key auth group gets the secure passkey profile only, all other targets are kept
$includeTargets = @($Fido2AMC.AdditionalProperties.includeTargets | Where-Object { $null -ne $_ })
$updatedIncludeTargets = @()
$allUsersIncludeTarget = $null
$allUsersAllowedProfiles = @()
$keyAuthGroupIncludeTarget = $null
$keyAuthGroupAllowedProfiles = @()
foreach ($includeTarget in $includeTargets)
{
    $allowedPasskeyProfiles = @()
    if ($includeTarget.PSObject.Properties.Name -contains "allowedPasskeyProfiles")
    {
        $allowedPasskeyProfiles = @($includeTarget.allowedPasskeyProfiles)
    }
    if ($includeTarget.id -eq "all_users")
    {
        $allUsersIncludeTarget = $includeTarget
        $allUsersAllowedProfiles = $allowedPasskeyProfiles
        $updatedIncludeTargets += @{
            TargetType             = "group"
            Id                     = "all_users"
            IsRegistrationRequired = $includeTarget.isRegistrationRequired
            AllowedPasskeyProfiles = @($defaultPasskeyProfileId)
        }
    }
    elseif ($configureSecurePasskeyProfile -and $includeTarget.id -eq $keyAuthGroup.Id)
    {
        $keyAuthGroupIncludeTarget = $includeTarget
        $keyAuthGroupAllowedProfiles = $allowedPasskeyProfiles
        $updatedIncludeTargets += @{
            TargetType             = "group"
            Id                     = $includeTarget.id
            IsRegistrationRequired = $includeTarget.isRegistrationRequired
            AllowedPasskeyProfiles = @($securePasskeyProfileId)
        }
    }
    else
    {
        $updatedIncludeTargets += $includeTarget
    }
}
if (-not $allUsersIncludeTarget)
{
    $updatedIncludeTargets += @{
        TargetType             = "group"
        Id                     = "all_users"
        IsRegistrationRequired = $false
        AllowedPasskeyProfiles = @($defaultPasskeyProfileId)
    }
}
if ($configureSecurePasskeyProfile -and -not $keyAuthGroupIncludeTarget)
{
    $updatedIncludeTargets += @{
        TargetType             = "group"
        Id                     = $keyAuthGroup.Id
        IsRegistrationRequired = $false
        AllowedPasskeyProfiles = @($securePasskeyProfileId)
    }
}
$params = @{
    "@odata.type"                    = "#microsoft.graph.fido2AuthenticationMethodConfiguration"
    State                            = "enabled"
    IsSelfServiceRegistrationAllowed = $true
    PasskeyProfiles                  = $updatedPasskeyProfiles
    IncludeTargets                   = $updatedIncludeTargets
}
$dirty = $false
if ($Fido2AMC.State -ne "enabled")
{
    Write-Warning "  fido2 policy wasn't enabled. Enabling it now."
    $dirty = $true
}
else
{
    Write-Host "  fido2 policy was already enabled."
}
if ($Fido2AMC.AdditionalProperties.isSelfServiceRegistrationAllowed -ne $true)
{
    Write-Warning "  fido2 policy configuration isSelfServiceRegistrationAllowed wasn't enabled. Enabling it now."
    $dirty = $true
}
else
{
    Write-Host "  fido2 policy configuration isSelfServiceRegistrationAllowed was already enabled."
}
if ($defaultPasskeyProfile.attestationEnforcement -ne $attestationEnforcement)
{
    Write-Warning "  fido2 policy configuration attestationEnforcement wasn't set to $attestationEnforcement. Setting it now."
    $dirty = $true
}
else
{
    Write-Host "  fido2 policy configuration attestationEnforcement was already set to $attestationEnforcement."
}
$currentPasskeyTypes = @()
if ($null -ne $defaultPasskeyProfile.passkeyTypes)
{
    $currentPasskeyTypes = @(
        $defaultPasskeyProfile.passkeyTypes.ToString() -split "," |
            ForEach-Object { $_.Trim() } |
            Where-Object { $_ } |
            Sort-Object -Unique
    )
}
$desiredPasskeyTypes = @(
    $passkeyTypes -split "," |
        ForEach-Object { $_.Trim() } |
        Where-Object { $_ } | Sort-Object -Unique
)

if (Compare-Object -ReferenceObject $currentPasskeyTypes -DifferenceObject $desiredPasskeyTypes)
{
    Write-Warning "  fido2 policy configuration passkeyTypes wasn't set to $passkeyTypes. Setting it now."
    $dirty = $true
}
else
{
    Write-Host "  fido2 policy configuration passkeyTypes was already set to $passkeyTypes."
}
$currentKeyRestrictions = $defaultPasskeyProfile.keyRestrictions
if ($currentKeyRestrictions.isEnforced -ne $configureAllowedKeys)
{
    Write-Warning "  fido2 policy configuration keyRestrictions.isEnforced wasn't set to $configureAllowedKeys. Setting it now."
    $dirty = $true
}
else
{
    Write-Host "  fido2 policy configuration keyRestrictions.isEnforced was already set to $configureAllowedKeys."
}
if ($configureAllowedKeys)
{
    if ($currentKeyRestrictions.enforcementType -ne "allow")
    {
        Write-Warning "  fido2 policy configuration keyRestrictions.enforcementType wasn't set to allow. Setting it now."
        $dirty = $true
    }
    else
    {
        Write-Host "  fido2 policy configuration keyRestrictions.enforcementType was already set to allow."
    }
    $currentAaGuids = @(
        $currentKeyRestrictions.aaGuids |
            Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
            ForEach-Object { $_.ToString().ToLowerInvariant() } |
            Sort-Object -Unique
    )

    $aaGuidDifferences = Compare-Object `
        -ReferenceObject $currentAaGuids `
        -DifferenceObject $desiredAaGuids

    if ($aaGuidDifferences)
    {
        foreach ($difference in $aaGuidDifferences)
        {
            if ($difference.SideIndicator -eq "=>")
            {
                Write-Warning "  fido2 aaGuid $($difference.InputObject) was missing in the current passkey profile. Adding it now."
            }
            else
            {
                Write-Warning "  fido2 aaGuid $($difference.InputObject) is not configured in AlyaKeyAuthEnabledKeys. Removing it now."
            }
        }

        $dirty = $true
    }
    else
    {
        Write-Host "  fido2 policy configuration aaGuids was already configured correctly."
    }
}
if ($configureSecurePasskeyProfile)
{
    if (-not $securePasskeyProfile)
    {
        Write-Warning "  fido2 passkey profile '$securePasskeyProfileName' was missing. Adding it now."
        $dirty = $true
    }
    else
    {
        Write-Host "  fido2 passkey profile '$securePasskeyProfileName' was already existing."
        if ($securePasskeyProfile.attestationEnforcement -ne "registrationOnly")
        {
            Write-Warning "  fido2 secure passkey profile attestationEnforcement wasn't set to registrationOnly. Setting it now."
            $dirty = $true
        }
        else
        {
            Write-Host "  fido2 secure passkey profile attestationEnforcement was already set to registrationOnly."
        }
        $currentSecurePasskeyTypes = @()
        if ($null -ne $securePasskeyProfile.passkeyTypes)
        {
            $currentSecurePasskeyTypes = @(
                $securePasskeyProfile.passkeyTypes.ToString() -split "," |
                    ForEach-Object { $_.Trim() } |
                    Where-Object { $_ } |
                    Sort-Object -Unique
            )
        }
        if (Compare-Object -ReferenceObject $currentSecurePasskeyTypes -DifferenceObject @("deviceBound"))
        {
            Write-Warning "  fido2 secure passkey profile passkeyTypes wasn't set to deviceBound. Setting it now."
            $dirty = $true
        }
        else
        {
            Write-Host "  fido2 secure passkey profile passkeyTypes was already set to deviceBound."
        }
        $currentSecureKeyRestrictions = $securePasskeyProfile.keyRestrictions
        if ($currentSecureKeyRestrictions.isEnforced -ne $configureAllowedKeys)
        {
            Write-Warning "  fido2 secure passkey profile keyRestrictions.isEnforced wasn't set to $configureAllowedKeys. Setting it now."
            $dirty = $true
        }
        else
        {
            Write-Host "  fido2 secure passkey profile keyRestrictions.isEnforced was already set to $configureAllowedKeys."
        }
        if ($configureAllowedKeys)
        {
            $currentSecureAaGuids = @(
                $currentSecureKeyRestrictions.aaGuids |
                    Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                    ForEach-Object { $_.ToString().ToLowerInvariant() } |
                    Sort-Object -Unique
            )
            if (Compare-Object -ReferenceObject $currentSecureAaGuids -DifferenceObject $desiredAaGuids)
            {
                Write-Warning "  fido2 secure passkey profile aaGuids weren't configured correctly. Setting them now."
                $dirty = $true
            }
            else
            {
                Write-Host "  fido2 secure passkey profile aaGuids was already configured correctly."
            }
        }
    }
}
# Checking fido2 include targets
if (-not $allUsersIncludeTarget)
{
    Write-Warning "  fido2 include target 'all_users' was missing. Adding it now."
    $dirty = $true
}
elseif (Compare-Object -ReferenceObject @($allUsersAllowedProfiles) -DifferenceObject @($defaultPasskeyProfileId))
{
    Write-Warning "  fido2 include target 'all_users' wasn't restricted to the default passkey profile. Setting it now."
    $dirty = $true
}
else
{
    Write-Host "  fido2 include target 'all_users' was already restricted to the default passkey profile."
}
if ($configureSecurePasskeyProfile)
{
    if (-not $keyAuthGroupIncludeTarget)
    {
        Write-Warning "  fido2 include target for group '$AlyaKeyAuthEnabledGroupName' was missing. Adding it now."
        $dirty = $true
    }
    elseif (Compare-Object -ReferenceObject @($keyAuthGroupAllowedProfiles) -DifferenceObject @($securePasskeyProfileId))
    {
        Write-Warning "  fido2 include target for group '$AlyaKeyAuthEnabledGroupName' wasn't restricted to the secure passkey profile. Setting it now."
        $dirty = $true
    }
    else
    {
        Write-Host "  fido2 include target for group '$AlyaKeyAuthEnabledGroupName' was already restricted to the secure passkey profile."
    }
}
if ($dirty)
{
    Update-MgBetaPolicyAuthenticationMethodPolicyAuthenticationMethodConfiguration `
        -AuthenticationMethodConfigurationId $Fido2AMC.Id `
        -BodyParameter $params
}

# Checking authenticator policy
Write-Host "Checking authenticator policy" -ForegroundColor $CommandInfo
$params = @{
    "@odata.type" = "#microsoft.graph.microsoftAuthenticatorAuthenticationMethodConfiguration"
    State = "enabled"
    IsSoftwareOathEnabled = $true
    FeatureSettings = @{
        "@odata.type" = "#microsoft.graph.microsoftAuthenticatorFeatureSettings"
        DisplayAppInformationRequiredState = @{
            "@odata.type" = "microsoft.graph.authenticationMethodFeatureConfiguration"
            State = "enabled"
            IncludeTarget = @{ #TODO take it from actual value better?
                "@odata.type" = "#microsoft.graph.featureTarget"
                TargetType = "group"
                Id = "all_users"
            }
        }
        DisplayLocationInformationRequiredState = @{
            "@odata.type" = "microsoft.graph.authenticationMethodFeatureConfiguration"
            State = "enabled"
            IncludeTarget = @{ #TODO take it from actual value better?
                "@odata.type" = "#microsoft.graph.featureTarget"
                TargetType = "group"
                Id = "all_users"
            }
        }
    }
}
$dirty = $false
if ($MicrosoftAuthenticatorAMC.State -ne "enabled") {
    Write-Warning "  authenticator policy wasn't enabled. Enabling it now."
    $dirty = $true
} else {
    Write-Host "  authenticator policy was already enabled."
}
if ($MicrosoftAuthenticatorAMC.AdditionalProperties.featureSettings.displayAppInformationRequiredState.state -ne "enabled") {
    Write-Warning "  authenticator policy setting displayAppInformationRequiredState wasn't enabled. Enabling it now."
    $dirty = $true
} else {
    Write-Host "  authenticator policy setting displayAppInformationRequiredState was already enabled."
}
if ($MicrosoftAuthenticatorAMC.AdditionalProperties.featureSettings.displayLocationInformationRequiredState.state -ne "enabled") {
    Write-Warning "  authenticator policy setting displayLocationInformationRequiredState wasn't enabled. Enabling it now."
    $dirty = $true
} else {
    Write-Host "  authenticator policy setting displayLocationInformationRequiredState was already enabled."
}
if ($dirty) {
    Update-MgBetaPolicyAuthenticationMethodPolicyAuthenticationMethodConfiguration  `
        -AuthenticationMethodConfigurationId $MicrosoftAuthenticatorAMC.Id `
        -BodyParameter $params
}

# Checking SoftwareOath policy
Write-Host "Checking SoftwareOath policy" -ForegroundColor $CommandInfo
$state = "enabled"
if ($minimalConfig) {
    $state = "disabled"
}
$params = @{
    "@odata.type" = "#microsoft.graph.softwareOathAuthenticationMethodConfiguration"
    State = $state
}
$dirty = $false
if ($SoftwareOathAMC.State -ne $state) {
    Write-Warning "  SoftwareOath policy wasn't $($state). Updating it now."
    $dirty = $true
} else {
    Write-Host "  SoftwareOath policy was already $($state)."
}
if ($dirty) {
    Update-MgBetaPolicyAuthenticationMethodPolicyAuthenticationMethodConfiguration  `
        -AuthenticationMethodConfigurationId $SoftwareOathAMC.Id `
        -BodyParameter $params
}

# Checking HardwareOath policy
Write-Host "Checking HardwareOath policy" -ForegroundColor $CommandInfo
$state = "enabled"
if ($minimalConfig) {
    $state = "disabled"
}
$params = @{
    "@odata.type" = "#microsoft.graph.hardwareOathAuthenticationMethodConfiguration"
    State = $state
}
$dirty = $false
if ($HardwareOathAMC.State -ne $state) {
    Write-Warning "  HardwareOath policy wasn't $($state). Updating it now."
    $dirty = $true
} else {
    Write-Host "  HardwareOath policy was already $($state)."
}
if ($dirty) {
    Update-MgBetaPolicyAuthenticationMethodPolicyAuthenticationMethodConfiguration  `
        -AuthenticationMethodConfigurationId $HardwareOathAMC.Id `
        -BodyParameter $params
}

# Checking sms policy
Write-Host "Checking sms policy" -ForegroundColor $CommandInfo
$state = "enabled"
if ($minimalConfig -or -not $unsecureConfig) {
    $state = "disabled"
}
$params = @{
    "@odata.type" = "#microsoft.graph.smsAuthenticationMethodConfiguration"
    State = $state
}
$dirty = $false
if ($SmsAMC.State -ne $state) {
    Write-Warning "  sms policy wasn't $($state). Updating it now."
    $dirty = $true
} else {
    Write-Host "  sms policy was already $($state)."
}
if ($dirty) {
    Update-MgBetaPolicyAuthenticationMethodPolicyAuthenticationMethodConfiguration  `
        -AuthenticationMethodConfigurationId $SmsAMC.Id `
        -BodyParameter $params
}

# Checking voice policy
Write-Host "Checking voice policy" -ForegroundColor $CommandInfo
$params = @{
    "@odata.type" = "#microsoft.graph.voiceAuthenticationMethodConfiguration"
    State = $state
    IsOfficePhoneAllowed = $true
}
$dirty = $false
if ($VoiceAMC.State -ne $state) {
    Write-Warning "  voice policy wasn't $($state). Updating it now."
    $dirty = $true
} else {
    Write-Host "  voice policy was already $($state)."
}
if ($state -eq "enabled") {
    if ($VoiceAMC.AdditionalProperties.isOfficePhoneAllowed -ne $true) {
        Write-Warning "  voice policy setting isOfficePhoneAllowed wasn't enabled. Enabling it now."
        $dirty = $true
    } else {
        Write-Host "  voice policy setting isOfficePhoneAllowed was already enabled."
    }
}
if ($dirty) {
    Update-MgBetaPolicyAuthenticationMethodPolicyAuthenticationMethodConfiguration  `
        -AuthenticationMethodConfigurationId $VoiceAMC.Id `
        -BodyParameter $params
}

# Checking SystemCredentialPreferences exludes non mfa groups
if ($conditionalAccessEnabled)
{
    Write-Host "Checking SystemCredentialPreferences" -ForegroundColor $CommandInfo
    if ($authenticationMethodPolicy.SystemCredentialPreferences.State -ne "disabled") {
        $exlMfaDefaultsGroup = $null
        $mfaDisabledGroup = $null
        if ($null -ne $AlyaNoMfaDefaultsGroupName -and $AlyaNoMfaDefaultsGroupName -ne "PleaseSpecify") {
            $exlMfaDefaultsGroup = @(Get-MgBetaGroup -Filter "displayName eq '$AlyaNoMfaDefaultsGroupName'") | Select-Object -First 1
            if (-Not $exlMfaDefaultsGroup)
            {
                $exlMfaDefaultsGroup = New-MgBetaGroup -Description "Users of this group do not get security defaults" -DisplayName $AlyaNoMfaDefaultsGroupName -GroupTypes @() -MailNickname $AlyaNoMfaDefaultsGroupName -MailEnabled:$false -SecurityEnabled:$true
                if (-Not $exlMfaDefaultsGroup)
                {
                    throw "Group `$AlyaNoMfaDefaultsGroupName='$AlyaNoMfaDefaultsGroupName' could not be created!"
                }
            }
        }
        if ($null -ne $AlyaMfaDisabledGroupName -and $AlyaMfaDisabledGroupName -ne "PleaseSpecify") {
            $mfaDisabledGroup = @(Get-MgBetaGroup -Filter "displayName eq '$AlyaMfaDisabledGroupName'") | Select-Object -First 1
            if (-Not $mfaDisabledGroup)
            {
                $mfaDisabledGroup = New-MgBetaGroup -Description "Users of this group do not get MFA prompts" -DisplayName $AlyaMfaDisabledGroupName -GroupTypes @() -MailNickname $AlyaMfaDisabledGroupName -MailEnabled:$false -SecurityEnabled:$true
                if (-Not $mfaDisabledGroup)
                {
                    throw "Group `$AlyaMfaDisabledGroupName='$AlyaMfaDisabledGroupName' could not be created!"
                }
            }
        }
        if ($null -ne $exlMfaDefaultsGroup -and $null -ne $mfaDisabledGroup)
        {
            $exlMfaDefaultsGroupMembers = $null
            try
            {
                $exlMfaDefaultsGroupMembers = @(Get-MgBetaGroupMember -GroupId $exlMfaDefaultsGroup.Id -All -ErrorAction Stop)
            }
            catch
            {
                Write-Warning "  Could not read members of group '$($exlMfaDefaultsGroup.DisplayName)' ($($_.Exception.Message)). Continuing without membership check."
            }
            if ($null -ne $exlMfaDefaultsGroupMembers)
            {
                if (@($exlMfaDefaultsGroupMembers).Count -eq 0)
                {
                    Write-Warning "  Group '$($exlMfaDefaultsGroup.DisplayName)' has no members."
                }
                $isMember = @($exlMfaDefaultsGroupMembers | Where-Object { $_.Id -eq $mfaDisabledGroup.Id })
                if (-Not $isMember)
                {
                    Write-Host "  Adding group '$($mfaDisabledGroup.DisplayName)' as member to group '$($exlMfaDefaultsGroup.DisplayName)'" -ForegroundColor $CommandInfo
                    try
                    {
                        $null = New-MgBetaGroupMember -GroupId $exlMfaDefaultsGroup.Id -DirectoryObjectId $mfaDisabledGroup.Id -ErrorAction Stop
                    }
                    catch
                    {
                        Write-Warning "  Could not add group '$($mfaDisabledGroup.DisplayName)' as member to group '$($exlMfaDefaultsGroup.DisplayName)' ($($_.Exception.Message)). Continuing."
                    }
                }
                else
                {
                    Write-Host "  Group '$($mfaDisabledGroup.DisplayName)' is already a member of group '$($exlMfaDefaultsGroup.DisplayName)'" -ForegroundColor $CommandInfo
                }
            }
        }
        if ($null -eq $exlMfaDefaultsGroup)
        {
            $exlMfaDefaultsGroup = $mfaDisabledGroup
        }
        if ($null -ne $exlMfaDefaultsGroup)
        {
            $params = @{
                SystemCredentialPreferences = @{
                    ExcludeTargets = @(@{
                        "@odata.type" = "#microsoft.graph.featureTarget"
                        Id = $exlMfaDefaultsGroup.Id
                        TargetType = "group"
                    })
                }
            }
            Update-MgBetaPolicyAuthenticationMethodPolicy -BodyParameter $params
        }
        else
        {
            Write-Warning "No group to exlude!"
        }
    }

}

# Checking migration state
Write-Host "Checking migration state" -ForegroundColor $CommandInfo
if ($authenticationMethodPolicy.policyMigrationState -ne "migrationComplete") {
    Write-Warning "Please migrate to authentication policies!"
}

# Checking Authentication strengths
Write-Host "Checking Authentication strengths" -ForegroundColor $CommandInfo
$asPolicies = Get-MgBetaPolicyAuthenticationStrengthPolicy
$prmfaPolicy = $asPolicies | Where-Object { $_.DisplayName -eq "Phishing-resistant MFA" }
if (-Not $prmfaPolicy)
{
    throw "Authentication strengths 'Phishing-resistant MFA' not found!"
}
$prmfatapPolicyName = "Phishing-resistant MFA or TAP"
$prmfatapPolicy = $asPolicies | Where-Object { $_.DisplayName -eq $prmfatapPolicyName }
if (-Not $prmfatapPolicy)
{
    Write-Warning "  Authentication strength '$prmfatapPolicyName' not found. Creating it now."
    $prmfaPolicy.AllowedCombinations += "temporaryAccessPassOneTime"
    $params = @{
        DisplayName = $prmfatapPolicyName
        Description = "Include authentication methods that are phishing-resistant and the Temporary Access Pass (TAP)"
        AllowedCombinations = $prmfaPolicy.AllowedCombinations
        CombinationConfigurations = $prmfaPolicy.CombinationConfigurations
        PolicyType = $prmfaPolicy.PolicyType
        RequirementsSatisfied = $prmfaPolicy.RequirementsSatisfied
    }
    New-MgBetaPolicyAuthenticationStrengthPolicy -BodyParameter $params
}

# Stopping Transcript
Stop-Transcript

# SIG # Begin signature block
# MII2OwYJKoZIhvcNAQcCoII2LDCCNigCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCD3nPum4DiwnFCJ
# Ll1epp5EXhme82X/S6KGNhG39tt5OqCCFIswggWiMIIEiqADAgECAhB4AxhCRXCK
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
# KwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIO/ZlEOl
# Bg62s+YWbnulRyjEM19EDM8OV80Q426B9TlsMA0GCSqGSIb3DQEBAQUABIICAFs5
# em88/nHVNXcPgxe8+zOv6yaGFEYjm1KzGZFX/F4WQMJ0knL/PWat+dIbgDKkQ+6y
# wbt7YPigzJRgANQCdI3rbLCfz1fsUPYb6KWcnJtlx+vQLodT3TkjoUtjjBkN5b23
# DoXQVlDO4dGawSiNG/WNtuOj8FNWW6l8f8T0jzi2wQotyy771b38YVPocNZNUMak
# fQt/I4h9FaIX3kGk7eFeGtzzK9g/PSWzDRoRTs2YeXbcYAsr0jj0DI8dg290ydZr
# sv9LpuKYmpVQGQYPcTeSdnRYSVyik95wgMe7+mds6RkL0xudEmscl9ildvZcLmdv
# oH21ho7CiQJKCOWKena6SSTdNHqXUs8Oqj6rK5B+35HHev9ApOa6zWNCH0/iGGq4
# GvT48vlNFlWqDzIMzH2QYu0ZB4mg8OqVi3b5ocflMUMJIOC9bN4n7yoPd1tB4XEn
# /LoxVfkLSDk3N5TUxX5xdnacP/sKU79ONDfIBHU0udJJnqHfpL1Ju+oA6z0NQFtz
# BG8Wef6ONcqhxPHjtUaslkQY54p21HN5M+uwGabz9QQGV69rPJDuUZnw/1gfOcwQ
# bTdRaqEaPEmDYa2C45aBlRj7lXZlM4D2p9EGCCxe+oqBxk/lCzMmUUi3W58bGaAE
# gY6e4kijc/N4BbLKBOB4XLkaXsp0WG1pWmoafeuZoYId7TCCHekGCisGAQQBgjcD
# AwExgh3ZMIId1QYJKoZIhvcNAQcCoIIdxjCCHcICAQMxDTALBglghkgBZQMEAgIw
# geQGCyqGSIb3DQEJEAEEoIHUBIHRMIHOAgEBBgsrBgEEAaAyAgMCAjAxMA0GCWCG
# SAFlAwQCAQUABCC9AxnLcD34STKN58JvKlu/Xa3oPLa6NNcfk4T0SIRkFwIUZISS
# BdDjEqzcAAZ6t+ObJgI5HccYDzIwMjYxMjAxMDc0NDQwWjADAgEBoF2kWzBZMQsw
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
# BDEyBDC2QmhJT3PFAyGw5m6QuZIG2Na8MXkFO0Vm65PJt/dwO8ikk6FUdsUEjHss
# Rt15GBwwgbQGCyqGSIb3DQEJEAIvMYGkMIGhMIGeMIGbBCCghDHv7c8v8oswvL+j
# UVXYRDXjMG40Mj0WjWCq88NCFDB3MGKkYDBeMQswCQYDVQQGEwJCRTEZMBcGA1UE
# ChMQR2xvYmFsU2lnbiBudi1zYTE0MDIGA1UEAxMrR2xvYmFsU2lnbiBPZmZsaW5l
# IFI0NSBUaW1lc3RhbXBpbmcgQ0EgMjAyNQIRAIbdZlhVqkp1Nz9GwRvGNnowDQYJ
# KoZIhvcNAQEMBQAEggGAmQjfT/C1oJzKGKrVf6OvE/KoC1sP7j5FrGK0MhYj4jqT
# xZRC6zb+PQ4cwofveNdMAuPTvepgNySdBZcxt5waJjZxd19RuwCtNjGfSpvMt3M4
# fMPhQ8jbu/eEluX6OgBpfINWYJ0MyrpfINxlkCGQjdSgayllcrLfTvB3sALH2c7j
# T0KlswpUjryBRzS+WV1ubF9iBtZraHrXwPLO5qenbeWYXgrAypA92teKlZJOeOE3
# /pIPAwNn175oMbKBeFvZVdjeVJa/Ws9xPKZvJJcttz8prZsp6LSYP503zzAXxJqH
# pLkX1k4dM7pia94Bh9KNVGnE83JloP5W4gB29btqOVoOUsuEup28FcVuVtOafeU4
# 6+DV4yPu1Z+s7gx6HYkgguJ3W7nbWUpuW3hmnLVYiYvlIR44fg3CvKS8H8HV75If
# JqlWUAA1tHGjg3ToCVwHYlbVedO1Mg590Qh2yiVb2z5o4I+5gubUhexjV3aE2rjr
# D1zRDOm9ObSzlDICm/t1
# SIG # End signature block
