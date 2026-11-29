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
    25.09.2025 Konrad Brunner       Initial Version
    06.02.2026 Konrad Brunner       Added powershell documentation
    16.09.2026 Konrad Brunner       Use Get-CurrentAzAdPrincipal to support service principal logins
    27.10.2026 Konrad Brunner       Certificate creation via OpenSSL on Unix platforms
    26.11.2026 Konrad Brunner       Added ExactApplicationName parameter to use the application name as passed (no M365 prefix)

#>

<#
.SYNOPSIS
Creates or updates a registered Azure AD application and its service principal with required permissions, authentication credentials, and optional Exchange Online RBAC configuration.

.DESCRIPTION
The Create-RegisteredApplication.ps1 script automates the process of creating and configuring a registered application in Azure Active Directory. It checks for required modules, establishes authenticated sessions with Azure and Microsoft Graph, and ensures that the specified application exists with the correct configuration. Depending on the provided parameters, it can assign secret or certificate-based authentication, register required resource access permissions, assign administrative consent, and configure Exchange Online RBAC access for a specific user. Additionally, the script integrates with Azure Key Vault for storing or generating certificates and secrets necessary for secure authentication.

.PARAMETER ApplicationName
Specifies the name of the Azure AD application to create or update.

.PARAMETER ExactApplicationName
If set to $true, the ApplicationName is used exactly as passed and the M365 company name prefix logic is skipped. Defaults to $false.

.PARAMETER AssignKeyAuth
If specified, assigns a client secret authentication method and stores the secret in Azure Key Vault.

.PARAMETER AssignCertAuth
If specified, assigns a certificate-based authentication method using a certificate stored or created in Azure Key Vault.

.PARAMETER RequiredResourceAccess
An optional object specifying required API permissions for the application.

.PARAMETER SetRequiredResourceAccessForContacts
If specified, configures the application with Microsoft Graph permissions necessary for reading and writing contacts.

.PARAMETER SetRequiredResourceAccessForGuestManagement
If specified, configures the application with Microsoft Graph permissions necessary for managing guest users.

.PARAMETER SetExchangeRbacForUPN
If specified, configures Exchange Online RBAC access for the provided UPN by creating the necessary Exchange service principal and role assignments.

.PARAMETER PublicClientRedirectUri
Specifies the redirect URI for public client applications.

.PARAMETER SignInAudience
Defines the application’s sign-in audience. Defaults to "AzureADMyOrg".

.PARAMETER IdentifierUri
Optional unique identifier URI for the application. If not provided, a default based on the tenant name and a unique GUID is generated.

.INPUTS
None. This script does not accept pipeline input.

.OUTPUTS
None. The script outputs status messages to the console and writes a detailed log file to the configured logging location.

.EXAMPLE
PS> .\Create-RegisteredApplication.ps1 -ApplicationName "MyApp" -AssignCertAuth -SetRequiredResourceAccessForGuestManagement

.EXAMPLE
PS> .\Create-RegisteredApplication.ps1 -ApplicationName "myFoundryApp" -ExactApplicationName $true

.NOTES
Copyright          : (c) Alya Consulting, 2019-2026
Author             : Konrad Brunner
License            : GNU General Public License v3.0 or later (https://www.gnu.org/licenses/gpl-3.0.txt)
Base Configuration : https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration.
#>

[CmdletBinding()]
Param(
    [Parameter(Mandatory=$true)]
    [string]$ApplicationName = $null,
    [bool]$ExactApplicationName = $false,
    [switch]$AssignKeyAuth,
    [switch]$AssignCertAuth,
    [object]$RequiredResourceAccess = $null,
    [switch]$SetRequiredResourceAccessForContacts,
    [switch]$SetRequiredResourceAccessForGuestManagement,
    [string]$SetExchangeRbacForUPN = $null,
    [switch]$SetExchangeRbacForTenant,
    [string]$PublicClientRedirectUri = $null,
    [string]$SignInAudience = "AzureADMyOrg",
    [string]$IdentifierUri = $null
)

# Loading configuration
. $PSScriptRoot\..\..\01_ConfigureEnv.ps1

# Starting Transcript
Start-Transcript -Path "$($AlyaLogs)\scripts\aad\Create-RegisteredApplication-$($AlyaTimeString).log" -IncludeInvocationHeader -Force | Out-Null

# Constants
$KeyVaultName = "$($AlyaNamingPrefix)keyv$($AlyaResIdMainKeyVault)"
$KeyVaultResourceGroupName = "$($AlyaNamingPrefix)resg$($AlyaResIdMainInfra)"
if (-Not $ExactApplicationName)
{
    if (-Not $ApplicationName.StartsWith($AlyaCompanyNameShortM365))
    {
        $ApplicationName = "$($AlyaCompanyNameShortM365)$($ApplicationName)"
    }
}

# Checks
if (-Not [string]::IsNullOrWhiteSpace($SetExchangeRbacForUPN) -and $SetExchangeRbacForTenant)
{
    throw "You cannot set both Exchange RBAC for a specific UPN and for the tenant at the same time."
}

# Checking modules
Write-Host "Checking modules" -ForegroundColor $CommandInfo
Install-ModuleIfNotInstalled "Az.Accounts"
Install-ModuleIfNotInstalled "Az.Resources"
Install-ModuleIfNotInstalled "Az.KeyVault"
Install-ModuleIfNotInstalled "Microsoft.Graph.Authentication"
Install-ModuleIfNotInstalled "Microsoft.Graph.Beta.Applications"
Install-ModuleIfNotInstalled "Microsoft.Graph.Beta.Identity.SignIns"
if (-Not [string]::IsNullOrWhiteSpace($SetExchangeRbacForUPN) -or $SetExchangeRbacForTenant)
{
    Install-ModuleIfNotInstalled "ExchangeOnlineManagement"
}

# Logins
LoginTo-Az -SubscriptionName $AlyaSubscriptionName
LoginTo-MgGraph -Scopes @("Directory.Read.All","AppRoleAssignment.ReadWrite.All","Application.ReadWrite.All","DelegatedPermissionGrant.ReadWrite.All")

# =============================================================
# Azure stuff
# =============================================================

Write-Host "`n`n=====================================================" -ForegroundColor $CommandInfo
Write-Host "Automation | Create-RegisteredApplication | AZURE" -ForegroundColor $CommandInfo
Write-Host "=====================================================`n" -ForegroundColor $CommandInfo

# Getting context
$Context = Get-AzContext
if (-Not $Context)
{
    Write-Error "Can't get Az context! Not logged in?" -ErrorAction Continue
    Exit 1
}

if ($AssignKeyAuth  -or $AssignCertAuth)
{

    # Checking KeyVault ressource group
    Write-Host "Checking KeyVault ressource group for keyvault" -ForegroundColor $CommandInfo
    $ResGrpKeyVault = Get-AzResourceGroup -Name $KeyVaultResourceGroupName -ErrorAction SilentlyContinue
    if (-Not $ResGrpKeyVault)
    {
        throw "KeyVault Ressource Group not found. Please create the Ressource Group $KeyVaultResourceGroupName"
    }

    # Checking key vault
    Write-Host "Checking key vault" -ForegroundColor $CommandInfo
    $KeyVault = Get-AzKeyVault -ResourceGroupName $KeyVaultResourceGroupName -VaultName $KeyVaultName -ErrorAction SilentlyContinue
    if (-Not $KeyVault)
    {
        throw "Key Vault not found. Please create the Key Vault $KeyVaultName"
    }

    # Setting own key vault access
    Write-Host "Setting own key vault access" -ForegroundColor $CommandInfo
    $user = Get-CurrentAzAdPrincipal
    if ($KeyVault.EnableRbacAuthorization)
    {
        $RoleAssignment = Get-AzRoleAssignment -RoleDefinitionName "Key Vault Administrator" -ObjectId $user.Id -Scope $KeyVault.ResourceId -ErrorAction SilentlyContinue | Where-Object { $_.Scope -eq $KeyVault.ResourceId }
        $Retries = 0;
        While ($null -eq $RoleAssignment -and $Retries -le 6)
        {
            $RoleAssignment = New-AzRoleAssignment -RoleDefinitionName "Key Vault Administrator" -ObjectId $user.Id -Scope $KeyVault.ResourceId -ErrorAction SilentlyContinue
            Start-Sleep -s 10
            $RoleAssignment = Get-AzRoleAssignment -RoleDefinitionName "Key Vault Administrator" -ObjectId $user.Id -Scope $KeyVault.ResourceId -ErrorAction SilentlyContinue | Where-Object { $_.Scope -eq $KeyVault.ResourceId }
            $Retries++;
        }
        if ($Retries -gt 6)
        {
            throw "Was not able to set role assigment 'Key Vault Administrator' for user $($user.Id) on scope $($KeyVault.ResourceId)"
        }
    }
    else
    {
        Set-AzKeyVaultAccessPolicy -VaultName $KeyVault.VaultName -ObjectId $user.Id -PermissionsToCertificates "All" -PermissionsToSecrets "All" -PermissionsToKeys "All" -PermissionsToStorage "All" -ErrorAction Continue
    }

}

# Checking application
Write-Host "Checking application" -ForegroundColor $CommandInfo
$MgApplication = Get-MgBetaApplication -Filter "DisplayName eq '$ApplicationName'" -Property "*"
if (-Not $MgApplication)
{
    Write-Warning "App not found. Creating the App $ApplicationName"

    #Creating application and service principal
    Write-Host "Creating application and service principal"
    if (-Not $IdentifierUri)
    {
        $KeyId = [Guid]::NewGuid()
        $IdentifierUri = "http://$AlyaTenantName/$KeyId"
    }
    $MgApplication = New-MgBetaApplication -DisplayName $ApplicationName `
        -SignInAudience $SignInAudience `
        -IdentifierUris $IdentifierUri
    $MgServicePrincipal = New-MgBetaServicePrincipal -AppId $MgApplication.AppId
}
else
{
    Write-Warning "Application found."
    $MgServicePrincipal = Get-MgBetaServicePrincipal -Filter "AppId eq '$($MgApplication.AppId)'"
}

# Checking public client redirect uri
if ($PublicClientRedirectUri)
{
    Write-Host "Checking public client redirect uri" -ForegroundColor $CommandInfo
    Update-MgBetaApplication -ApplicationId $MgApplication.Id -PublicClient @{
        RedirectUris = @($PublicClientRedirectUri)
    }
}

# Merging ressource access
Write-Host "Merging ressource access" -ForegroundColor $CommandInfo
$MgApp = Get-MgBetaApplication -ApplicationId $MgApplication.Id -Property "RequiredResourceAccess"
if (-Not $RequiredResourceAccess)
{
    $RequiredResourceAccess = $MgApp.RequiredResourceAccess
}
else
{
    foreach($AppPermission in $MgApp.RequiredResourceAccess)
    {
        $ExistingAppPermission = $RequiredResourceAccess | Where-Object { $_.ResourceAppId -eq $AppPermission.ResourceAppId }
        if ($ExistingAppPermission)
        {
            foreach($access in $AppPermission.ResourceAccess)
            {
                if ($ExistingAppPermission.ResourceAccess | Where-Object { $_.Id -eq $access.Id } )
                {
                    Write-Host "  $($access.Id) permission already exists"
                }
                else
                {
                    Write-Host "  Adding $($access.Id) permission"
                    $ExistingAppPermission.ResourceAccess += @{
                        Id = $GuestPermission.Id
                        Type = "Role"
                    }
                }
            }
        }
        else
        {
            Write-Host "  Adding $_.ResourceAppId app permissions"
            $RequiredResourceAccess += @{
                ResourceAppId = $AppPermission.ResourceAppId
                ResourceAccess = $AppPermission.ResourceAccess
            }
        }
    }
}

function Merge-ApplicationPermission($GraphApp, $Permission, $RequiredResourceAccess)
{
    $GuestPermission = $GraphApp.AppRoles | Where-Object {$_.Value -eq $Permission -and $_.AllowedMemberTypes -contains "Application"} | Select-Object -First 1
    if (-Not $GuestPermission)
    {
        throw "Can't find $Permission permission in Microsoft Graph application"
    }

    $ExistingAppPermission = $RequiredResourceAccess | Where-Object { $_.ResourceAppId -eq $GraphApp.AppId }
    if ($ExistingAppPermission)
    {
        if ($ExistingAppPermission.ResourceAccess | Where-Object { $_.Id -eq $GuestPermission.Id } )
        {
            Write-Host "  $Permission permission already exists"
        }
        else
        {
            Write-Host "  Adding $Permission permission"
            $ExistingAppPermission.ResourceAccess += @{
                Id = $GuestPermission.Id
                Type = "Role"
            }
        }
    }
    else
    {
        Write-Host "  Adding $Permission permission"
        $RequiredResourceAccess += @{
            ResourceAppId = $GraphApp.AppId
            ResourceAccess = @(@{
                Id = $GuestPermission.Id
                Type = "Role"
            })
        }
    }
}

#Granting permissions
if ($RequiredResourceAccess -or $SetRequiredResourceAccessForContacts -or $SetRequiredResourceAccessForGuestManagement)
{
    Write-Host "Granting permissions" -ForegroundColor $CommandInfo

    # Microsoft Graph App
    $GraphApp = Get-MgBetaServicePrincipal -Filter "DisplayName eq 'Microsoft Graph'" -Property "*" | Select-Object -First 1
    if (-Not $GraphApp)
    {
        throw "Can't find Microsoft Graph application"
    }
    
    if ($SetRequiredResourceAccessForGuestManagement)
    {
        Merge-ApplicationPermission -GraphApp $GraphApp -Permission "User.Invite.All" -RequiredResourceAccess $RequiredResourceAccess
        Merge-ApplicationPermission -GraphApp $GraphApp -Permission "User.ReadWrite.All" -RequiredResourceAccess $RequiredResourceAccess
        Merge-ApplicationPermission -GraphApp $GraphApp -Permission "User.ReadWrite.CrossCloud" -RequiredResourceAccess $RequiredResourceAccess
    }

    if ($SetRequiredResourceAccessForContacts)
    {
        Merge-ApplicationPermission -GraphApp $GraphApp -Permission "Contacts.ReadWrite" -RequiredResourceAccess $RequiredResourceAccess
    }

    $params = @{
        RequiredResourceAccess = $RequiredResourceAccess
    }
    Update-MgBetaApplication -ApplicationId $MgApplication.Id -BodyParameter $params

    # Waiting for admin consent
    $tmp = Get-MgBetaApplication -ApplicationId $MgApplication.Id -Property "RequiredResourceAccess"
    while ($tmp.RequiredResourceAccess.Count -lt 1)
    {
        Start-Sleep -Seconds 10
        $tmp = Get-MgBetaApplication -ApplicationId $MgApplication.Id -Property "RequiredResourceAccess"
    }
    Start-Sleep -Seconds 60 # Looks like there is some time issue for admin consent #TODO 60 seconds enough

    #Admin consent
    Write-Host "Setting principal admin consent" -ForegroundColor $CommandInfo
    $servicePrincipalId = $MgServicePrincipal.Id
    foreach($resourceAccess in $RequiredResourceAccess)
    {
        $appId = $resourceAccess.ResourceAppId
        $app = Get-MgBetaServicePrincipal -Filter "AppId eq '$appId'" -Property "*"
        $perms = $resourceAccess.ResourceAccess
        $scopes = ($app.PublishedPermissionScopes | Where-Object { $_.Id -in $perms.Id }).Value -join " "
        if ($scopes -and @($scopes).Count -gt 0)
        {
            try {
                New-MgBetaOauth2PermissionGrant -ClientId $servicePrincipalId -ConsentType "AllPrincipals" -ResourceId $app.Id -Scope $scopes -ExpiryTime ([DateTime]::MaxValue)
            }
            catch {
                Write-Error $_.Exception -ErrorAction Continue
                Write-Warning "Principal admin consent was not working. Please check in portal if principal admin consent was given to application '$servicePrincipalId'!"
            }
        }
        foreach($perm in ($perms | Where-Object { $_.Type -eq "Role" }))
        {
            $extAss = Get-MgBetaServicePrincipalAppRoleAssignment -ServicePrincipalId $servicePrincipalId -All | Where-Object { $_.ResourceId -eq $app.Id -and $_.AppRoleId -eq $perm.Id }
            if (-Not $extAss)
            {
                try {
                    New-MgBetaServicePrincipalAppRoleAssignment -ServicePrincipalId $servicePrincipalId -PrincipalId $servicePrincipalId -ResourceId $app.Id -AppRoleId $perm.Id
                }
                catch {
                    Write-Error $_.Exception -ErrorAction Continue
                    Write-Warning "Principal admin consent was not working. Please check in portal if principal admin consent was given to application '$servicePrincipalId'!"
                }
            }
        }
    }
}

if ($AssignCertAuth)
{
    try
    {

        # Checking azure key vault certificate
        Write-Host "Checking azure key vault certificate" -ForegroundColor $CommandInfo
        $AzureCertifcateAssetName = "$($ApplicationName)Certificate"
        $AzureKeyVaultCertificate = Get-AzKeyVaultCertificate -VaultName $KeyVaultName -Name $AzureCertifcateAssetName -ErrorAction SilentlyContinue
        if (-Not $AzureKeyVaultCertificate)
        {
            Write-Warning "Key Vault certificate not found or needs update. Creating the certificate $AzureCertifcateAssetName"
            $SelfSignedCertNoOfMonthsUntilExpired = 120
            $SelfSignedCertPlainPassword = "-"+[Guid]::NewGuid().ToString()+"]"
            $PfxCertPathForRunAsAccount = Join-Path $env:TEMP ($AzureCertifcateAssetName + ".pfx")
            $CerPassword = ConvertTo-SecureString $SelfSignedCertPlainPassword -AsPlainText -Force
            if ($AlyaIsPsUnix)
            {
                $KeyPath = Join-Path $env:TEMP ($AzureCertifcateAssetName + ".key")
                $CerCertPath = Join-Path $env:TEMP ($AzureCertifcateAssetName + ".cer")
                try
                {
                    # OpenSSL works with days for -days.
                    # This makes the runtime match AddMonths($SelfSignedCertNoOfMonthsUntilExpired) as closely as possible.
                    $NotBefore = (Get-Date).AddDays(-1)
                    $NotAfter = (Get-Date).AddMonths($SelfSignedCertNoOfMonthsUntilExpired)
                    $ValidDays = [Math]::Ceiling(($NotAfter - $NotBefore).TotalDays)

                    # Create private key and self-signed certificate
                    & openssl req `
                        -x509 `
                        -newkey rsa:2048 `
                        -keyout $KeyPath `
                        -out $CerCertPath `
                        -sha256 `
                        -days $ValidDays `
                        -nodes `
                        -subj "/CN=$AzureCertifcateAssetName"

                    if ($LASTEXITCODE -ne 0)
                    {
                        throw "Failed to create self-signed certificate using OpenSSL"
                    }

                    # Export certificate and private key as PFX/PKCS#12
                    & openssl pkcs12 `
                        -export `
                        -out $PfxCertPathForRunAsAccount `
                        -inkey $KeyPath `
                        -in $CerCertPath `
                        -name $AzureCertifcateAssetName `
                        -passout "pass:$SelfSignedCertPlainPassword"

                    if ($LASTEXITCODE -ne 0)
                    {
                        throw "Failed to export certificate to PFX using OpenSSL"
                    }
                }
                finally
                {
                    Remove-Item $KeyPath -Force -ErrorAction SilentlyContinue
                    Remove-Item $CerCertPath -Force -ErrorAction SilentlyContinue
                }
            }
            else
            {
                $Cert = New-SelfSignedCertificate -Subject "CN=$AzureCertifcateAssetName" -CertStoreLocation Cert:\CurrentUser\My `
                                    -KeyExportPolicy Exportable -Provider "Microsoft Enhanced RSA and AES Cryptographic Provider" `
                                    -NotBefore (Get-Date).AddDays(-1) -NotAfter (Get-Date).AddMonths($SelfSignedCertNoOfMonthsUntilExpired) -HashAlgorithm SHA256
                Export-PfxCertificate -Cert ("Cert:\CurrentUser\My\" + $Cert.Thumbprint) -FilePath $PfxCertPathForRunAsAccount -Password $CerPassword -Force | Write-Verbose
            }
            Clear-Variable -Name "SelfSignedCertPlainPassword" -Force -ErrorAction SilentlyContinue
            $AzureKeyVaultCertificate = Import-AzKeyVaultCertificate -VaultName $KeyVaultName -Name $AzureCertifcateAssetName -FilePath $PfxCertPathForRunAsAccount -Password $CerPassword
            $AzureKeyVaultCertificate = Get-AzKeyVaultCertificate -VaultName $KeyVaultName -Name $AzureCertifcateAssetName
            Remove-Item -Path $PfxCertPathForRunAsAccount -Force -ErrorAction SilentlyContinue | Out-Null
        }

        #Exporting certificate
        Write-Host "Exporting certificate" -ForegroundColor $CommandInfo
        $PfxCertPathForRunAsAccount = Join-Path $env:TEMP ($AzureCertifcateAssetName + ".pfx")
        $PfxCertPlainPasswordForRunAsAccount = "A-" + [Guid]::NewGuid().ToString().Substring(0, 8) + "-C"
        #Getting the certificate 
        $CertificateRetrieved = Get-AzKeyVaultSecret -VaultName $KeyVaultName -Name $AzureCertifcateAssetName
        $CertificateBytes = [System.Convert]::FromBase64String(($CertificateRetrieved.SecretValue | Foreach-Object { [System.Net.NetworkCredential]::new("", $_).Password }))
        $CertCollection = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
        $CertCollection.Import($CertificateBytes, $null, [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable)
        #Export the .pfx file 
        $ProtectedCertificateBytes = $CertCollection.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pkcs12, $PfxCertPlainPasswordForRunAsAccount)
        [System.IO.File]::WriteAllBytes($PfxCertPathForRunAsAccount, $ProtectedCertificateBytes)
        #Read the .pfx file 
        $PfxCert = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList @($PfxCertPathForRunAsAccount, $PfxCertPlainPasswordForRunAsAccount)
        $CerKeyValue = [System.Convert]::ToBase64String($PfxCert.GetRawCertData())
        $CerThumbprint = [System.Convert]::ToBase64String($PfxCert.GetCertHash())
        $CerStartDate = $PfxCert.NotBefore
        $CerEndDate = $PfxCert.NotAfter

        # Checking application credential
        Write-Host "Checking application credential" -ForegroundColor $CommandInfo
        $AppCredential = Get-AzADAppCredential -ApplicationId $MgApplication.AppId -ErrorAction SilentlyContinue | Where-Object { $_.Type -eq "AsymmetricX509Cert" -or $_.Type -eq "Symmetric" }
        if (-Not $AppCredential)
        {
            Write-Host "  Not found" -ForegroundColor $CommandWarning
            $AppCredential = New-AzADAppCredential -ApplicationId $MgApplication.AppId -CustomKeyIdentifier $CerThumbprint -CertValue $CerKeyValue -StartDate $CerStartDate -EndDate $CerEndDate 
        }
        else
        {
            if ([System.Convert]::ToBase64String($AppCredential.CustomKeyIdentifier) -ne $CerThumbprint)
            {
                Write-Host "  Updating"
                Remove-AzADAppCredential -ObjectId $MgApplication.Id -KeyId $AppCredential.KeyId
                $AppCredential = New-AzADAppCredential -ApplicationId $MgApplication.AppId -CustomKeyIdentifier $CerThumbprint -CertValue $CerKeyValue -StartDate $CerStartDate -EndDate $CerEndDate 
            }
            else
            {
                Write-Host "  Found"
            }
        }
    }
    catch
    {
        Write-Error $_
        throw
    }
    finally
    {
        #Removing exported certificate
        Remove-Item -Path $PfxCertPathForRunAsAccount -Force -ErrorAction SilentlyContinue | Out-Null
    }

}

if ($AssignKeyAuth)
{
    # Checking application key
    Write-Host "Checking application key" -ForegroundColor $CommandInfo
    $keyIdentifier = ([Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes("KeyVault $KeyVaultName")))
    $AppCredential = Get-AzADAppCredential -ApplicationId $MgApplication.AppId -ErrorAction SilentlyContinue | Where-Object { [Convert]::ToBase64String($_.CustomKeyIdentifier) -eq $keyIdentifier }
    if (-Not $AppCredential)
    {
        Write-Host "  Not found" -ForegroundColor $CommandWarning
	    $startDate = (Get-Date)
	    $endDate = (Get-Date).AddYears(2)
	    $AppCredential = New-AzADAppCredential -ApplicationId $MgApplication.AppId -CustomKeyIdentifier $keyIdentifier -StartDate $startDate -EndDate $endDate

        # Checking azure key vault key
        Write-Host "Checking azure key vault key" -ForegroundColor $CommandInfo
        $AzureKeyAssetName = "$($ApplicationName)Key"
        $AzureKeyVaultKey = Get-AzKeyVaultSecret -VaultName $KeyVaultName -Name $AzureKeyAssetName -ErrorAction SilentlyContinue
        if (-Not $AzureKeyVaultKey)
        {
            $PasswordSec = ConvertTo-SecureString $AppCredential.SecretText -AsPlainText -Force
            $AzureKeyVaultKey = Set-AzKeyVaultSecret -VaultName $KeyVaultName -Name $AzureKeyAssetName -SecretValue $PasswordSec
        }
    }
    else
    {
        Write-Host "  Found"
    }
}

if (-Not [string]::IsNullOrWhiteSpace($SetExchangeRbacForUPN) -or $SetExchangeRbacForTenant)
{
    try {
        LoginTo-EXO
    }
    catch {
        Write-Error $_.Exception -ErrorAction Continue
        LogoutFrom-EXOandIPPS
        LoginTo-EXO
    }

    # Checking exchange service principal
    Write-Host "Checking exchange service principal" -ForegroundColor $CommandInfo
    $ExServPrinc = Get-ServicePrincipal -Identity $ApplicationName -ErrorAction SilentlyContinue
    if (-Not $ExServPrinc)
    {
        Write-Warning "Exchange service principal not found. Creating the exchange service principal $ApplicationName"
        $ExServPrinc = New-ServicePrincipal -AppId $MgApplication.AppId -ObjectId $MgServicePrincipal.id -DisplayName $ApplicationName
        $ExServPrinc = Get-ServicePrincipal -Identity $ApplicationName -ErrorAction SilentlyContinue
    }

    if (-Not [string]::IsNullOrWhiteSpace($SetExchangeRbacForUPN))
    {
        # Checking exchange management scope
        Write-Host "Checking exchange management scope" -ForegroundColor $CommandInfo
        $ExManScope = Get-ManagementScope -Identity $ApplicationName -ErrorAction SilentlyContinue
        if (-Not $ExManScope)
        {
            Write-Warning "Exchange management scope not found. Creating the exchange management scope $ApplicationName"
            $ExManScope = New-ManagementScope -Name $ApplicationName -RecipientRestrictionFilter "userPrincipalName -eq '$SetExchangeRbacForUPN'"
            $ExManScope = Get-ManagementScope -Identity $ApplicationName
        }

        # # Checking exchange management ROLE GROUP
        # $RoleGroupName = "RoleGroup-$ApplicationName"
        # Write-Host "Checking Role Group: $RoleGroupName" -ForegroundColor $CommandInfo
        # $RoleGroup = Get-RoleGroup -Identity $RoleGroupName -ErrorAction SilentlyContinue
        # if (-Not $RoleGroup)
        # {
        #     Write-Warning "Role Group not found. Creating Role Group tied to scope $ApplicationName"
        #     $RoleGroup = New-RoleGroup -Name $RoleGroupName `
        #                                -Roles @("Application Exchange Full Access", "Application SMTP.SendAsApp") `
        #                                -CustomRecipientWriteScope $ApplicationName
        # }

        # # Checking exchange management ROLE GROUP membership
        # Write-Host "Checking exchange management ROLE GROUP membership" -ForegroundColor $CommandInfo
        # $IsMember = Get-RoleGroupMember -Identity $RoleGroupName | Where-Object { ($_.Name -eq $ExServPrinc.AppId) -or ($_.DisplayName -eq $ApplicationName) }
        # if (-Not $IsMember)
        # {
        #     Write-Warning "Adding Service Principal to Role Group..."
        #     # Wir fügen den Service Principal über seine AppId hinzu
        #     Add-RoleGroupMember -Identity $RoleGroupName -Member $ExServPrinc.AppId | Out-Null
        # }

        # Add-RecipientPermission -Identity $SetExchangeRbacForUPN -Trustee $MgApplication.Id -AccessRights SendAs -Confirm:$false
        # Add-MailboxPermission -Identity $SetExchangeRbacForUPN -User $MgApplication.Id -AccessRights FullAccess -InheritanceType All -Automapping $false

        # Checking exchange management scope assignment Full Access
        Write-Host "Checking exchange management scope assignment Full Access" -ForegroundColor $CommandInfo
        $ExRolAss = Get-ManagementRoleAssignment | Where-Object { $_.Role -eq "Application Exchange Full Access" -and $_.App -eq $MgApplication.AppId -and $_.CustomResourceScope -eq $ApplicationName }
        if (-Not $ExRolAss)
        {
            Write-Warning "Exchange management scope assignment not found. Creating the exchange management scope assignment $ApplicationName"
            $ExRolAss = New-ManagementRoleAssignment -App $MgApplication.AppId -Role "Application Exchange Full Access" -CustomResourceScope $ApplicationName
            $ExRolAss = Get-ManagementRoleAssignment | Where-Object { $_.Role -eq "Application Exchange Full Access" -and $_.App -eq $MgApplication.AppId -and $_.CustomResourceScope -eq $ApplicationName }
        }

        # Checking exchange management scope assignment SMTP.SendAsApp
        Write-Host "Checking exchange management scope assignment SMTP.SendAsApp" -ForegroundColor $CommandInfo
        $ExRolAss = Get-ManagementRoleAssignment | Where-Object { $_.Role -eq "Application SMTP.SendAsApp" -and $_.App -eq $MgApplication.AppId -and $_.CustomResourceScope -eq $ApplicationName }
        if (-Not $ExRolAss)
        {
            Write-Warning "Exchange management scope assignment not found. Creating the exchange management scope assignment $ApplicationName"
            $ExRolAss = New-ManagementRoleAssignment -App $MgApplication.AppId -Role "Application SMTP.SendAsApp" -CustomResourceScope $ApplicationName
            $ExRolAss = Get-ManagementRoleAssignment | Where-Object { $_.Role -eq "Application SMTP.SendAsApp" -and $_.App -eq $MgApplication.AppId -and $_.CustomResourceScope -eq $ApplicationName }
        }

        # Testing access rights
        Write-Host "Testing access rights" -ForegroundColor $CommandInfo
        Test-ServicePrincipalAuthorization -Resource $SetExchangeRbacForUPN -Identity $ApplicationName
    }

    if ($SetExchangeRbacForTenant)
    {

        # # Checking exchange management ROLE GROUP
        # $RoleGroupName = "RoleGroup-$ApplicationName"
        # Write-Host "Checking Role Group: $RoleGroupName" -ForegroundColor $CommandInfo
        # $RoleGroup = Get-RoleGroup -Identity $RoleGroupName -ErrorAction SilentlyContinue
        # if (-Not $RoleGroup)
        # {
        #     Write-Warning "Role Group not found. Creating Role Group tied to scope $ApplicationName"
        #     $RoleGroup = New-RoleGroup -Name $RoleGroupName `
        #                                -Roles @("Application Exchange Full Access", "Application SMTP.SendAsApp")
        # }

        # # Checking exchange management ROLE GROUP membership
        # Write-Host "Checking exchange management ROLE GROUP membership" -ForegroundColor $CommandInfo
        # $IsMember = Get-RoleGroupMember -Identity $RoleGroupName | Where-Object { ($_.Name -eq $ExServPrinc.AppId) -or ($_.DisplayName -eq $ApplicationName) }
        # if (-Not $IsMember)
        # {
        #     Write-Warning "Adding Service Principal to Role Group..."
        #     # Wir fügen den Service Principal über seine AppId hinzu
        #     Add-RoleGroupMember -Identity $RoleGroupName -Member $ExServPrinc.AppId | Out-Null
        # }

        # Checking exchange assignment Full Access
        Write-Host "Checking exchange assignment Full Access" -ForegroundColor $CommandInfo
        $ExRolAss = Get-ManagementRoleAssignment | Where-Object { $_.Role -eq "Application Exchange Full Access" -and $_.App -eq $MgApplication.AppId -and $_.CustomResourceScope -eq $null }
        if (-Not $ExRolAss)
        {
            Write-Warning "Exchange assignment not found. Creating the exchange assignment $ApplicationName"
            $ExRolAss = New-ManagementRoleAssignment -App $MgApplication.AppId -Role "Application Exchange Full Access"
            $ExRolAss = Get-ManagementRoleAssignment | Where-Object { $_.Role -eq "Application Exchange Full Access" -and $_.App -eq $MgApplication.AppId -and $_.CustomResourceScope -eq $null }
        }

        # Checking exchange assignment SMTP.SendAsApp
        Write-Host "Checking exchange assignment SMTP.SendAsApp" -ForegroundColor $CommandInfo
        $ExRolAss = Get-ManagementRoleAssignment | Where-Object { $_.Role -eq "Application SMTP.SendAsApp" -and $_.App -eq $MgApplication.AppId -and $_.CustomResourceScope -eq $null }
        if (-Not $ExRolAss)
        {
            Write-Warning "Exchange assignment not found. Creating the exchange assignment $ApplicationName"
            $ExRolAss = New-ManagementRoleAssignment -App $MgApplication.AppId -Role "Application SMTP.SendAsApp"
            $ExRolAss = Get-ManagementRoleAssignment | Where-Object { $_.Role -eq "Application SMTP.SendAsApp" -and $_.App -eq $MgApplication.AppId -and $_.CustomResourceScope -eq $null }
        }

        # Testing access rights
        Write-Host "Testing access rights" -ForegroundColor $CommandInfo
        Test-ServicePrincipalAuthorization -Resource $Context.Account.Id -Identity $ApplicationName

    }

}

# Stopping Transcript
Stop-Transcript

# SIG # Begin signature block
# MII2OwYJKoZIhvcNAQcCoII2LDCCNigCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBaXiskMEkEODfb
# c7zLHBg/m39s7foy/UpVYeoZS85QXqCCFIswggWiMIIEiqADAgECAhB4AxhCRXCK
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
# KwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIJ6neGNR
# 7omOyq1623HRmcJtuzDdJkMKBlcXiZrVZhupMA0GCSqGSIb3DQEBAQUABIICALWb
# zHHSaVBP6GUcnmT+C/tcF2VYZ+0AUsNRpsjDqfuPL7c7hm/8LYdUDqTRH+yIbeKA
# kBhVHZEd/SVP/lSHx78eFRHp7sCuZHU1PScS2B7UydOXcRQsWiXEMnLO3lB747A6
# c/g5V48nzTJy/yABCHrc6SEXxh1+HNSkzSrH344so1XcqzoaPO5v3UhcUATPHWuf
# A33sizFU3UcquGOCuIgkxN5DpyVi3qaez1If24gcGSJXWrK5dSUryUW/G5qN9Btt
# ZMisBoeoPPTT9Wl1rm6KuTyo/mOi+D8+ARV+nWlGom5hsxLYJZ+QZC8N3zAvY9bA
# xmin3vymmKRXER40gTTzDNZVScyAufSS2kKMaFx+n5WfSwXng5glmemUO/NSxkRo
# 8+Yv8L2psa7iD3usWdst5mrSidvoFp2tc2nWwjZ87Jpr8y2TLhem10Cq95u/gFjg
# zzHDdtoTBCECJbxNh/p+E6J/K9SGv+Ry5GwzPgutJAgUF9pna2ZO7xm3LLLbJqzN
# 3F6Wt4ZkumJlTwozZeUJq7c5r3oG0uvTSTMOZoWo3ToHJlTPsDX2OZD68WCyVEW+
# EIELXs+cMC4A4bO3V0VJcfpk8vYQH+aklB0JwRGqX7mYC/1nK/H2gfbsnQ3Z7tiL
# P7t/2BZSvxDlKlP76CHkwZ+SwVW9S7UtTFvJNjAvoYId7TCCHekGCisGAQQBgjcD
# AwExgh3ZMIId1QYJKoZIhvcNAQcCoIIdxjCCHcICAQMxDTALBglghkgBZQMEAgIw
# geQGCyqGSIb3DQEJEAEEoIHUBIHRMIHOAgEBBgsrBgEEAaAyAgMCAjAxMA0GCWCG
# SAFlAwQCAQUABCA6Br71otDLzGyyfTZKI88o6tra9nmJ0B57xKKohKYhqwIUDUji
# gkwe91QIu26PM+xd0JOo02IYDzIwMjYxMDI4MTA0MjE3WjADAgEBoF2kWzBZMQsw
# CQYDVQQGEwJCRTEZMBcGA1UEChMQR2xvYmFsU2lnbiBudi1zYTEvMC0GA1UEAxMm
# R2xvYmFsc2lnbiBSNDUgVFNBIGZvciBDb2RlU2lnbiAyMDI1MTCgghlgMIIGijCC
# BHKgAwIBAgIRAIRyP8GVzBbx2yui9mDfK+QwDQYJKoZIhvcNAQEMBQAwXjELMAkG
# A1UEBhMCQkUxGTAXBgNVBAoTEEdsb2JhbFNpZ24gbnYtc2ExNDAyBgNVBAMTK0ds
# b2JhbFNpZ24gT2ZmbGluZSBSNDUgVGltZXN0YW1waW5nIENBIDIwMjUwHhcNMjUx
# MDE1MDcyNTA0WhcNMzcwMTEwMDAwMDAwWjBZMQswCQYDVQQGEwJCRTEZMBcGA1UE
# ChMQR2xvYmFsU2lnbiBudi1zYTEvMC0GA1UEAxMmR2xvYmFsc2lnbiBSNDUgVFNB
# IGZvciBDb2RlU2lnbiAyMDI1MTAwggGiMA0GCSqGSIb3DQEBAQUAA4IBjwAwggGK
# AoIBgQDRSo2hjYZASCijCQSc2RMQPPKojE/xf4Uija2JnsJ7Snl2gDoxKjQ9HcU6
# rVD8pgy1sBKdVxtLLFhY3gzY/PA2iwIs6ZzCnxshtjShsN1RyzRrzc4Fq+0xQx6q
# ADUMn96mqHE/0ok53DPbmpBkkUDytGM79nQfw9WVymYgA+TkbA0/QOmPNNJIZ6Cj
# X0t3wJfhL0caiXthBBMEWKxT5v2U7ZRbCq/DVDXA9oX1iFVBVaBpx57MLL00nyHu
# x0InYS7Rr54M3tNhm7+0maxpyTFa51uY1PHtTJMup/l3RGooQ5YweCH2hDoUNwKO
# C7QkFbklhPdq27EXkueg8qLOnRDmVO1r+B1yMAbl6QuV0L+OPB1SKBAPpmIFklmJ
# 0SoibbUqxsTzejjdI+ywQLUcXilogwKWsJ46h6wjlU5AVqT7FEBYzWCTt6hf7SLQ
# bPGs02Ba8oaaNfo0SL+aApN94luEB/wuE1lgptrckLzbQlCp56OgkAJYpqYuui+T
# fueCIU0CAwEAAaOCAcYwggHCMA4GA1UdDwEB/wQEAwIHgDAWBgNVHSUBAf8EDDAK
# BggrBgEFBQcDCDAMBgNVHRMBAf8EAjAAMB0GA1UdDgQWBBQy+tPhB2gnkGsI0j8d
# PIxlNigGGTAfBgNVHSMEGDAWgBR3AjsBMQ8edHfDSMjDB2NViKU7ojCBpQYIKwYB
# BQUHAQEEgZgwgZUwQgYIKwYBBQUHMAGGNmh0dHA6Ly9vY3NwLmdsb2JhbHNpZ24u
# Y29tL2dzb2ZmbGluZXI0NXRpbWVzdGFtcGNhMjAyNTBPBggrBgEFBQcwAoZDaHR0
# cDovL3NlY3VyZS5nbG9iYWxzaWduLmNvbS9jYWNlcnQvZ3NvZmZsaW5lcjQ1dGlt
# ZXN0YW1wY2EyMDI1LmNydDBKBgNVHR8EQzBBMD+gPaA7hjlodHRwOi8vY3JsLmds
# b2JhbHNpZ24uY29tL2dzb2ZmbGluZXI0NXRpbWVzdGFtcGNhMjAyNS5jcmwwVgYD
# VR0gBE8wTTAIBgZngQwBBAIwQQYJKwYBBAGgMgEeMDQwMgYIKwYBBQUHAgEWJmh0
# dHBzOi8vd3d3Lmdsb2JhbHNpZ24uY29tL3JlcG9zaXRvcnkvMA0GCSqGSIb3DQEB
# DAUAA4ICAQCOrnCmj0eGkYpuniz6/WFm91s6KjnhkMKYlbcftgpMBtlhysVniEOf
# BvhcvoFQw4AOHG9NRVvZpkBnag5Dt1HM3Jg21gRVCBwFyP1ET8IDxoflYx5OD4SC
# NLHs6vCg6rFkNT81v9Zy8u0xXy3WboN5iK/SbTmLGqCrAGJihLLrfIhvddwVrdBy
# iHteLxgjugT6JQogCSoBF2JqmH0ZBCl515btbTuWZLrQUs5vvl2o98Mdju9yyJRW
# LzPVcUkRk9d8xBBi638FBOAuo3fcyThGcne7wUOa+TghhwIHbZ3pxTYpgo5cCxEZ
# sH8EXwiTUTwHf0qesssg/2XdcGH7s0AR4TyOJ2QnAayYOAM/XOBxNzURQg4mhMdP
# L/F8VCMKj3koJaVcx2akh0B82le/aBU8q2Oa++OwOwiHF5e+f9m+yhyYbwGSogWI
# V3hgRl+VyKrch8gv35FHr/cVz8n0/CPGRXGiYJZ7P1wOOgYdkMD2iDKVYQby5Ix/
# xCB0/lSKLnqEoFezfmnCJbGgACVswMsxhJEUjtxEcQc9afalne+IOts0v/yCRikJ
# snmVbS0x50Dk2OH+VCiU9s/XyzgfC7WzrtQ5diIdc2Ksi3JMTJm4a0LiEIZWitD5
# +6PokOkQ8+35TsHOwUhs87I/yyJjlIZpAV4Of1/JN8bWVB3Edm4WzjCCBqAwggSI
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
# NDUgVGltZXN0YW1waW5nIENBIDIwMjUCEQCEcj/BlcwW8dsrovZg3yvkMAsGCWCG
# SAFlAwQCAqCCAUEwGgYJKoZIhvcNAQkDMQ0GCyqGSIb3DQEJEAEEMCsGCSqGSIb3
# DQEJNDEeMBwwCwYJYIZIAWUDBAICoQ0GCSqGSIb3DQEBDAUAMD8GCSqGSIb3DQEJ
# BDEyBDDlupJhsFumRgGjSgyDyngwXKyaVfs8Wtw+S1Ywpdg2n676wfb0DYTdFDQK
# oXGKeY0wgbQGCyqGSIb3DQEJEAIvMYGkMIGhMIGeMIGbBCCDKtcuUj/erIP6RpS8
# 58bMJhdkiChmVmWIyK3KOoOFUTB3MGKkYDBeMQswCQYDVQQGEwJCRTEZMBcGA1UE
# ChMQR2xvYmFsU2lnbiBudi1zYTE0MDIGA1UEAxMrR2xvYmFsU2lnbiBPZmZsaW5l
# IFI0NSBUaW1lc3RhbXBpbmcgQ0EgMjAyNQIRAIRyP8GVzBbx2yui9mDfK+QwDQYJ
# KoZIhvcNAQEMBQAEggGAoyR4WeYt9UxUP4ds5iso67oWfoHj4Eh+3axtdds13fS0
# h2Y4v3YHxXQ43V2X/yXHcTdJXekK5iXD3QYh++FvcygMN9yeyURieRKsSnvIAw8o
# Aq2r/W1oV1F5bFyVmuBm2t5jF4AM+vKM0p+pV0hP6U6qstoHUMeRI6uXynBq1vg4
# aGE0FDVv0GvwD5nBI3HIcBvsd5ti6MolY9CQoq3OqokKL+o6K5mN+8pbEXVSIak6
# gnTiqNrDMbsyfAuKCgwDYmS4gMzsGOS4bNao9S6mTtD/Gy3CCTOrjLk2hegzI9EE
# nlQff1cUOM4+PwZ6pUhDcefNNDvj1c4mYt9G8bhMNwFQUKX9H4RRPWOQXkafs0AS
# eLZIuy0n4y19s7Su+TvSpit/qS3Y6vnKDQkey0Sq9I/jiL/e6sf2dOglw/6ndBk2
# GSYeKqGXU9NxMe+QXWLa/JwyGf/DVkb5mX9Yambju09cjw46F011LJVA5CbOFth4
# Wgy0wN+HBgmkD0R3SJX6
# SIG # End signature block
