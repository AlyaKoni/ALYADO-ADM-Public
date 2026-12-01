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
    25.11.2022 Konrad Brunner       Initial Version
    25.04.2023 Konrad Brunner       Switched to Graph
    04.08.2023 Konrad Brunner       Browser parameter
    06.02.2026 Konrad Brunner       Added powershell documentation
    18.10.2026 Konrad Brunner       Ensured TEMP is set (null on Linux)
    18.10.2026 Konrad Brunner       Removed final pause (automated setup)
    26.10.2026 Konrad Brunner       Create default branding via Graph PATCH (Accept-Language: 0)
    24.11.2026 Konrad Brunner       Create default branding via initial en-US localization (auto-provisions default), then PATCH

#>

<#
.SYNOPSIS
Configures Microsoft 365 company branding and Azure AD organizational settings for the tenant.

.DESCRIPTION
The Set-CompanyBranding.ps1 script automates the configuration of Microsoft 365 tenant branding using Microsoft Graph API. It connects to Microsoft Graph, updates organization-level information such as privacy contact and technical notification emails, and sets Azure Active Directory branding across multiple localizations. The script also supports uploading background images, logos, and favicons for the organization's branding. It can optionally use a Selenium browser instance for manual branding updates when automated updates fail.

.PARAMETER seleniumBrowser
An optional Selenium browser object. If provided, the script will use this browser for navigation instead of launching a new instance. If not provided, the script attempts to use a globally defined browser or launches a new Chrome browser using Get-SeleniumChromeBrowser.

.INPUTS
None. The script relies on predefined environment variables from the Alya Base Configuration.

.OUTPUTS
This script does not return objects. It produces logs and informational output to the console and writes a transcript file containing the execution details.

.EXAMPLE
PS> .\Set-CompanyBranding.ps1
Runs the script and configures company branding using a new or existing Selenium browser instance if required.

PS> .\Set-CompanyBranding.ps1 -seleniumBrowser $browser
Runs the script and configures company branding using the provided Selenium browser instance.

.NOTES
Copyright          : (c) Alya Consulting, 2019-2026
Author             : Konrad Brunner
License            : GNU General Public License v3.0 or later (https://www.gnu.org/licenses/gpl-3.0.txt)
Base Configuration : https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration.
#>

[CmdletBinding()]
Param(
    [Parameter(Mandatory=$false)]
	[object]$browser = $null
)

# Reading configuration
. $PSScriptRoot\..\..\01_ConfigureEnv.ps1
if ([string]::IsNullOrWhiteSpace($env:TEMP))
{
    $env:TEMP = [System.IO.Path]::GetTempPath()
}

# Starting Transcript
Start-Transcript -Path "$($AlyaLogs)\scripts\tenant\Set-CompanyBranding-$($AlyaTimeString).log" | Out-Null

# Checking modules
Write-Host "Checking modules" -ForegroundColor $CommandInfo
Install-ModuleIfNotInstalled "Microsoft.Graph.Authentication"
Install-ModuleIfNotInstalled "Microsoft.Graph.Beta.Identity.DirectoryManagement"

# Logins
LoginTo-MgGraph -Scopes @("Organization.ReadWrite.All","OrganizationalBranding.ReadWrite.All")

# =============================================================
# Azure stuff
# =============================================================

Write-Host "`n`n=====================================================" -ForegroundColor $CommandInfo
Write-Host "Tenant | Set-CompanyBranding | Azure" -ForegroundColor $CommandInfo
Write-Host "=====================================================`n" -ForegroundColor $CommandInfo

# Getting organisation
Write-Host "Getting organisation" -ForegroundColor $CommandInfo
$org = Get-MgBetaOrganization -OrganizationId $AlyaTenantId
$org | Format-List

# Setting organisation info
Write-Host "Setting organisation info" -ForegroundColor $CommandInfo
Update-MgBetaOrganization -OrganizationId $AlyaTenantId `
    -MarketingNotificationEmails @($AlyaGeneralInformEmail) `
    -PrivacyProfile @{
        contactEmail = $AlyaPrivacyEmail
        statementUrl = $AlyaPrivacyUrl
    } `
    -TechnicalNotificationMails @($AlyaSupportEmail)

# Getting act azure branding
Write-Host "Getting act branding" -ForegroundColor $CommandInfo
$branding = $null
try
{
    $branding = Get-MgBetaOrganizationBranding -OrganizationId $AlyaTenantId
} catch
{
    try
    {
        # Creating default branding via Graph: the default object (id "0") cannot be created
        # directly (POST id=0 -> 400 InvalidValue; PATCH -> 404 while absent). Creating a real
        # localization auto-provisions the default branding; the default values are then
        # patched via header "Accept-Language: 0". Verified on ALYA 24.11.2026.
        Write-Warning "Branding does not exist, creating default branding via Graph"
        $initLocalePayload = @{
            id               = "en-US"
            backgroundColor  = $AlyaAzureBrandingBackgroundColor
            signInPageText   = $AlyaAzureBrandingSignInPageTextEn
            usernameHintText = $AlyaAzureBrandingUsernameHintTextEn
        } | ConvertTo-Json
        Invoke-MgGraphRequest -Method POST -Uri "$AlyaGraphEndpoint/beta/organization/$AlyaTenantId/branding/localizations" `
            -Body $initLocalePayload |
            Out-Null
        $brandingPayload = @{
            backgroundColor  = $AlyaAzureBrandingBackgroundColor
            signInPageText   = $AlyaAzureBrandingSignInPageTextDefault
            usernameHintText = $AlyaAzureBrandingUsernameHintTextDefault
        } | ConvertTo-Json
        Invoke-MgGraphRequest -Method PATCH -Uri "$AlyaGraphEndpoint/beta/organization/$AlyaTenantId/branding" `
            -Headers @{ "Accept-Language" = "0" } `
            -Body $brandingPayload |
            Out-Null
        $branding = Get-MgBetaOrganizationBranding -OrganizationId $AlyaTenantId
    } catch
    {
        Write-Warning $_
        Write-Warning "Creating default branding via Graph failed: $($_.Exception.Message)"
        Write-Warning "Please create default branding on the following page"
        Write-Warning "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/LoginTenantBranding"
        if (-Not $browser) {
            Start-Process "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/LoginTenantBranding"
        } else {
            $browser.Url =  "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/LoginTenantBranding"
        }
        pause
        $branding = Get-MgBetaOrganizationBranding -OrganizationId $AlyaTenantId
    }
}

# Setting azure branding
Write-Host "Setting branding" -ForegroundColor $CommandInfo
Update-MgBetaOrganizationBranding -OrganizationId $AlyaTenantId `
      -BackgroundColor $AlyaAzureBrandingBackgroundColor `
      -SignInPageText $AlyaAzureBrandingSignInPageTextDefault `
      -UsernameHintText $AlyaAzureBrandingUsernameHintTextDefault

$locs = Get-MgBetaOrganizationBrandingLocalization -OrganizationId $AlyaTenantId
$locDef = $locs | Where-Object { $_.Id -eq 0 }
$locEn = $locs | Where-Object { $_.Id -eq "en-US" }
$locDe = $locs | Where-Object { $_.Id -eq "de-de" }
$locFr = $locs | Where-Object { $_.Id -eq "fr-FR" }
$locIt = $locs | Where-Object { $_.Id -eq "it-IT" }
if ($locEn)
{
    Update-MgBetaOrganizationBrandingLocalization -OrganizationId $AlyaTenantId -OrganizationalBrandingLocalizationId "en-US" `
        -BackgroundColor $AlyaAzureBrandingBackgroundColor `
        -SignInPageText $AlyaAzureBrandingSignInPageTextEn `
        -UsernameHintText $AlyaAzureBrandingUsernameHintTextEn
}
else
{
    New-MgBetaOrganizationBrandingLocalization -OrganizationId $AlyaTenantId -Id "en-US" `
        -BackgroundColor $AlyaAzureBrandingBackgroundColor `
        -SignInPageText $AlyaAzureBrandingSignInPageTextEn `
        -UsernameHintText $AlyaAzureBrandingUsernameHintTextEn
}
if ($locDe)
{
    Update-MgBetaOrganizationBrandingLocalization -OrganizationId $AlyaTenantId -OrganizationalBrandingLocalizationId "de-de" `
        -BackgroundColor $AlyaAzureBrandingBackgroundColor `
        -SignInPageText $AlyaAzureBrandingSignInPageTextDe `
        -UsernameHintText $AlyaAzureBrandingUsernameHintTextDe
}
else
{
    New-MgBetaOrganizationBrandingLocalization -OrganizationId $AlyaTenantId -Id "de-de" `
        -BackgroundColor $AlyaAzureBrandingBackgroundColor `
        -SignInPageText $AlyaAzureBrandingSignInPageTextDe `
        -UsernameHintText $AlyaAzureBrandingUsernameHintTextDe
}
if ($locFr)
{
    Update-MgBetaOrganizationBrandingLocalization -OrganizationId $AlyaTenantId -OrganizationalBrandingLocalizationId "fr-FR" `
        -BackgroundColor $AlyaAzureBrandingBackgroundColor `
        -SignInPageText $AlyaAzureBrandingSignInPageTextFr `
        -UsernameHintText $AlyaAzureBrandingUsernameHintTextFr
}
else
{
    New-MgBetaOrganizationBrandingLocalization -OrganizationId $AlyaTenantId -Id "fr-FR" `
        -BackgroundColor $AlyaAzureBrandingBackgroundColor `
        -SignInPageText $AlyaAzureBrandingSignInPageTextFr `
        -UsernameHintText $AlyaAzureBrandingUsernameHintTextFr
}
if ($locIt)
{
    Update-MgBetaOrganizationBrandingLocalization -OrganizationId $AlyaTenantId -OrganizationalBrandingLocalizationId "it-IT" `
        -BackgroundColor $AlyaAzureBrandingBackgroundColor `
        -SignInPageText $AlyaAzureBrandingSignInPageTextIt `
        -UsernameHintText $AlyaAzureBrandingUsernameHintTextIt
}
else
{
    New-MgBetaOrganizationBrandingLocalization -OrganizationId $AlyaTenantId -Id "it-IT" `
        -BackgroundColor $AlyaAzureBrandingBackgroundColor `
        -SignInPageText $AlyaAzureBrandingSignInPageTextIt `
        -UsernameHintText $AlyaAzureBrandingUsernameHintTextIt
}

# Setting branding backgroundImage
Write-Host "Setting branding backgroundImage" -ForegroundColor $CommandInfo
if ([string]::IsNullOrEmpty($AlyaAzureBrandingBackgroundImage) -or $AlyaAzureBrandingBackgroundImage -eq "PleaseSpecify")
{
    Write-Host "No branding backgroundImage specified"
}
else
{
    $uplFile = $AlyaAzureBrandingBackgroundImage
    if ($AlyaAzureBrandingBackgroundImage.StartsWith("http"))
    {
        $fileName = Split-Path -Path $AlyaAzureBrandingBackgroundImage -Leaf
        $uplFile = Join-Path $env:TEMP $fileName
        if (Test-Path $uplFile) { Remove-Item -Path $uplFile -Force -ErrorAction SilentlyContinue }
        Invoke-WebRequestIndep -Uri $AlyaAzureBrandingBackgroundImage -OutFile $uplFile
    }
    try
    {
        # not working! Update-MgBetaOrganizationBranding -OrganizationId $AlyaTenantId -BackgroundImageInputFile $uplFile
        # not working! Set-MgBetaOrganizationBrandingBackgroundImage -OrganizationId $AlyaTenantId -InFile $uplFile
        Set-MgBetaOrganizationBrandingLocalizationBackgroundImage -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "en-US"
        Set-MgBetaOrganizationBrandingLocalizationBackgroundImage -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "de-de"
        Set-MgBetaOrganizationBrandingLocalizationBackgroundImage -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "fr-FR"
        Set-MgBetaOrganizationBrandingLocalizationBackgroundImage -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "it-IT"
        Set-MgBetaOrganizationBrandingLocalizationBackgroundImage -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "0"
    }
    catch
    {
        Write-Warning "Update-MgBetaOrganizationBranding still not working, please update backgroundImage by hand"
        Write-Warning "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/LoginTenantBranding"
        if (-Not $browser) {
            Start-Process "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/LoginTenantBranding"
        } else {
            $browser.Url =  "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/LoginTenantBranding"
        }
        pause
    }
    if ($uplFile -ne $AlyaAzureBrandingBackgroundImage) { Remove-Item -Path $uplFile -Force -ErrorAction SilentlyContinue }
}

# Setting branding squareLogo
Write-Host "Setting branding squareLogo" -ForegroundColor $CommandInfo
if ([string]::IsNullOrEmpty($AlyaAzureBrandingSquareLogo) -or $AlyaAzureBrandingSquareLogo -eq "PleaseSpecify")
{
    Write-Host "No branding squareLogo specified"
}
else
{
    $uplFile = $AlyaAzureBrandingSquareLogo
    if ($AlyaAzureBrandingSquareLogo.StartsWith("http"))
    {
        $fileName = Split-Path -Path $AlyaAzureBrandingSquareLogo -Leaf
        $uplFile = Join-Path $env:TEMP $fileName
        if (Test-Path $uplFile) { Remove-Item -Path $uplFile -Force -ErrorAction SilentlyContinue }
        Invoke-WebRequestIndep -Uri $AlyaAzureBrandingSquareLogo -OutFile $uplFile
    }
    try
    {
        # not working! Update-MgBetaOrganizationBranding -OrganizationId $AlyaTenantId -SquareLogoInputFile $uplFile
        # not working! Set-MgBetaOrganizationBrandingSquareLogo -OrganizationId $AlyaTenantId -InFile $uplFile
        Set-MgBetaOrganizationBrandingLocalizationSquareLogo -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "en-US"
        Set-MgBetaOrganizationBrandingLocalizationSquareLogo -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "de-de"
        Set-MgBetaOrganizationBrandingLocalizationSquareLogo -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "fr-FR"
        Set-MgBetaOrganizationBrandingLocalizationSquareLogo -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "it-IT"
        Set-MgBetaOrganizationBrandingLocalizationSquareLogo -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "0"
    }
    catch
    {
        Write-Warning "Update-MgBetaOrganizationBranding still not working, please update squareLogo by hand"
        Write-Warning "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/LoginTenantBranding"
        if (-Not $browser) {
            Start-Process "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/LoginTenantBranding"
        } else {
            $browser.Url =  "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/LoginTenantBranding"
        }
        pause
    }
    if ($uplFile -ne $AlyaAzureBrandingSquareLogo) { Remove-Item -Path $uplFile -Force -ErrorAction SilentlyContinue }
}

# Setting branding squareLogoDark
Write-Host "Setting branding squareLogoDark" -ForegroundColor $CommandInfo
if ([string]::IsNullOrEmpty($AlyaAzureBrandingSquareLogoDark) -or $AlyaAzureBrandingSquareLogoDark -eq "PleaseSpecify")
{
    Write-Host "No branding squareLogoDark specified"
}
else
{
    $uplFile = $AlyaAzureBrandingSquareLogoDark
    if ($AlyaAzureBrandingSquareLogoDark.StartsWith("http"))
    {
        $fileName = Split-Path -Path $AlyaAzureBrandingSquareLogoDark -Leaf
        $uplFile = Join-Path $env:TEMP $fileName
        if (Test-Path $uplFile) { Remove-Item -Path $uplFile -Force -ErrorAction SilentlyContinue }
        Invoke-WebRequestIndep -Uri $AlyaAzureBrandingSquareLogoDark -OutFile $uplFile
    }
    try
    {
        # not working! Update-MgBetaOrganizationBranding -OrganizationId $AlyaTenantId -SquareLogoDarkInputFile $uplFile
        # not working! Set-MgBetaOrganizationBrandingSquareLogoDark -OrganizationId $AlyaTenantId -InFile $uplFile
        Set-MgBetaOrganizationBrandingLocalizationSquareLogoDark -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "en-US"
        Set-MgBetaOrganizationBrandingLocalizationSquareLogoDark -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "de-de"
        Set-MgBetaOrganizationBrandingLocalizationSquareLogoDark -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "fr-FR"
        Set-MgBetaOrganizationBrandingLocalizationSquareLogoDark -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "it-IT"
        Set-MgBetaOrganizationBrandingLocalizationSquareLogoDark -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "0"
    }
    catch
    {
        Write-Warning "Update-MgBetaOrganizationBranding still not working, please update squareLogoDark by hand"
        Write-Warning "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/LoginTenantBranding"
        if (-Not $browser) {
            Start-Process "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/LoginTenantBranding"
        } else {
            $browser.Url =  "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/LoginTenantBranding"
        }
        pause
    }
    if ($uplFile -ne $AlyaAzureBrandingSquareLogoDark) { Remove-Item -Path $uplFile -Force -ErrorAction SilentlyContinue }
}

# Setting branding bannerLogo
Write-Host "Setting branding bannerLogo" -ForegroundColor $CommandInfo
if ([string]::IsNullOrEmpty($AlyaAzureBrandingBannerLogo) -or $AlyaAzureBrandingBannerLogo -eq "PleaseSpecify")
{
    Write-Host "No branding bannerLogo specified"
}
else
{
    $uplFile = $AlyaAzureBrandingBannerLogo
    if ($AlyaAzureBrandingBannerLogo.StartsWith("http"))
    {
        $fileName = Split-Path -Path $AlyaAzureBrandingBannerLogo -Leaf
        $uplFile = Join-Path $env:TEMP $fileName
        if (Test-Path $uplFile) { Remove-Item -Path $uplFile -Force -ErrorAction SilentlyContinue }
        Invoke-WebRequestIndep -Uri $AlyaAzureBrandingBannerLogo -OutFile $uplFile
    }
    try
    {
        # not working! Update-MgBetaOrganizationBranding -OrganizationId $AlyaTenantId -BannerLogoInputFile $uplFile
        # not working! Set-MgBetaOrganizationBrandingBannerLogo -OrganizationId $AlyaTenantId -InFile $uplFile
        Set-MgBetaOrganizationBrandingLocalizationBannerLogo -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "en-US"
        Set-MgBetaOrganizationBrandingLocalizationBannerLogo -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "de-de"
        Set-MgBetaOrganizationBrandingLocalizationBannerLogo -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "fr-FR"
        Set-MgBetaOrganizationBrandingLocalizationBannerLogo -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "it-IT"
        Set-MgBetaOrganizationBrandingLocalizationBannerLogo -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "0"
    }
    catch
    {
        Write-Warning "Update-MgBetaOrganizationBranding still not working, please update bannerLogo by hand"
        Write-Warning "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/LoginTenantBranding"
        if (-Not $browser) {
            Start-Process "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/LoginTenantBranding"
        } else {
            $browser.Url =  "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/LoginTenantBranding"
        }
        pause
    }
    if ($uplFile -ne $AlyaAzureBrandingBannerLogo) { Remove-Item -Path $uplFile -Force -ErrorAction SilentlyContinue }
}

# Setting branding favicon
Write-Host "Setting branding favicon" -ForegroundColor $CommandInfo
if ([string]::IsNullOrEmpty($AlyaAzureBrandingFavicon) -or $AlyaAzureBrandingFavicon -eq "PleaseSpecify")
{
    Write-Host "No branding favicon specified"
}
else
{
    $uplFile = $AlyaAzureBrandingFavicon
    if ($AlyaAzureBrandingFavicon.StartsWith("http"))
    {
        $fileName = Split-Path -Path $AlyaAzureBrandingFavicon -Leaf
        $uplFile = Join-Path $env:TEMP $fileName
        if (Test-Path $uplFile) { Remove-Item -Path $uplFile -Force -ErrorAction SilentlyContinue }
        Invoke-WebRequestIndep -Uri $AlyaAzureBrandingFavicon -OutFile $uplFile
    }
    try
    {
        # not working! Update-MgBetaOrganizationBranding -OrganizationId $AlyaTenantId -FaviconInputFile $uplFile
        # not working! Set-MgBetaOrganizationBrandingFavicon -OrganizationId $AlyaTenantId -InFile $uplFile
        Set-MgBetaOrganizationBrandingLocalizationFavicon -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "en-US"
        Set-MgBetaOrganizationBrandingLocalizationFavicon -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "de-de"
        Set-MgBetaOrganizationBrandingLocalizationFavicon -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "fr-FR"
        Set-MgBetaOrganizationBrandingLocalizationFavicon -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "it-IT"
        Set-MgBetaOrganizationBrandingLocalizationFavicon -OrganizationId $AlyaTenantId -InFile $uplFile -OrganizationalBrandingLocalizationId "0"
    }
    catch
    {
        Write-Warning "Update-MgBetaOrganizationBranding still not working, please update favicon by hand"
        Write-Warning "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/LoginTenantBranding"
        if (-Not $browser) {
            Start-Process "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/LoginTenantBranding"
        } else {
            $browser.Url =  "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/LoginTenantBranding"
        }
        pause
    }
    if ($uplFile -ne $AlyaAzureBrandingFavicon) { Remove-Item -Path $uplFile -Force -ErrorAction SilentlyContinue }
}

Write-Host "Finish configuration of CI/CD: O365Admin->Settings->Organisation"
Write-Host "Logo: $AlyaLogoUrlLong"
Write-Host "Color Akcent: $($AlyaSpThemeDef.themePrimary)"
Write-Host "Color Nav: $($AlyaSpThemeDef.white)"
Write-Host "Color Text: $($AlyaSpThemeDef.neutralPrimary)"
Write-Host "Click Url: https://portal.office.com"
Write-Host "https://admin.microsoft.com/Adminportal/Home?source=applauncher#/Settings/OrganizationProfile/:/Settings/L1/CustomThemes"
if (-Not $browser) {
    Start-Process "https://admin.microsoft.com/Adminportal/Home?source=applauncher#/Settings/OrganizationProfile/:/Settings/L1/CustomThemes"
} else {
    $browser.Url =  "https://admin.microsoft.com/Adminportal/Home?source=applauncher#/Settings/OrganizationProfile/:/Settings/L1/CustomThemes"
}

# Stopping Transcript
Stop-Transcript

# SIG # Begin signature block
# MII2OwYJKoZIhvcNAQcCoII2LDCCNigCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAN1Vps8L2cID8H
# ibRPSJphKClxIV+Q8x/YWkceohR6IKCCFIswggWiMIIEiqADAgECAhB4AxhCRXCK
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
# KwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIPtTUdGf
# jFhb6UkyaUHPaDz8hQvU01sBJrmhtJ6A/Ol1MA0GCSqGSIb3DQEBAQUABIICAFEk
# C0DH8lZsKG9L+mYdgy8Kvpn/KLspFRjHk1NIxGpvOyP43ejoDLsBKhMTp+Fpi1Wj
# ZjfsUeS7nlkEooXVkn7KEELWpvFfd0yNuA/yE5tjvYghGx+rTP9MJL2v8PlXm3PG
# VwXOw/2IzlcNCvi6HGDX5QUzOWcr7YbufjFmr8c+kSv4MAlRTKijpJFm8r8LiLK9
# c2/LStUrQz2DypxjrgSShJIc7Laa9pRrk2HyqqZoAKWblHy9IQb3AO/1QgaSUQDF
# JQpjBKoGi3wqaKtjghxFyKrYQw55iqhv9zVupHZ3cjKuMkrPvxX5otJkF6xzzN2m
# K6GmVpOgVeMCQgRRkf2dEDmPN1LdZLCw+PGKTmFmpQh8HUAcsr+DJ4oYqwymAIQD
# V9OFo67cmYoxFW3+T8fMzu70PXkZOYMh89GqhXs31my8J8lN+DPXF2u9L50vMijE
# qzxRHU5sjgeedCn2fs/PbMwxZERjkKYVUqpE1NrBTR541l9fe/jrX5UI1yuUlbeV
# 7aXnLpLcwMSL6/9XRMPRpayHUPwQozJLonGdvZtK4eUJPiL3aSO4xNIub1oxIemu
# 3TJYVQ5KVz2395oSXPPV/atVjsiNVG1amMmGgZ+6P5+FxVYnwNHdoakhzcKQDk/P
# z+IfFxAqBm/U7OegfEk1XxGBmrgxHvpFBGUIpj5AoYId7TCCHekGCisGAQQBgjcD
# AwExgh3ZMIId1QYJKoZIhvcNAQcCoIIdxjCCHcICAQMxDTALBglghkgBZQMEAgIw
# geQGCyqGSIb3DQEJEAEEoIHUBIHRMIHOAgEBBgsrBgEEAaAyAgMCAjAxMA0GCWCG
# SAFlAwQCAQUABCAE6DTL/pSid6BSX2+2qsAR5GkYCP9VLNGARWETrjYgfQIUCCWm
# jRsJOX/RJbIGnaLHJ/Cirr8YDzIwMjYxMjAxMDc0NTE5WjADAgEBoF2kWzBZMQsw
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
# BDEyBDAwQh+iRkkQSnNw1YjG7P4zNbrO+hrOZoWX2DDx+DpvXYIp/vTLoTHFT3jT
# 92Mrcu4wgbQGCyqGSIb3DQEJEAIvMYGkMIGhMIGeMIGbBCCghDHv7c8v8oswvL+j
# UVXYRDXjMG40Mj0WjWCq88NCFDB3MGKkYDBeMQswCQYDVQQGEwJCRTEZMBcGA1UE
# ChMQR2xvYmFsU2lnbiBudi1zYTE0MDIGA1UEAxMrR2xvYmFsU2lnbiBPZmZsaW5l
# IFI0NSBUaW1lc3RhbXBpbmcgQ0EgMjAyNQIRAIbdZlhVqkp1Nz9GwRvGNnowDQYJ
# KoZIhvcNAQEMBQAEggGAdP9GMhxioZt3MIb3V43Y58ee41qH36QDAw6dfL26ljlY
# 1BTwgtyAxfoGmUMir02+aJaNXzggQeNIOf//JEdtFzwtwS5Wdihu7oimk0KEHbsG
# d2YdiZX0mkNkAKafr4agKGceg3QGJFvmUlfwJVRq/o+VXd4LqOUY+yZfnvurfMMP
# A7pfd1VREa6zKBKwkI9I/o4QopOY4DPvc0nUab68nh6NQlgyKxxENCq2jIOshUlX
# FulDr2KROstYBgvOnK1I2SAGQfbMntSaFFn1j8SG3kolXiKzfo1ILHEekWlNek8C
# oYzgTOe5uazK0h1gciBNxQLCGyDkBGzfQ24sTLkQ9ZP15crdhmgZG3Qba12F6Kyb
# VRflQWwNSOYXCZH6yd4gWbVqNelioAtpRU0gsHVE0SNrMByFplJtfJhmAvi9jxMG
# 1FX6NgS3pSe8iIkMWdZUI/aMkIy0hdnER3OOcMe15sFkcqwWwCZ4nqEVs2CiRoP6
# ax/BMkwmWebRhShCKUQG
# SIG # End signature block
