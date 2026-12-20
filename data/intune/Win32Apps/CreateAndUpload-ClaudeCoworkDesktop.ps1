#Requires -Version 2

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
    13.12.2026 Konrad Brunner       Initial Version

#>

<#
.SYNOPSIS
Creates and uploads the Claude Cowork add-on Win32 application package to Microsoft Intune.

.DESCRIPTION
This script automates the process of creating, uploading, and configuring the ClaudeCoworkDesktop Win32 application in Microsoft Intune. It first checks whether an existing package should be reused; if not, it triggers the package creation process. Afterwards, it uploads the package and applies the necessary Intune configuration settings, including the autoInstall dependency on ClaudeDesktop (which must already exist in the tenant - run CreateAndUpload-ClaudeDesktop.ps1 first). The behavior for handling existing or same-version packages can be adjusted through the script parameters.

.PARAMETER reuseExistingPackages
Specifies whether existing ClaudeCoworkDesktop Intune packages should be reused if they already exist.

.PARAMETER askForSameVersionPackages
Determines whether the user should be prompted before re-uploading packages with the same version.

.PARAMETER overwriteSameVersionPackages
Indicates whether existing packages with the same version should be automatically overwritten during upload.

.INPUTS
None. The script retrieves configuration and environment data from external scripts and predefined directories.

.OUTPUTS
None. The script performs operations on Microsoft Intune but does not return objects.

.EXAMPLE
PS> .\CreateAndUpload-ClaudeCoworkDesktop.ps1 -reuseExistingPackages $true -askForSameVersionPackages $false -overwriteSameVersionPackages $true

.NOTES
Copyright          : (c) Alya Consulting, 2019-2026
Author             : Konrad Brunner
License            : GNU General Public License v3.0 or later (https://www.gnu.org/licenses/gpl-3.0.txt)
Base Configuration : https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration.
#>

[CmdletBinding()]
Param(
    [bool]$reuseExistingPackages = $false,
    [bool]$askForSameVersionPackages = $true,
    [bool]$overwriteSameVersionPackages = $false
)

. $PSScriptRoot\..\..\..\01_ConfigureEnv.ps1

if (-Not ($reuseExistingPackages -and (Test-Path "$($AlyaData)\intune\Win32Apps\ClaudeCoworkDesktop\Package\*.intunewin" -PathType Leaf)))
{
	& "$($AlyaScripts)\intune\Create-IntuneWin32Packages.ps1" -CreateOnlyAppWithName "ClaudeCoworkDesktop"
}
& "$($AlyaScripts)\intune\Upload-IntuneWin32Packages.ps1" -UploadOnlyAppWithName "ClaudeCoworkDesktop" -askForSameVersionPackages $askForSameVersionPackages -overwriteSameVersionPackages $overwriteSameVersionPackages
& "$($AlyaScripts)\intune\Configure-IntuneWin32Packages.ps1" -ConfigureOnlyAppWithName "ClaudeCoworkDesktop"
