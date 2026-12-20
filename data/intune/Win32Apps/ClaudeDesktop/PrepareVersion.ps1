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
Prepares and updates the version information for the Claude Desktop package.

.DESCRIPTION
The reliable version source is the Package/Identity Version attribute of the AppxManifest.xml inside the downloaded MSIX package (Content\Claude-x64.msix). The detected version is written to version.json in the package folder; the upload scripts prefer version.json over MSI metadata for all detection and display versions. Because version.json exists, msiInformation in config.json must stay null.

.INPUTS
None. The script does not take any input objects.

.OUTPUTS
Creates or updates version.json in the script's directory.

.EXAMPLE
PS> .\PrepareVersion.ps1
Reads the MSIX manifest version and writes it to version.json.

.NOTES
Copyright          : (c) Alya Consulting, 2019-2026
Author             : Konrad Brunner
License            : GNU General Public License v3.0 or later (https://www.gnu.org/licenses/gpl-3.0.txt)
Base Configuration : https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration.
#>

[CmdletBinding()]
Param(
)

Write-Host "    Preparing version"
$packageRoot = "$PSScriptRoot"
$contentRoot = Join-Path $packageRoot "Content"
$msix = Get-ChildItem -Path $contentRoot -Filter "Claude*.msix" -ErrorAction SilentlyContinue | Select-Object -First 1
if (-Not $msix)
{
    Write-Error "No Claude*.msix found in $contentRoot. Run Download.ps1 first."
    exit 1
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::OpenRead($msix.FullName)
try
{
    $entry = $zip.Entries | Where-Object { $_.FullName -eq "AppxManifest.xml" } | Select-Object -First 1
    if (-Not $entry)
    {
        throw "AppxManifest.xml not found in $($msix.Name)"
    }
    $reader = New-Object System.IO.StreamReader($entry.Open())
    try
    {
        [xml]$manifest = $reader.ReadToEnd()
    }
    finally
    {
        $reader.Dispose()
    }
}
finally
{
    $zip.Dispose()
}

$versionStr = $manifest.Package.Identity.Version
if ([string]::IsNullOrEmpty($versionStr))
{
    Write-Error "Could not read Package/Identity Version from the MSIX manifest."
    exit 1
}
$version = [Version]$versionStr
Write-Host "      detected: $version"
$versionObj = @{ version = $versionStr }
$versionObj | ConvertTo-Json | Set-Content -Path (Join-Path $packageRoot "version.json") -Force
