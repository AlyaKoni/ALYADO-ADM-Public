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
Downloads the latest Claude Desktop MSIX package for Windows (x64) from Anthropic's official endpoint and saves it to the content directory.

.DESCRIPTION
This script resolves the official "latest release" redirect (https://claude.ai/api/desktop/win32/x64/msix/latest/redirect) without following it, reads the direct download location from the response header and downloads the MSIX package as Claude-x64.msix into the Content folder. The endpoint rejects HEAD requests, therefore a GET without auto-redirect is used. The bundled MSIX is installed machine-wide by Install.ps1 (Add-AppxProvisionedPackage).

.INPUTS
None. The script does not accept pipeline input.

.OUTPUTS
File. The Claude Desktop MSIX package is saved under the Content folder in the script's directory.

.EXAMPLE
PS> .\Download.ps1
Downloads the latest Claude Desktop MSIX package into the Content folder.

.NOTES
Copyright          : (c) Alya Consulting, 2019-2026
Author             : Konrad Brunner
License            : GNU General Public License v3.0 or later (https://www.gnu.org/licenses/gpl-3.0.txt)
Base Configuration : https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration.
#>

. "$PSScriptRoot\..\..\..\..\01_ConfigureEnv.ps1"

$pageUrl = "https://claude.ai/api/desktop/win32/x64/msix/latest/redirect"
$request = [System.Net.WebRequest]::Create($pageUrl)
$request.AllowAutoRedirect = $false
$response = $request.GetResponse()
$newUrl = $response.GetResponseHeader("Location")
$response.Close()
if ([string]::IsNullOrEmpty($newUrl))
{
    throw "The Claude download endpoint did not return a redirect location: $pageUrl"
}
Write-Host "  Claude MSIX location: $newUrl"

$fileName = "Claude-x64.msix"
$packageRoot = "$PSScriptRoot"
$contentRoot = Join-Path $packageRoot "Content"
if (-Not (Test-Path $contentRoot))
{
    $null = New-Item -Path $contentRoot -ItemType Directory -Force
}
Invoke-WebRequestIndep -UseBasicParsing -Method Get -UserAgent "Wget" -Uri $newUrl -Outfile "$contentRoot\$fileName"
