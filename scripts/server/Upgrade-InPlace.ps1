#Requires -Version 4.0
#Requires -RunAsAdministrator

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
    20.12.2022 Konrad Brunner       Initial Version
    06.02.2026 Konrad Brunner       Added powershell documentation

#>

<#
.SYNOPSIS
Performs an in-place upgrade of a Windows Server to Windows Server 2022, including system validation, reporting, Active Directory handling, and Defender for Endpoint management.

.DESCRIPTION
The Upgrade-InPlace.ps1 script supports an automated and validated in-place upgrade path for Windows Server installations to Windows Server 2022. It gathers pre-upgrade system and environment data, performs health checks, prepares upgrade prerequisites, and initiates the OS setup process. The script can also reattach to a previous report directory for continuation after a reboot and restore critical post-upgrade configurations such as Active Directory FSMO roles and Defender for Endpoint. The script logs all activities and progress in report directories on a shared path.

.PARAMETER GatterOnly
Indicates that the script should only gather system information and health data, without initiating the upgrade process.

.PARAMETER ReattachToReportsDir
Specifies an existing report directory to reattach to, usually after a reboot or continuation of the upgrade process.

.PARAMETER ProceedAlways
Forces the script to continue even if health checks fail. Use with caution.

.INPUTS
None. The script does not accept pipeline input.

.OUTPUTS
Creates a structured report directory containing system information, health checks, and upgrade logs.

.EXAMPLE
PS> .\Upgrade-InPlace.ps1 -GatterOnly

.NOTES
Copyright          : (c) Alya Consulting, 2019-2026
Author             : Konrad Brunner
License            : GNU General Public License v3.0 or later (https://www.gnu.org/licenses/gpl-3.0.txt)
Base Configuration : https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration.
#>

[CmdletBinding()]
Param(
    [switch]$GatterOnly,
    [string]$ReattachToReportsDir = $null,
	[switch]$ProceedAlways
)

<#
	
	==================================================
	Script to inplace upgrade a windows server to 2022
	==================================================
	
	This script works with the following directory structure on a share:
	\\server\$mediaShareRoot
		Media
			Windows Server 20xx $mediaLang
			Windows Server 2019 $mediaLang
			Windows Server 2022 $mediaLang
		Reports
			$compName
				$timeStr <- ReattachToReportsDir
		Scripts
			ThisScript

#>

# Members
Write-Host "Members" -ForegroundColor Cyan
$mypath = $MyInvocation.MyCommand.Path
$scriptsDir = $PSScriptRoot
Push-Location "$PSScriptRoot\.."
$mediaShareRoot = $pwd.ProviderPath
Pop-Location 
$compName = ($env:COMPUTERNAME).ToLower()
$compNameFqdn = ($env:COMPUTERNAME+"."+$env:USERDNSDOMAIN).ToLower()
$reportRootDir = [System.IO.Path]::Combine($mediaShareRoot, "Reports")
$serverDir = [System.IO.Path]::Combine($reportRootDir, $compName)
$timeStr = (Get-Date).ToString("yyyyMMddHHmmssfff")
$reportServerDir = [System.IO.Path]::Combine($reportRootDir, $compName)
$reportDir = [System.IO.Path]::Combine($reportServerDir, $timeStr)

if ($ReattachToReportsDir)
{
    if (-Not $ReattachToReportsDir.Contains("\"))
    {
        $reportDir = [System.IO.Path]::Combine($reportServerDir, $ReattachToReportsDir)
    }
    else
    {
    	$reportDir = $ReattachToReportsDir
    }
	$rd = Get-Item -Path $reportDir
    if ($rd.Parent.Name -ne $compName)
    {
        throw "Wrong reattachToReportsDir applied!"
    }
}

if (-Not (Test-Path $reportRootDir))
{
	New-Item -Path $reportRootDir -ItemType Directory -Force
}
if (-Not (Test-Path $reportServerDir))
{
	New-Item -Path $reportServerDir -ItemType Directory -Force
}
if (-Not (Test-Path $reportDir))
{
	New-Item -Path $reportDir -ItemType Directory -Force
}

Start-Transcript -IncludeInvocationHeader -Path "$reportDir\Transcript-$timeStr.txt" -Force
sl $reportDir

# Functions
function Select-Item()
{
    Param(
	    $list,
	    $message = "Please select an item",
	    [ValidateSet("Single","Multiple","None")]
	    $outputMode = "Single"
    )
	$sel = $list | Out-GridView -Title $message -OutputMode $outputMode
	return $sel
}
function SelectDcName()
{
	$list = Get-ADDomainController -Filter * | Select-Object Name, Domain, Forest, OperationMasterRoles
	$sel = Select-Item -list $list
	return $sel.Name
}

if (-Not $ReattachToReportsDir)
{
	# Gattering computer information
	Write-Host "Gattering computer information" -ForegroundColor Cyan
	Get-Partition | Out-File -FilePath "$reportDir\partitions.txt" -Encoding utf8
	Get-Disk | Out-File -FilePath "$reportDir\disks.txt" -Encoding utf8
	systeminfo.exe | Out-File -FilePath "$reportDir\systeminfo.txt" -Encoding utf8
	ipconfig /all | Out-File -FilePath "$reportDir\ipconfig.txt" -Encoding utf8
	dxdiag /t | Out-File -FilePath "$reportDir\dxdiag.txt" -Encoding utf8
	Get-WindowsFeature | Out-File -FilePath "$reportDir\windowsFeature.txt" -Encoding utf8
	Get-Service | Out-File -FilePath "$reportDir\services.txt" -Encoding utf8
	dir env: | Out-File -FilePath "$reportDir\env.txt" -Encoding utf8
	Get-Process -IncludeUserName | Select-Object UserName, ProcessName | Out-File -FilePath "$reportDir\processes.txt" -Encoding utf8
	Dism /Online /Cleanup-Image /ScanHealth | Out-File -FilePath "$reportDir\dismScanHealth.txt" -Encoding utf8
	Dism /Online /Cleanup-Image /CheckHealth | Out-File -FilePath "$reportDir\dismCheckHealth.txt" -Encoding utf8
	sfc.exe /scannow | Out-File -FilePath "$reportDir\sfcscan.txt" -Encoding utf8
	bcdedit | Out-File -FilePath "$reportDir\bcdedit.txt" -Encoding utf8

	$isDc = (Get-WindowsFeature -Name "AD-Domain-Services").Installed
	if ($isDc)
	{
		dcdiag /s:$compName | Out-File -FilePath "$reportDir\dcdiag.txt" -Encoding utf8
		dcdiag /s:$compName /test:dns | Out-File -FilePath "$reportDir\dcdiagDns.txt" -Encoding utf8
		repadmin /showrepl | Out-File -FilePath "$reportDir\repadminShowrepl.txt" -Encoding utf8
		repadmin /replsum | Out-File -FilePath "$reportDir\repadminReplsum.txt" -Encoding utf8
	}

	$isAdfs = (Get-WindowsFeature -Name "ADFS-Federation").Installed
	if ($isAdfs)
	{
		# Exporting ADFS configuration
		Write-Host "Exporting ADFS configuration" -ForegroundColor Cyan
		#TODO C:\Windows\ADFS\Export-FederationConfiguration.ps1
		#add-pssnapin "Microsoft.adfs.powershell"
		Get-AdfsFarmInformation | Out-File -FilePath "$reportDir\adfsFarmInformation.txt" -Encoding utf8
		Get-ADFSCertificate | Out-File -FilePath "$reportDir\adfsCertificates.txt" -Encoding utf8
		$certs = Get-ADFSCertificate
		$mypwd = ConvertTo-SecureString -String $compName -Force -AsPlainText
		foreach($cert in $certs)
		{
			Write-Host "Exporting Cert $($cert.Thumbprint)"
			Get-ChildItem -Path "cert:\*\$($cert.Thumbprint)" -Recurse | Export-PfxCertificate -FilePath "$reportDir\adfsCert$($cert.Thumbprint).pfx" -Password $mypwd
		}
		copy "$($env:SystemRoot)\ADFS\\Microsoft.IdentityServer.Servicehost.exe.config" "$reportDir\adfs-Microsoft.IdentityServer.Servicehost.exe.config"
		Get-ADFSProperties | Out-File ".\adfsProperties.txt"
		setspn -L $compName | Out-File -FilePath "$reportDir\adfsSpns.txt" -Encoding utf8
		$filter = 'Name=' + "'adfssrv'" + ''
		$service = Get-CimInstance -namespace "root\cimv2" -class Win32_Service -Filter $filter
		$service | Format-List -Property * | Out-File -FilePath "$reportDir\adfsService.txt" -Encoding utf8
		Get-ADFSEndpoint | Out-File -FilePath "$reportDir\adfsEndpoints.txt" -Encoding utf8
		Get-ADFSClaimDescription | Out-File -FilePath "$reportDir\adfsClaimtypes.txt" -Encoding utf8
		Get-ADFSClaimsProviderTrust | Out-File -FilePath "$reportDir\adfsCptrusts.txt" -Encoding utf8
		Get-ADFSRelyingPartyTrust | Out-File -FilePath "$reportDir\adfsRptrusts.txt" -Encoding utf8
		Get-ADFSAttributeStore | Out-File -FilePath "$reportDir\adfsAtrstores.txt" -Encoding utf8
	}

	# Storing last upgrade logs
	if (Test-Path "C:\$WINDOWS.~BT")
	{
		robocopy /mir "C:\$WINDOWS.~BT" "$reportDir\WINDOWSBT"
	}

	# Health check dxdiag
	Write-Host "Health check dxdiag" -ForegroundColor Cyan
	#TODO check unsigned drivers (what to do?)
		Write-Host "  TODO"

	# Health check sfc
	Write-Host "Health check sfc" -ForegroundColor Cyan
	$check = (Get-Content -Path "$reportDir\sfcscan.txt" -Encoding $AlyaUtf8Encoding -Raw).Replace("`0", "")
	if (-Not ($check -like "*Der Windows-Ressourcenschutz hat keine Integrit?tsverletzungen gefunden.*" -or $check -like "*Windows Resource Protection did not find any integrity violations.*"))
	{
		Write-Host "sfc.exe has reported an error. Please see $reportDir\sfcscan.txt" -ForegroundColor Red
		Write-Host "Please mount installation media and run:" -ForegroundColor Red
		Write-Host "  Dism /Online /Cleanup-Image /RestoreHealth /Source:D:\sources\install.wim /LimitAccess" -ForegroundColor Red
		Write-Host "And restart the script" -ForegroundColor Red
		if (-Not $ProceedAlways) {Stop-Transcript; exit 1}
	}
	else
	{
		Write-Host "  Passed"
	}

	# Health check Dism ScanHealth
	Write-Host "Health check Dism ScanHealth" -ForegroundColor Cyan
	$check = Get-Content -Path "$reportDir\dismScanHealth.txt" -Encoding $AlyaUtf8Encoding -Raw
	if (-Not ($check -like "*Es wurde keine Komponentenspeicherbesch?digung erkannt.*" -or $check -like "*No component store corruption detected.*")) 
	{
		Write-Host "Dism ScanHealth has reported an error. Please see $reportDir\dismScanHealth.txt" -ForegroundColor Red
		Write-Host "Please run:" -ForegroundColor Red
		Write-Host "  Dism /Online /Cleanup-Image /CheckHealth" -ForegroundColor Red
		Write-Host "  Dism /Online /Cleanup-Image /RestoreHealth /Source:D:\sources\install.wim /LimitAccess" -ForegroundColor Red
		Write-Host "And restart the script" -ForegroundColor Red
		if (-Not $ProceedAlways) {Stop-Transcript; exit 2}
	}
	else
	{
		Write-Host "  Passed"
	}

	# Health check Dism CheckHealth
	Write-Host "Health check Dism CheckHealth" -ForegroundColor Cyan
	$check = Get-Content -Path "$reportDir\dismCheckHealth.txt" -Encoding $AlyaUtf8Encoding -Raw
	if (-Not ($check -like "*Es wurde keine Komponentenspeicherbesch?digung erkannt.*" -or $check -like "*No component store corruption detected.*"))
	{
		Write-Host "Dism CheckHealth has reported an error. Please see $reportDir\dismCheckHealth.txt" -ForegroundColor Red
		Write-Host "Please run:" -ForegroundColor Red
		Write-Host "  Dism /Online /Cleanup-Image /RestoreHealth /Source:D:\sources\install.wim /LimitAccess" -ForegroundColor Red
		Write-Host "And restart the script" -ForegroundColor Red
		if (-Not $ProceedAlways) {Stop-Transcript; exit 3}
	}
	else
	{
		Write-Host "  Passed"
	}
}

# Reading systeminfo
Write-Host "Reading systeminfo" -ForegroundColor Cyan
$sysInfo = Get-Content -Path "$reportDir\systeminfo.txt" -Encoding $AlyaUtf8Encoding
$OsName = ($sysInfo | Where-Object { $_ -like "*Betriebssystemname:*" -or $_ -like "*OS Name:*" }).Split(":")[1].Trim()
$OsVersion = ($sysInfo | Where-Object { $_ -like "*Betriebssystemversion:*" -or $_ -like "*OS Version:*" }).Split(":")[1].Trim()
$OsConfiguration = ($sysInfo | Where-Object { $_ -like "*Betriebssystemkonfiguration:*" -or $_ -like "*OS Configuration:*" }).Split(":")[1].Trim()
$OsType = ($sysInfo | Where-Object { $_ -like "*Systemtyp:*" -or $_ -like "*System Type:*" }).Split(":")[1].Trim()
$OsLocale = ($sysInfo | Where-Object { $_ -like "*Systemgebietsschema:*" -or $_ -like "*System Locale:*" }).Split(":")[1].Split(";")[0].Trim()
$OsDomain = ($sysInfo | Where-Object { $_ -like "*Dom?ne:*" -or $_ -like "*Domain:*" }).Split(":")[1].Trim()
$OsPartition = Get-Partition | Where-Object { $_.DriveLetter -eq $env:SystemDrive.Replace(":", "") }

$OsCode = (Get-ItemProperty -Path HKLM:\SYSTEM\CurrentControlSet\Control\Nls\Language -Name InstallLanguage).InstallLanguage
switch($OsCode)
{
	"0409" { $OsLocale = "en-US" }
	"0809" { $OsLocale = "en-GB" }
	"2055" { $OsLocale = "de-CH" }
	"0C07" { $OsLocale = "de-AT" }
	"0407" { $OsLocale = "de-DE" }
	default {
	throw "Don't know language $OsCode"
	}
}
$OsLocale | Out-File -FilePath "$reportDir\osLocale.txt" -Encoding utf8

$BootMode = bcdedit | Select-String "path.*efi"
if ($null -eq $BootMode) {
            $OsBootMode = "Legacy"
}else {
            $OsBootMode = "UEFI"
}
$OsBootMode | Out-File -FilePath "$reportDir\osBootMode.txt" -Encoding utf8

# Defining upgrade path
Write-Host "Defining upgrade path" -ForegroundColor Cyan
$mediaEdition = $null
$mediaShare = [System.IO.Path]::Combine($mediaShareRoot, "Media")
$mediaLang = $OsLocale.Split("-")[0].ToUpper()
$atpOffboarding = $null
switch ($OsName)
{
	"Microsoft Windows Server 2008 R2 Standard" {
		$mediaShare = [System.IO.Path]::Combine($mediaShare, "Windows Server 2012 R2 $mediaLang")
		$mediaEdition = "Windows Server 2012 R2 SERVERSTANDARD"
	}
	"Microsoft Windows Server 2012 Standard" {
		$mediaShare = [System.IO.Path]::Combine($mediaShare, "Windows Server 2012 R2 $mediaLang")
		$mediaEdition = "Windows Server 2012 R2 SERVERSTANDARD"
	}
	"Microsoft Windows Server 2012 R2 Standard" {
		$mediaShare = [System.IO.Path]::Combine($mediaShare, "Windows Server 2019 $mediaLang")
		$mediaEdition = "Windows Server 2019 SERVERSTANDARD"
        $atpOffboarding = "Server-2012-2016"
	}
	"Microsoft Windows Server 2016 Standard" {
		$mediaShare = [System.IO.Path]::Combine($mediaShare, "Windows Server 2022 $mediaLang")
		$mediaEdition = "Windows Server 2022 SERVERSTANDARD"
        $atpOffboarding = "Server-2012-2016"
	}
	"Microsoft Windows Server 2019 Standard" {
		$mediaShare = [System.IO.Path]::Combine($mediaShare, "Windows Server 2022 $mediaLang")
		$mediaEdition = "Windows Server 2022 SERVERSTANDARD"
        $atpOffboarding = "Server-2019-2022"
	}
	"Microsoft Windows Server 2022 Standard" {
        $atpOffboarding = "Server-2019-2022"
	}
	"Microsoft Windows Server 2008 R2 Datacenter" {
		$mediaShare = [System.IO.Path]::Combine($mediaShare, "Windows Server 2012 R2 $mediaLang")
		$mediaEdition = "Windows Server 2012 R2 SERVERDATACENTER"
	}
	"Microsoft Windows Server 2012 Datacenter" {
		$mediaShare = [System.IO.Path]::Combine($mediaShare, "Windows Server 2012 R2 $mediaLang")
		$mediaEdition = "Windows Server 2012 R2 SERVERDATACENTER"
	}
	"Microsoft Windows Server 2012 R2 Datacenter" {
		$mediaShare = [System.IO.Path]::Combine($mediaShare, "Windows Server 2019 $mediaLang")
		$mediaEdition = "Windows Server 2019 SERVERDATACENTER"
        $atpOffboarding = "Server-2012-2016"
	}
	"Microsoft Windows Server 2016 Datacenter" {
		$mediaShare = [System.IO.Path]::Combine($mediaShare, "Windows Server 2022 $mediaLang")
		$mediaEdition = "Windows Server 2022 SERVERDATACENTER"
        $atpOffboarding = "Server-2012-2016"
	}
	"Microsoft Windows Server 2019 Datacenter" {
		$mediaShare = [System.IO.Path]::Combine($mediaShare, "Windows Server 2022 $mediaLang")
		$mediaEdition = "Windows Server 2022 SERVERDATACENTER"
        $atpOffboarding = "Server-2019-2022"
	}
	"Microsoft Windows Server 2022 Datacenter" {
        $atpOffboarding = "Server-2019-2022"
	}
	default { throw "Unknown OS name!" }
}
$mediaWimFile = [System.IO.Path]::Combine($mediaShare, "sources")
$mediaWimFile = [System.IO.Path]::Combine($mediaWimFile, "install.wim")
$SetupLogFile = [System.IO.Path]::Combine($reportDir, "setupLog.txt")
$mediaShare | Out-File -FilePath "$reportDir\mediaShare.txt" -Encoding utf8
$mediaEdition | Out-File -FilePath "$reportDir\mediaEdition.txt" -Encoding utf8

if ($GatterOnly)
{
	Write-Host "GatterOnly switch applied. Stopping now the script."
	Write-Host "Please relaunch with:"
	Write-Host "$mypath -reattachToReportsDir $reportDir"
	Stop-Transcript; exit
}

if ($mediaEdition -ne $null)
{
	# Checking vim file
	if (-Not (Test-Path $mediaWimFile))
	{
		Write-Warning "Please relaunch this script with:"
		Write-Warning "$mypath -reattachToReportsDir $reportDir"
		throw "Can't not find the wim file $mediaWimFile"
	}

	# Checking UEFI boot
	if ($mediaEdition -like "*2022*" -and $OsBootMode -eq "Legacy")
	{ 
		Write-Warning "Please relaunch this script with:"
		Write-Warning "$mypath -reattachToReportsDir $reportDir"
		throw "You need to enable UEFI boot mode!"
	}
	
	$hasDefenderEndpoint = Get-Service -Name SENSE -ErrorAction SilentlyContinue
    if ($hasDefenderEndpoint)
	{
		Write-Host "Upgrade with Defender for Endpoint is not supported. Needs to be uninstalled!" -ForegroundColor Cyan
        
        $alreadyOffboarded = $false
        if ($hasDefenderEndpoint.Status -eq "Stopped")
        {
            Write-Warning "The SENSE service is in stopped state. Have you already offboarded?"
            $title    = "Confirm"
            $question = "Defender for Endpoint already offboarded?"
            $choices  = "&Yes", "&No"
            $decision = $Host.UI.PromptForChoice($title, $question, $choices, 1)
            if ($decision -eq 0) {
                $alreadyOffboarded = $true
            }
        }
        if (-Not $alreadyOffboarded)
        {
		    $hasDefenderEndpoint | Out-File -FilePath "$reportDir\hadDefenderEndpoint.txt" -Encoding utf8

            if (-Not $atpOffboarding)
            {
                Write-Warning "Your operating system is not supported by this script to offboard Defender for Endpoint. Please uninstall it manually."
		        Write-Warning "Please uninstall Defender for Endpoint and relaunch this script with:"
            }
            else
            {
                $atpScript = $null
                $scripts = Get-Item -Path "$scriptsDir\WindowsDefenderATPOffboardingScript_$($atpOffboarding)_valid_until_*.cmd"
                foreach($script in $scripts)
                {
                    $dateStr = $script.Name.Replace("WindowsDefenderATPOffboardingScript_$($atpOffboarding)_valid_until_", "").Replace(".cmd", "")
                    $scriptValidity = [DateTime]::ParseExact($dateStr, "yyyy-MM-dd", [CultureInfo]::InvariantCulture)
                    if ($scriptValidity -gt (Get-Date).AddDays(-25))
                    {
                        $atpScript = $script
                        break
                    }
                }
		        if (-Not $atpScript)
		        {
			        Write-Warning "You need to provide the Offboarding script for Defender for Endpoint!"
			        Write-Warning "Please go to https://security.microsoft.com/preferences2/offboarding and download the script."
			        Write-Warning "Save it to:"
			        Write-Warning "$scriptsDir\WindowsDefenderATPLocalOffboardingScript_$($atpOffboarding)_valid_until_yyyy-MM-dd.cmd"
			        Write-Warning ""
			        Write-Warning "Please relaunch this script with:"
			        Write-Warning "$mypath -reattachToReportsDir $reportDir"
			        Stop-Transcript; exit
		        }
                Write-Host "Please start an elevated command prompt and run following command:" -ForegroundColor Green
		        Write-Host "$($atpScript.FullName)" -ForegroundColor Green
                pause
    		    Write-Warning "Please reboot and relaunch this script with:"
            }
		    Write-Warning "$mypath -reattachToReportsDir $reportDir"
		    Stop-Transcript; exit
        }
	}
    
	if ($isDc)
	{
		# Checking domain controller roles
		Write-Host "Checking domain controller roles" -ForegroundColor Cyan
		Get-ADDomainController -Filter * | Select-Object Name, Domain, Forest, OperationMasterRoles | Format-List | Out-File -FilePath "$reportDir\domainControllers.txt" -Encoding utf8
		Get-ADDomainController -Filter * | Select-Object Name, Domain, Forest, OperationMasterRoles
		$dom = Get-ADDomain
		$for = Get-ADForest
		if ($dom.InfrastructureMaster.ToLower() -eq $compNameFqdn -or $dom.InfrastructureMaster.ToLower() -eq $compName)
		{
			if (-Not $otherDcFqdn) { $otherDcFqdn = SelectDcName }
			Write-Warning "This DC is InfrastructureMaster. Moving it to last DC $otherDcFqdn"
			Move-ADDirectoryServerOperationMasterRole -OperationMasterRole InfrastructureMaster -Identity $otherDcFqdn -Force -Confirm:$false
			"InfrastructureMaster" | Out-File -FilePath "$reportDir\domainControllerRolesMoved.txt" -Append -Force
		}
		if ($dom.RIDMaster.ToLower() -eq $compNameFqdn -or $dom.RIDMaster.ToLower() -eq $compName)
		{
			if (-Not $otherDcFqdn) { $otherDcFqdn = SelectDcName }
			Write-Warning "This DC is RIDMaster. Moving it to last DC $otherDcFqdn"
			Move-ADDirectoryServerOperationMasterRole -OperationMasterRole RIDMaster -Identity $otherDcFqdn -Force -Confirm:$false
			"RIDMaster" | Out-File -FilePath "$reportDir\domainControllerRolesMoved.txt" -Append -Force
		}
		if ($dom.PDCEmulator.ToLower() -eq $compNameFqdn -or $dom.PDCEmulator.ToLower() -eq $compName)
		{
			if (-Not $otherDcFqdn) { $otherDcFqdn = SelectDcName }
			Write-Warning "This DC is PDCEmulator. Moving it to last DC $otherDcFqdn"
			Move-ADDirectoryServerOperationMasterRole -OperationMasterRole PDCEmulator -Identity $otherDcFqdn -Force -Confirm:$false
			"PDCEmulator" | Out-File -FilePath "$reportDir\domainControllerRolesMoved.txt" -Append -Force
		}
		if ($for.SchemaMaster.ToLower() -eq $compNameFqdn -or $for.SchemaMaster.ToLower() -eq $compName)
		{
			if (-Not $otherDcFqdn) { $otherDcFqdn = SelectDcName }
			Write-Warning "This DC is SchemaMaster. Moving it to last DC $otherDcFqdn"
			Move-ADDirectoryServerOperationMasterRole -OperationMasterRole SchemaMaster -Identity $otherDcFqdn -Force -Confirm:$false
			"SchemaMaster" | Out-File -FilePath "$reportDir\domainControllerRolesMoved.txt" -Append -Force
		}
		if ($for.DomainNamingMaster.ToLower() -eq $compNameFqdn -or $for.DomainNamingMaster.ToLower() -eq $compName)
		{
			if (-Not $otherDcFqdn) { $otherDcFqdn = SelectDcName }
			Write-Warning "This DC is DomainNamingMaster. Moving it to last DC $otherDcFqdn"
			Move-ADDirectoryServerOperationMasterRole -OperationMasterRole DomainNamingMaster -Identity $otherDcFqdn -Force -Confirm:$false
			"DomainNamingMaster" | Out-File -FilePath "$reportDir\domainControllerRolesMoved.txt" -Append -Force
		}    
	}

	# Checking domain controller schema
	if ($isDc)
	{
		$requiredSchemaVersion = 66
		if ($mediaEdition -like "*2016*") { $requiredSchemaVersion = 88 }
		if ($mediaEdition -like "*2019*") { $requiredSchemaVersion = 88 }
		if ($mediaEdition -like "*2022*") { $requiredSchemaVersion = 88 }
		$schemaVersion = $null
		$schemDn = "CN=Schema,CN=Configuration,DC=alya,DC=ch"
		$adObj = Get-AdObject -Identity $schemDn -Properties *
		$schemaVersion = $adObj.objectVersion
		if ($schemaVersion -lt $requiredSchemaVersion)
		{
			#repadmin /syncall /AdeP
			cmd /c "$mediaShare\support\adprep\adprep.exe" /forestprep
			cmd /c "$mediaShare\support\adprep\adprep.exe" /domainprep
		}
	}

    # Needs update
	<#
    # Creating autounattend.xml
    Write-Host "Creating autounattend.xml" -ForegroundColor Cyan
    $AutounattendFile = [System.IO.Path]::Combine($reportDir, "autounattend.xml")
    $Autounattend = @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
    <settings pass="windowsPE">
        <component name="Microsoft-Windows-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm=http://schemas.microsoft.com/WMIConfig/2002/State; xmlns:xsi=http://www.w3.org/2001/XMLSchema-instance>
            <ComplianceCheck>
                <DisplayReport>OnError</DisplayReport>
            </ComplianceCheck>
            <UpgradeData>
                <Upgrade>true</Upgrade>
                <WillShowUI>OnError</WillShowUI>
            </UpgradeData>
            <UserData>
                <AcceptEula>true</AcceptEula>
            </UserData>
            <ImageInstall>
                <OSImage>
                    <InstallFrom>
                        <MetaData wcm:action="add">
                            <Key>/IMAGE/NAME</Key>
                            <Value>$($mediaEdition)</Value>
                        </MetaData>
                        <Path>$($mediaWimFile)</Path>
                    </InstallFrom>
                    <InstallTo>
                        <DiskID>$($OsPartition.DiskNumber)</DiskID>
                        <PartitionID>$($OsPartition.PartitionNumber)</PartitionID>
                    </InstallTo>
                </OSImage>
            </ImageInstall>
            <LogPath>$($SetupLogFile)</LogPath>
        </component>
    </settings>
</unattend>
"@
    $Autounattend | Set-Content -Path $AutounattendFile -Encoding UTF8 -Force
	#>
	
	# Stopping services
	$isSccm = Get-Service -Name "SMS_EXECUTIVE" -ErrorAction SilentlyContinue
	if ($isSccm)
	{
		Get-Service | Where-Object {$_.DisplayName -like "SMS*"} | Stop-Service -Force
        Start-Sleep -Seconds 20
		Get-Service | Where-Object {$_.DisplayName -like "SMS*"} | Stop-Service -Force
	}
	
	$isMsSql = Get-Service -Name "SQLBrowser" -ErrorAction SilentlyContinue
	if ($isSccm)
	{
		Get-Service | Where-Object {$_.DisplayName -like "SQL*"} | Stop-Service -Force
        Start-Sleep -Seconds 20
		Get-Service | Where-Object {$_.DisplayName -like "SQL*"} | Stop-Service -Force
	}
	
	# Launching update
	Write-Host "Launching update" -ForegroundColor Cyan
	$setupFile = [System.IO.Path]::Combine($mediaShare, "setup.exe")
	if (-Not (Test-Path $mediaWimFile))
	{
		Write-Warning "Please relaunch this script with:"
		Write-Warning "$mypath -reattachToReportsDir $reportDir"
		throw "Can't not find the setup file $setupFile"
	}
	
	Write-Host "OsName: $($OsName)"
	Write-Host "OsVersion: $($OsVersion)"
	Write-Host "OsConfiguration: $($OsConfiguration)"
	Write-Host "OsType: $($OsType)"
	Write-Host "OsLocale: $($OsLocale)"
	Write-Host "OsDomain: $($OsDomain)"
	
	Push-Location $mediaShare
	& "$setupFile"
	#& "$setupFile" /unattend:$AutounattendFile
	Pop-Location 

	<#
    # Done
    Write-Host "Done" -ForegroundColor Cyan
    Write-Warning "Please restart server and relaunch this script"
    pause
    #Restart-Computer -Force
	#>
}
else
{
    # Update to 2022 done

    # Reading first run data
	Write-Host "Reading first run data" -ForegroundColor Cyan
	$childs = Get-ChildItem -Path $reportServerDir
	$firstRun = Get-Date
	$firstReportDir = $null
	try
	{
		foreach ($child in $childs)
		{
			if ([DateTime]::ParseExact($child.Name, "yyyyMMddHHmmssfff", [CultureInfo]::InvariantCulture) -lt $firstRun)
			{
				$firstRun = [DateTime]::ParseExact($child.Name, "yyyyMMddHHmmssfff", [CultureInfo]::InvariantCulture)
			}
		}
		$firstReportDir = [System.IO.Path]::Combine($reportServerDir, $firstRun.ToString("yyyyMMddHHmmssfff"))
	}
	catch
	{
		foreach ($child in $childs)
		{
			if ([DateTime]::ParseExact($child.Name, "yyyyMMddhhmmssfff", [CultureInfo]::InvariantCulture) -lt $firstRun)
			{
				$firstRun = [DateTime]::ParseExact($child.Name, "yyyyMMddhhmmssfff", [CultureInfo]::InvariantCulture)
			}
		}
		$firstReportDir = [System.IO.Path]::Combine($reportServerDir, $firstRun.ToString("yyyyMMddhhmmssfff"))
	}
	if ($firstReportDir -eq $null)
	{
		throw "Not able to find first run directory!"
	}
	$firstServices = Get-Content -Path "$firstReportDir\services.txt" -Encoding $AlyaUtf8Encoding
	$firstProcesses = Get-Content -Path "$firstReportDir\processes.txt" -Encoding $AlyaUtf8Encoding
	$actualServices = Get-Content -Path "$reportDir\services.txt" -Encoding $AlyaUtf8Encoding
	$actualProcesses = Get-Content -Path "$reportDir\processes.txt" -Encoding $AlyaUtf8Encoding

	if (Test-Path "$firstReportDir\hadDefenderEndpoint.txt")
	{
		Write-Host "Defender for Endpoint was previously installed. Reinstalling!" -ForegroundColor Cyan
		if (-Not (Test-Path "$scriptsDir\WindowsDefenderATPLocalOnboardingScript.cmd"))
		{
			Write-Warning "You need to provide the Onboarding script for Defender for Endpoint!"
			Write-Warning "Please go to https://security.microsoft.com/preferences2/onboarding and download the scripts."
			Write-Warning "Save it to:"
			Write-Warning "$scriptsDir\WindowsDefenderATPLocalOnboardingScript.cmd"
			Write-Warning ""
			Write-Warning "Please relaunch this script with:"
			Write-Warning "$mypath -reattachToReportsDir $reportDir"
			Stop-Transcript; exit
		}
        Write-Host "Please start an elevated command prompt and run following command:" -ForegroundColor Green
		Write-Host "$scriptsDir\WindowsDefenderATPLocalOnboardingScript.cmd" -ForegroundColor Green
        pause
	}

	if ($isDc)
	{
		#Move dc roles back
		Write-Host "Checking domain controller roles" -ForegroundColor Cyan
		$movedRoles = Get-Content -Path "$firstReportDir\domainControllerRolesMoved.txt" -Encoding $AlyaUtf8Encoding -ErrorAction SilentlyContinue
		foreach($movedRole in $movedRoles)
		{
			switch($movedRole) #TODO check if a move from remote works
			{
				"InfrastructureMaster" {
					Move-ADDirectoryServerOperationMasterRole -OperationMasterRole InfrastructureMaster -Identity $compName -Force -Confirm:$false
				}
				"RIDMaster" {
					Move-ADDirectoryServerOperationMasterRole -OperationMasterRole RIDMaster -Identity $compName -Force -Confirm:$false
				}
				"PDCEmulator" {
					Move-ADDirectoryServerOperationMasterRole -OperationMasterRole PDCEmulator -Identity $compName -Force -Confirm:$false
				}
				"SchemaMaster" {
					Move-ADDirectoryServerOperationMasterRole -OperationMasterRole SchemaMaster -Identity $compName -Force -Confirm:$false
				}
				"DomainNamingMaster" {
					Move-ADDirectoryServerOperationMasterRole -OperationMasterRole DomainNamingMaster -Identity $compName -Force -Confirm:$false
				}
			}
		}
		Get-ADDomainController -Filter * | Select-Object Name, Domain, Forest, OperationMasterRoles
	}

	# Checking services
	Write-Host "Checking services" -ForegroundColor Cyan
	foreach($firstService in $firstServices)
	{
		$firstParts = $firstService.Split(" ", [StringSplitOptions]::RemoveEmptyEntries)
		$fnd = $false
		$ste = $true
		foreach($actualService in $actualServices)
		{
			$actualParts = $actualService.Split(" ", [StringSplitOptions]::RemoveEmptyEntries)
			if ($actualParts[1] -eq $firstParts[1])
			{
				$fnd = $true
				if ($actualParts[0] -ne $firstParts[0]) { $ste = $false }
				break
			}
		}
		if (-Not $fnd)
		{
			$ignore = ""
			if ($firstParts[1] -eq "AeLookupSvc") {$ignore = " CAN BE IGNROED!"}
			Write-Warning "Service $($firstParts[1]) not found after migration$ignore"
		}
		else
		{
			if (-Not $ste)
			{
				$serv = Get-Service -Name $firstParts[1]
				if ($serv.StartType -eq "Automatic")
				{
					$ignore = ""
					if ($firstParts[1] -eq "blabla") {$ignore = " CAN BE IGNROED!"}
					Write-Warning "Service $($firstParts[1]) does not have correct run state after migration$ignore"
				}
			}
		}
		if ($firstParts[1] -eq "COMSysApp") { break }
	}

    # Checking processes
	Write-Host "Checking processes" -ForegroundColor Cyan
	$firstProcs = @()
	foreach($firstProcesse in $firstProcesses)
	{
		$tmp = $firstProcesse.Split(" ", [StringSplitOptions]::RemoveEmptyEntries)
		if ($tmp.Count -gt 0)
		{
			$firstProcs += $tmp[$tmp.Count - 1]
		}
	}
	$firstProcs = $firstProcs | Select-Object -Unique
	$actualProcs = @()
	foreach($actualProcesse in $actualProcesses)
	{
		$tmp = $actualProcesse.Split(" ", [StringSplitOptions]::RemoveEmptyEntries)
		if ($tmp.Count -gt 0)
		{
			$actualProcs += $tmp[$tmp.Count - 1]
		}
	}
	$actualProcs = $actualProcs | Select-Object -Unique
	foreach($firstProc in $firstProcs)
	{
		if ($actualProcs -notcontains $firstProc)
		{
			Write-Warning "Process $($firstProc) not found after migration"
		}
	}
	
	# DONE
	Write-Host "Update to 2022 DONE!" -ForegroundColor Green
	"" | Set-Content -Path "$reportServerDir\Done.txt"
}

Stop-Transcript

# SIG # Begin signature block
# MII2OwYJKoZIhvcNAQcCoII2LDCCNigCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBSfszzI9+PQJNY
# Qb5Exwka2ZsDOVhvMhi9NsXAWQpFHqCCFIswggWiMIIEiqADAgECAhB4AxhCRXCK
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
# KwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEILv0ikxX
# /IkWk3OF0OUHuYsZHhdHJQ+XrQvBKmVY49I5MA0GCSqGSIb3DQEBAQUABIICABA1
# vTHVV/T8STN/kKK1y1DdA1iCiyDxUIywHtch/iCCTxe+i8Z6ecygfifZADX/D/Li
# LQ+9KR3Y9Pzzq8KOgLCz5/l9+16g6TeaEl5Ibhw8nHSMFkc/0dwWT3WC0p9FB1vf
# VEhJhtONsISPJyo8lIOyoJ40oJXzqoTqYN+6rd3WmgxQZdbQudAYGPAaVGhO+3cq
# G8SC3SjO5Xp+nQnluYHfWQzk/CGchmI6S7QEn+nLZjEP9h0JRubtC0NuFw2uEleU
# fppxH+yA6lZ4/SzV/Tb4XAwrM6qpH9k+Wg04zQko6LD0dGOBhlX4S3IBZVwF84ja
# FYvCZHEhN6z3MOuc/ENYxi889f9zIxN0pxREzD9VGRKEXTN3NwBBrKzdheqoBz9o
# rGr0YF26NVs0MCaScQdt8zR+0l69REhxPmpjI/EEkMqAMU3gdCDIceCxEbqAe5JP
# OsFVIIvh59mUzAWSAIK//geInakOxO47ZthCKKtI0ptrtsKVnDKl5YjI1IRmcma+
# wbKAebcYoE12KteIt8fckHZSubHqQ/bzR92pZ2KXK9q+0/8I2wBWeLSARvpAFGrO
# ZRn1yTWqnht08cpZd5yNcRFQOWLdoOHJejzeX8hgpfcTzz046/qw8KO04kDJz6EF
# bxeRsdKGthckTXZ0GSAMWu0Am/cR9vbBjoAtxmaFoYId7TCCHekGCisGAQQBgjcD
# AwExgh3ZMIId1QYJKoZIhvcNAQcCoIIdxjCCHcICAQMxDTALBglghkgBZQMEAgIw
# geQGCyqGSIb3DQEJEAEEoIHUBIHRMIHOAgEBBgsrBgEEAaAyAgMCAjAxMA0GCWCG
# SAFlAwQCAQUABCCdY1yKW3I6UD+0LxGMGRw6CPZJ1m+95YbvsAWR/sW+IQIUCLMW
# kF2yk6AVg+K/iNO3pT2SdIUYDzIwMjYxMjAxMDc0NDQzWjADAgEBoF2kWzBZMQsw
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
# BDEyBDBsHoBLPjdGBj9vHtMvzo+OgjZEuz2ri87TQbJbcCNglPM1Ci6985MQvR31
# 9a9E0PYwgbQGCyqGSIb3DQEJEAIvMYGkMIGhMIGeMIGbBCCghDHv7c8v8oswvL+j
# UVXYRDXjMG40Mj0WjWCq88NCFDB3MGKkYDBeMQswCQYDVQQGEwJCRTEZMBcGA1UE
# ChMQR2xvYmFsU2lnbiBudi1zYTE0MDIGA1UEAxMrR2xvYmFsU2lnbiBPZmZsaW5l
# IFI0NSBUaW1lc3RhbXBpbmcgQ0EgMjAyNQIRAIbdZlhVqkp1Nz9GwRvGNnowDQYJ
# KoZIhvcNAQEMBQAEggGAFoaBWZhWM1+du+V/BvDkH07IuEceLLesC0GA/o84C2Vh
# QtiLYiGR2hcOpBvR6rshMokbiaNYwsjpZAhuZdaTtG9vGb3j1OMnM2pmA9oAL5NQ
# JFy3OFgypMM4ayEkiBW3X+wFwyPyGLJ3fm1zueeSNMVDF7+QfRDCPJbWBVItO41R
# bnQwlRpAr9qbH4m2NtGmmi/KiJAPWMkXo9xv4FY/9fNadhXnlx4rdJ3PmrqKhJYL
# +QB81Apft9CF7tD5/swGO9hHpf+5ynNTAKH+TH0NYms8DpOHhzIdRvsfXd+8N87B
# cOe5sziHDg3kQVyThYgWoHIYbN1Fh0+O4/4fyBKK0YBBr7tVP5QbOWa2r76TyZEB
# i/4tii2qofznzRgEr9MitWGqdezQuADctvfvqT3zfP6Kwq9HNTJxmN+EaYAIMHDM
# TFsVdwrarN49hHg35nJe/lGNKVKMduXMqOw8y1rRPVKTZk/K9CmbIz2aVKyUu9Ok
# cWSPqb5WTTgpjVQG5dcu
# SIG # End signature block
