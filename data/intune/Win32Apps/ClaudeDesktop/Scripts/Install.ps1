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
    13.12.2026 Konrad Brunner       Initial Version. MSIX provisioning based on Anthropic's official Install-Claude.ps1 (downloads.claude.ai/releases/enterprise/intune), reduced to the bundled-MSIX machine-scope path; Alya wrapper structure, hooks and marker coordination with ClaudeCoworkDesktop added
    13.12.2026 Konrad Brunner       Sideloading preflight: AllowAllTrustedApps MDM/GPO policy check (read-only, policy never set), exit -2020 (failed, no retry) when blocked (decision Koni)

#>

<#
.SYNOPSIS
Installs Claude Desktop machine-wide by provisioning the bundled MSIX package for all users.

.DESCRIPTION
The Install.ps1 script checks if it is running in a 64-bit PowerShell process and relaunches itself in 64-bit mode if not. It verifies the Authenticode signature and the Anthropic publisher identity of the bundled Claude*.msix, then provisions it machine-wide with Add-AppxProvisionedPackage -SkipLicense (Intune install behavior System). Existing signed-in users get the package registered at their next sign-in. The script is idempotent: an equal or newer provisioned version (e.g. via Claude's in-app auto-updater) is never downgraded. A registry marker under HKLM\SOFTWARE\AlyaConsulting\IntuneApps\ClaudeDesktop coordinates the shared MSIX with the ClaudeCoworkDesktop add-on package. Logging is created in the AlyaConsulting logs folder under ProgramData.

.INPUTS
None. The script does not take pipeline input.

.OUTPUTS
Integer. Returns a process exit code indicating the outcome of the installation execution.

.EXAMPLE
PS> .\Install.ps1

.NOTES
Copyright          : (c) Alya Consulting, 2019-2026
Author             : Konrad Brunner
License            : GNU General Public License v3.0 or later (https://www.gnu.org/licenses/gpl-3.0.txt)
Base Configuration : https://alyaconsulting.ch/Solutions/AlyaBasisKonfiguration.
#>

[CmdletBinding()]
Param(
)

$exitCode = 0
$AlyaTimeString = (Get-Date).ToString("yyyyMMddHHmmssfff")
$AlyaScriptName = Split-Path $PSCommandPath -Leaf
$AlyaScriptDir = Split-Path $PSCommandPath -Parent

if (![System.Environment]::Is64BitProcess)
{
    Write-Host "Launching 64bit PowerShell"
    $arguments = ""
    foreach($key in $MyInvocation.BoundParameters.keys)
    {
        switch($MyInvocation.BoundParameters[$key].GetType().Name)
        {
            "SwitchParameter" {if($MyInvocation.BoundParameters[$k].IsPresent) { $arguments += "-$key " } }
            "String"          { $arguments += "-$key `"$($MyInvocation.BoundParameters[$key])`" " }
            "Int32"           { $arguments += "-$key $($MyInvocation.BoundParameters[$key]) " }
            "Boolean"         { $arguments += "-$key `$$($MyInvocation.BoundParameters[$key]) " }
        }
    }
    $sysNativePowerShell = "$($PSHOME.ToLower().Replace("syswow64", "sysnative"))\powershell.exe"
    $pinfo = New-Object System.Diagnostics.ProcessStartInfo
    $pinfo.FileName = $sysNativePowerShell
    $pinfo.Arguments = "-ex bypass -file `"$PSCommandPath`" $arguments"
    $pinfo.RedirectStandardError = $true
    $pinfo.RedirectStandardOutput = $true
    $pinfo.CreateNoWindow = $true
    $pinfo.UseShellExecute = $false
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $pinfo
    $p.Start() | Out-Null
    $stdout = $p.StandardOutput.ReadToEnd()
    if (-Not [string]::IsNullOrEmpty($stdout)) { Write-Host $stdout }
    $stderr = $p.StandardError.ReadToEnd()
    if (-Not [string]::IsNullOrEmpty($stderr)) { Write-Error $stderr }
    $exitCode = $p.ExitCode
}
else
{
    Start-Transcript -Path "C:\ProgramData\AlyaConsulting\Logs\$($AlyaScriptName)-ClaudeDesktop-$($AlyaTimeString).log" -Force

    # Claude package identity (pins Anthropic's signing publisher, not the Store build)
    $packageName = "Claude"
    $publisherId = "pzs8sxrjxfjjc"
    $packageFamilyName = "${packageName}_${publisherId}"
    $markerKey = "HKLM:\SOFTWARE\AlyaConsulting\IntuneApps\ClaudeDesktop"

    function Get-MsixIdentity
    {
        param([string]$Path)
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
        try
        {
            $entry = $zip.Entries | Where-Object { $_.FullName -eq "AppxManifest.xml" } | Select-Object -First 1
            if (-Not $entry) { throw "AppxManifest.xml not found in $Path" }
            $reader = New-Object System.IO.StreamReader($entry.Open())
            try
            {
                [xml]$manifest = $reader.ReadToEnd()
            }
            finally
            {
                $reader.Dispose()
            }
            $identity = @{
                Version = [Version]$manifest.Package.Identity.Version
                Publisher = [string]$manifest.Package.Identity.Publisher
            }
            $identity
        }
        finally
        {
            $zip.Dispose()
        }
    }

    function Get-MsixPublisherId
    {
        # The publisher-hash suffix Windows derives for a PackageFamilyName:
        # first 8 bytes of SHA-256(UTF-16LE(publisher DN)), Crockford base32.
        param([string]$Publisher)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try
        {
            $hash = $sha.ComputeHash([System.Text.Encoding]::Unicode.GetBytes($Publisher))
        }
        finally
        {
            $sha.Dispose()
        }
        $bits = ""
        foreach ($b in $hash[0..7]) { $bits += [Convert]::ToString($b, 2).PadLeft(8, "0") }
        $bits += "0"
        $alphabet = "0123456789abcdefghjkmnpqrstvwxyz"
        $out = ""
        for ($i = 0; $i -lt 65; $i += 5)
        {
            $out += $alphabet[[Convert]::ToInt32($bits.Substring($i, 5), 2)]
        }
        $out
    }

    function Get-ProvisionedClaudeVersion
    {
        # Machine-wide (staged) copy only - a per-user registration must not count here.
        $versions = @()
        try
        {
            $provisioned = @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue |
                Where-Object { $_.DisplayName -eq $packageName -and $_.PackageName -like "*__$publisherId" })
            if ($provisioned.Count -gt 0)
            {
                $versions += @($provisioned | ForEach-Object { [Version]$_.Version })
            }
        }
        catch {}
        if ($versions.Count -eq 0) { return $null }
        ($versions | Sort-Object -Descending | Select-Object -First 1)
    }

    function Remove-SystemOnlyClaudeCopy
    {
        # A copy registered only for the SYSTEM account (no person holds Claude, none is
        # provisioned) is a leftover that can block this install. Defensive: never block
        # the install on errors here.
        try
        {
            $heldByPeople = @(Get-AppxPackage -Name $packageName -AllUsers -ErrorAction Stop |
                Where-Object { $_.PackageFamilyName -eq $packageFamilyName -and
                    @($_.PackageUserInformation | Where-Object { "$($_.UserSecurityId.Sid)" -ne "S-1-5-18" }).Count -gt 0 })
            $provisioned = @(Get-AppxProvisionedPackage -Online -ErrorAction Stop |
                Where-Object { $_.DisplayName -eq $packageName -and $_.PackageName -like "*__$publisherId" })
            if ($heldByPeople.Count -eq 0 -and $provisioned.Count -eq 0)
            {
                $systemOnly = @(Get-AppxPackage -Name $packageName -ErrorAction Stop |
                    Where-Object { $_.PackageFamilyName -eq $packageFamilyName })
                foreach ($pkg in $systemOnly)
                {
                    Write-Host "Removing $($pkg.PackageFullName): registered only for the SYSTEM account, no one can start it, and it can block this install."
                    Remove-AppxPackage -Package $pkg.PackageFullName
                }
            }
        }
        catch
        {
            Write-Host "WARNING: could not check for or remove a SYSTEM-only Claude copy ($($_.Exception.Message)) - continuing."
        }
    }

    function Set-ClaudeAppMarker
    {
        param([string]$MarkerKey, [string]$Version)
        if (-Not (Test-Path $MarkerKey))
        {
            $null = New-Item -Path $MarkerKey -Force
        }
        Set-ItemProperty -Path $MarkerKey -Name "Version" -Value $Version
        Set-ItemProperty -Path $MarkerKey -Name "InstalledOn" -Value (Get-Date).ToString("o")
    }

    try
    {
        $ErrorActionPreference = "Stop"

        # --- Alya Install Diagnostics: preflight ---
        $alyaDiagHelper = Join-Path $AlyaScriptDir "AlyaInstallDiagnostics.ps1"
        if (Test-Path $alyaDiagHelper)
        {
            . $alyaDiagHelper
            $alyaPreflightExitCode = Invoke-AlyaInstallPreflight -Mode Install -InstallerType Script -ScriptDir $AlyaScriptDir
            if ($alyaPreflightExitCode -ne 0)
            {
                Write-AlyaInstallDiagnostics -Mode Install -ExitCode $alyaPreflightExitCode -InstallerType Script -ScriptDir $AlyaScriptDir
                $exitCode = $alyaPreflightExitCode
                Stop-Transcript
                exit $exitCode
            }
        }

        # --- Sideloading policy preflight (AllowAllTrustedApps) ---
        # MSIX provisioning requires sideloading of trusted apps. An explicit MDM/GPO
        # policy of 0 blocks it (Add-AppxProvisionedPackage would fail with 0x80073CFF).
        # Without an explicit policy Windows 10 1607+ allows trusted signed apps.
        # MDM policy wins over GPO. Blocked -> exit -2020 (failed, NO retry - a policy
        # fix is required first). The policy is never set by this script.
        try
        {
            $sideloadingPolicyValue = $null
            $sideloadingPolicySource = ""
            $mdmPolicyPath = "HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\ApplicationManagement"
            if (Test-Path $mdmPolicyPath)
            {
                $mdmProp = Get-ItemProperty -Path $mdmPolicyPath -Name "AllowAllTrustedApps" -ErrorAction SilentlyContinue
                if ($null -ne $mdmProp)
                {
                    $sideloadingPolicyValue = $mdmProp.AllowAllTrustedApps
                    $sideloadingPolicySource = "MDM policy ApplicationManagement/AllowAllTrustedApps"
                }
            }
            if ($null -eq $sideloadingPolicyValue)
            {
                $gpoPolicyPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Appx"
                if (Test-Path $gpoPolicyPath)
                {
                    $gpoProp = Get-ItemProperty -Path $gpoPolicyPath -Name "AllowAllTrustedApps" -ErrorAction SilentlyContinue
                    if ($null -ne $gpoProp)
                    {
                        $sideloadingPolicyValue = $gpoProp.AllowAllTrustedApps
                        $sideloadingPolicySource = "GPO policy Windows\Appx\AllowAllTrustedApps"
                    }
                }
            }
            if ($null -ne $sideloadingPolicyValue -and $sideloadingPolicyValue -eq 0)
            {
                Write-Host "ERROR: Sideloading is disabled by $sideloadingPolicySource (value 0). MSIX provisioning would fail with 0x80073CFF."
                Write-Host "Enable 'Allow all trusted apps to install' (ApplicationManagement/AllowAllTrustedApps) on the device, then rerun. Exiting with -2020 (failed, no retry)."
                if (Get-Command Write-AlyaInstallDiagnostics -ErrorAction SilentlyContinue)
                {
                    Write-AlyaInstallDiagnostics -Mode Install -ExitCode -2020 -InstallerType Script -ScriptDir $AlyaScriptDir
                }
                $exitCode = -2020
                Stop-Transcript
                exit $exitCode
            }
            if ($null -eq $sideloadingPolicyValue)
            {
                Write-Host "Sideloading preflight passed (no explicit policy - Windows 10 1607+ allows trusted signed apps by default)."
            }
            else
            {
                Write-Host "Sideloading preflight passed ($sideloadingPolicySource = $sideloadingPolicyValue)."
            }
        }
        catch
        {
            Write-Host "WARNING: sideloading policy check failed unexpectedly ($($_.Exception.Message)) - proceeding without preflight."
        }

        # Locate the bundled MSIX (exactly one; refuse to guess between multiple builds)
        $candidates = @(Get-ChildItem -Path $AlyaScriptDir -Filter "Claude*.msix")
        if ($candidates.Count -ne 1)
        {
            throw "Expected exactly one Claude*.msix beside Install.ps1, found $($candidates.Count). Package exactly one MSIX into the .intunewin."
        }
        $msixPath = $candidates[0].FullName
        Write-Host "Using bundled MSIX: $msixPath"

        $identity = Get-MsixIdentity -Path $msixPath
        $packageVersion = $identity.Version
        Write-Host "Package version: $packageVersion"

        # Verify signature and pin the publisher identity. The MSIX is bundled from
        # Anthropic's official endpoint by Download.ps1; Windows enforces the trusted
        # chain again during provisioning.
        $signature = Get-AuthenticodeSignature -FilePath $msixPath
        if ($signature.Status -ne "Valid")
        {
            throw "MSIX at $msixPath failed Authenticode validation (status: $($signature.Status))."
        }
        $actualId = Get-MsixPublisherId -Publisher $identity.Publisher
        if ($actualId -ne $publisherId)
        {
            throw "MSIX publisher '$($identity.Publisher)' (family suffix $actualId) is not Claude's expected publisher (family suffix $publisherId). Signer: $($signature.SignerCertificate.Subject)."
        }

        # Idempotency / no-downgrade: an equal or newer provisioned version (e.g. via
        # Claude's auto-updater) is left untouched.
        $provisionedVersion = Get-ProvisionedClaudeVersion
        if ($null -ne $provisionedVersion -and $provisionedVersion -ge $packageVersion)
        {
            Write-Host "Claude $provisionedVersion is already provisioned at >= the packaged version. Nothing to do."
        }
        else
        {
            Remove-SystemOnlyClaudeCopy
            Write-Host "Provisioning $msixPath for all users (Add-AppxProvisionedPackage)."
            $null = Add-AppxProvisionedPackage -Online -PackagePath $msixPath -SkipLicense
            Write-Host "Provisioned. Existing signed-in users will get the package registered at next sign-in."
        }

        Set-ClaudeAppMarker -MarkerKey $markerKey -Version $packageVersion.ToString()
        Write-Host "Install complete."
    }
    catch
    {
        $message = $_.Exception.Message
        # 0x80073D06: a newer version is already installed (auto-updater ran ahead).
        if ($message -match "0x80073D06")
        {
            Write-Host "A newer version of Claude is already installed (0x80073D06). Treating as success."
            try { Set-ClaudeAppMarker -MarkerKey $markerKey -Version $packageVersion.ToString() } catch {}
            $exitCode = 0
        }
        else
        {
            try { Write-Error ($_.Exception | ConvertTo-Json -Depth 1) -ErrorAction Continue } catch {}
            Write-Error ($_.Exception) -ErrorAction Continue
            $exitCode = -1
        }
    }

    # --- Alya Install Diagnostics: failure diagnostics ---
    if ((Get-Command Write-AlyaInstallDiagnostics -ErrorAction SilentlyContinue) -and ($exitCode -notin @(0, 1707, 3010, 1641)))
    {
        Write-AlyaInstallDiagnostics -Mode Install -ExitCode $exitCode -InstallerType Script -ScriptDir $AlyaScriptDir
    }

    Stop-Transcript
}

exit $exitCode
