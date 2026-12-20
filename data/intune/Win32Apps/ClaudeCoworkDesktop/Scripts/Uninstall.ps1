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
    13.12.2026 Konrad Brunner       Initial Version. MSIX removal based on Anthropic's official Uninstall-Claude.ps1 (downloads.claude.ai/releases/enterprise/intune), machine scope; marker coordination with ClaudeDesktop added

#>

<#
.SYNOPSIS
Uninstalls the Claude Cowork add-on marker and removes the shared Claude MSIX package only when ClaudeDesktop is no longer installed.

.DESCRIPTION
The Uninstall.ps1 script checks whether it is running in a 64-bit PowerShell environment and restarts itself if necessary. It removes its own registry marker under HKLM\SOFTWARE\AlyaConsulting\IntuneApps\ClaudeCoworkDesktop. If the ClaudeDesktop marker is still present, the shared Claude MSIX package is kept installed. Otherwise (ClaudeDesktop came in only as a dependency) the provisioned package is removed, the package is deregistered for all users and a copy left registered only for the SYSTEM account is cleared. The VirtualMachinePlatform Windows feature is intentionally NOT disabled - other components (WSL2, Docker, Windows Sandbox) may use it. Per-user data stays on the device by design.

.INPUTS
None. The script does not accept pipeline input.

.OUTPUTS
Integer. Returns 0 if the uninstallation was successful or -1 if an error occurred.

.EXAMPLE
PS> .\Uninstall.ps1
Runs the script to uninstall the Claude Cowork add-on and logs the results in C:\ProgramData\AlyaConsulting\Logs.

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
    Start-Transcript -Path "C:\ProgramData\AlyaConsulting\Logs\$($AlyaScriptName)-ClaudeCoworkDesktop-$($AlyaTimeString).log" -Force

    # Claude package identity (pins Anthropic's signing publisher, not the Store build)
    $packageName = "Claude"
    $publisherId = "pzs8sxrjxfjjc"
    $packageFamilyName = "${packageName}_${publisherId}"
    $markerKey = "HKLM:\SOFTWARE\AlyaConsulting\IntuneApps\ClaudeCoworkDesktop"
    $desktopMarkerKey = "HKLM:\SOFTWARE\AlyaConsulting\IntuneApps\ClaudeDesktop"

    function Remove-ClaudeMsixMachineWide
    {
        $provisioned = @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -eq $packageName -and $_.PackageName -like "*__$publisherId" })
        foreach ($pkg in $provisioned)
        {
            Write-Host "Removing provisioned package $($pkg.PackageName)."
            $null = Remove-AppxProvisionedPackage -Online -PackageName $pkg.PackageName
        }

        $installed = @(Get-AppxPackage -Name $packageName -AllUsers -ErrorAction SilentlyContinue |
            Where-Object { $_.PackageFamilyName -eq $packageFamilyName })
        foreach ($pkg in $installed)
        {
            Write-Host "Removing $($pkg.PackageFullName) for all users."
            $removeErrors = $null
            Remove-AppxPackage -Package $pkg.PackageFullName -AllUsers -ErrorAction Continue -ErrorVariable removeErrors
            foreach ($e in $removeErrors) { Write-Host "Remove-AppxPackage error: $($e.Exception.Message)" }
        }

        # Remove-AppxPackage -AllUsers can leave a copy registered only for SYSTEM.
        # The same command without -AllUsers, run as SYSTEM, clears it.
        try
        {
            $heldByPeople = @(Get-AppxPackage -Name $packageName -AllUsers -ErrorAction Stop |
                Where-Object { $_.PackageFamilyName -eq $packageFamilyName -and
                    @($_.PackageUserInformation | Where-Object { "$($_.UserSecurityId.Sid)" -ne "S-1-5-18" }).Count -gt 0 })
            $stillProvisioned = @(Get-AppxProvisionedPackage -Online -ErrorAction Stop |
                Where-Object { $_.DisplayName -eq $packageName -and $_.PackageName -like "*__$publisherId" })
            if ($heldByPeople.Count -eq 0 -and $stillProvisioned.Count -eq 0)
            {
                $systemOnly = @(Get-AppxPackage -Name $packageName -ErrorAction Stop |
                    Where-Object { $_.PackageFamilyName -eq $packageFamilyName })
                foreach ($pkg in $systemOnly)
                {
                    Write-Host "Removing $($pkg.PackageFullName), which is registered only for the SYSTEM account."
                    Remove-AppxPackage -Package $pkg.PackageFullName
                }
            }
        }
        catch
        {
            Write-Host "WARNING: could not check for or remove a SYSTEM-only Claude copy ($($_.Exception.Message))."
        }

        # List again with -ErrorAction Stop: exit code 0 must mean the package is gone.
        $left = @(Get-AppxPackage -Name $packageName -AllUsers -ErrorAction Stop |
            Where-Object { $_.PackageFamilyName -eq $packageFamilyName })
        $leftProvisioned = @(Get-AppxProvisionedPackage -Online -ErrorAction Stop |
            Where-Object { $_.DisplayName -eq $packageName -and $_.PackageName -like "*__$publisherId" })
        foreach ($pkg in $left)
        {
            Write-Host "Still on this device: $($pkg.PackageFullName), status $($pkg.Status)."
        }
        foreach ($pkg in $leftProvisioned)
        {
            Write-Host "Still provisioned: $($pkg.PackageName)."
        }
        if ($left.Count -gt 0 -or $leftProvisioned.Count -gt 0)
        {
            throw "Claude is still on this device after the uninstall; the lines above list what is left. Quit running Claude instances and retry."
        }
        Write-Host "Claude MSIX removed."
    }

    try
    {
        $ErrorActionPreference = "Stop"

        # --- Alya Install Diagnostics: preflight ---
        $alyaDiagHelper = Join-Path $AlyaScriptDir "AlyaInstallDiagnostics.ps1"
        if (Test-Path $alyaDiagHelper)
        {
            . $alyaDiagHelper
            $alyaPreflightExitCode = Invoke-AlyaInstallPreflight -Mode Uninstall -InstallerType Script -ScriptDir $AlyaScriptDir
            if ($alyaPreflightExitCode -ne 0)
            {
                Write-AlyaInstallDiagnostics -Mode Uninstall -ExitCode $alyaPreflightExitCode -InstallerType Script -ScriptDir $AlyaScriptDir
                $exitCode = $alyaPreflightExitCode
                Stop-Transcript
                exit $exitCode
            }
        }

        if (Test-Path $markerKey)
        {
            Remove-Item -Path $markerKey -Recurse -Force
            Write-Host "Removed marker $markerKey"
        }

        if (Test-Path $desktopMarkerKey)
        {
            Write-Host "ClaudeDesktop is still installed (marker present) - keeping the shared Claude MSIX."
        }
        else
        {
            Remove-ClaudeMsixMachineWide
        }

        Write-Host "The VirtualMachinePlatform feature stays enabled (may be used by WSL2, Docker, Windows Sandbox)."
        Write-Host "Per-user data (settings, sign-in, Cowork tasks) stays on the device by design."
        Write-Host "Uninstall complete."
    }
    catch
    {
        try { Write-Error ($_.Exception | ConvertTo-Json -Depth 1) -ErrorAction Continue } catch {}
        Write-Error ($_.Exception) -ErrorAction Continue
        $exitCode = -1
    }

    # --- Alya Install Diagnostics: failure diagnostics ---
    if ((Get-Command Write-AlyaInstallDiagnostics -ErrorAction SilentlyContinue) -and ($exitCode -notin @(0, 1707, 3010, 1641)))
    {
        Write-AlyaInstallDiagnostics -Mode Uninstall -ExitCode $exitCode -InstallerType Script -ScriptDir $AlyaScriptDir
    }

    Stop-Transcript
}

exit $exitCode
