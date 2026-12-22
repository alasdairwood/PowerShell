<#
.SYNOPSIS
    Detects the presence of F5 VPN Credential Provider DLL files.

.DESCRIPTION
    This script is designed for use with Microsoft Intune Remediations
    within the NHS Lanarkshire endpoint management environment.

    The script checks for the existence of the following directory:

        C:\Program Files (x86)\F5 VPN

    If the directory exists, the script checks for:

        F5CredProv.dll
        F5CredProv64.dll

    If either DLL is detected, the script returns exit code 1,
    instructing Microsoft Intune to execute the associated
    remediation script.

    If the directory or both DLL files are absent, the script
    exits successfully without making changes.

    This script performs detection only. No files are modified.

.NOTES
    Script Name : PS-Detect-F5CredentialProvider.ps1
    Author      : Alasdair Wood
    Organisation: NHS Lanarkshire
    Created     : 22/12/2026 19:58 GMT
    Version     : 1.0
    Platform    : Windows 10 / Windows 11
    Management  : Microsoft Intune Remediations
    Execution   : SYSTEM
    Architecture: 64-bit PowerShell

.EXITCODES
    0 - Compliant. No remediation required.
    1 - Non-compliant. Remediation required.

.CHANGELOG
    Version 1.0 - 22/12/2026
    Initial release.
    Added detection for F5 Credential Provider DLL files.
#>

$FolderPath = "C:\Program Files (x86)\F5 VPN"

$Files = @(
    "F5CredProv.dll",
    "F5CredProv64.dll"
)

# Check folder exists
if (-not (Test-Path -LiteralPath $FolderPath -PathType Container)) {
    Write-Output "F5 VPN folder not found. No remediation required."
    exit 0
}

# Check for files
$FilesFound = @()

foreach ($File in $Files) {

    $FilePath = Join-Path -Path $FolderPath -ChildPath $File

    if (Test-Path -LiteralPath $FilePath -PathType Leaf) {
        $FilesFound += $File
    }
}

# Trigger remediation if files exist
if ($FilesFound.Count -gt 0) {
    Write-Output "F5 Credential Provider files detected: $($FilesFound -join ', ')"
    exit 1
}

Write-Output "No F5 Credential Provider files detected. No remediation required."
exit 0