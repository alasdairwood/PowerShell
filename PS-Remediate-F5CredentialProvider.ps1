<#
.SYNOPSIS
    Renames F5 VPN Credential Provider DLL files.

.DESCRIPTION
    This script is designed for use with Microsoft Intune Remediations
    within the NHS Lanarkshire endpoint management environment.

    The purpose of this script is to disable the identified F5 VPN
    Credential Provider DLL files by renaming them with a .old extension.

    The script checks for the existence of:

        C:\Program Files (x86)\F5 VPN

    If the directory exists, the following files are checked:

        F5CredProv.dll
        F5CredProv64.dll

    Where present, the files are renamed as follows:

        F5CredProv.dll   -> F5CredProv.dll.old
        F5CredProv64.dll -> F5CredProv64.dll.old

    If the directory or individual files do not exist, they are
    skipped without generating an error.

    Existing .old files are not overwritten.

    The script records successful operations and failures through
    standard output for reporting within Microsoft Intune.

    No files are deleted.

.NOTES
    Script Name : Remediate-F5CredentialProvider.ps1
    Author      : Alasdair Wood
    Organisation: NHS Lanarkshire
    Created     : 22/12/2026 19:58 GMT
    Version     : 1.0
    Platform    : Windows 10 / Windows 11
    Management  : Microsoft Intune Remediations
    Execution   : SYSTEM
    Architecture: 64-bit PowerShell

.EXITCODES
    0 - Remediation completed successfully or no action required.
    1 - One or more remediation operations failed.

.CHANGELOG
    Version 1.0 - 22/12/2026
    Initial release.
    Added file renaming functionality for F5 Credential Provider DLLs.
    Added error handling and Intune reporting output.

.WARNING
    Renaming Credential Provider DLL files may affect Windows
    authentication functionality.

    Deployment should be tested against a controlled device group
    before wider production rollout.

    A restart may be required for changes to take effect.
#>

$ErrorActionPreference = "Stop"

$FolderPath = "C:\Program Files (x86)\F5 VPN"

$Files = @(
    "F5CredProv.dll",
    "F5CredProv64.dll"
)

# Check folder exists
if (-not (Test-Path -LiteralPath $FolderPath -PathType Container)) {
    Write-Output "F5 VPN folder not found. No action required."
    exit 0
}

$Failures = 0

foreach ($File in $Files) {

    $FilePath = Join-Path -Path $FolderPath -ChildPath $File
    $NewFileName = "$File.old"
    $NewFilePath = Join-Path -Path $FolderPath -ChildPath $NewFileName

    # Check original file exists
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        Write-Output "$File not found. Skipping."
        continue
    }

    # Avoid overwriting an existing renamed file
    if (Test-Path -LiteralPath $NewFilePath) {
        Write-Output "Cannot rename $File because $NewFileName already exists."
        $Failures++
        continue
    }

    try {

        Rename-Item -LiteralPath $FilePath -NewName $NewFileName -ErrorAction Stop

        Write-Output "Successfully renamed $File to $NewFileName"

    }
    catch {

        Write-Output "Failed to rename $File. Error: $($_.Exception.Message)"
        $Failures++

    }
}

if ($Failures -gt 0) {
    Write-Output "Remediation completed with $Failures failure(s)."
    exit 1
}

Write-Output "F5 Credential Provider remediation completed successfully."
exit 0