[CmdletBinding(DefaultParameterSetName = 'Reuse')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Create')]
    [switch]$CreateCertificate,
    [Parameter(Mandatory, ParameterSetName = 'Reuse')]
    [ValidatePattern('^[0-9A-Fa-f]{40}$')]
    [string]$SigningCertificateThumbprint,
    [string]$InnoCompiler = (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Build as the ordinary user. Elevate only the separate trust or installation step.'
}
if ($PSCmdlet.ParameterSetName -eq 'Create') {
    if (-not $CreateCertificate) { throw 'Explicit certificate creation is required.' }
    $options = @{
        Type = 'CodeSigningCert'
        Subject = 'CN=SBMS Local Personal Code Signing'
        CertStoreLocation = 'Cert:\CurrentUser\My'
        KeyAlgorithm = 'RSA'
        KeyLength = 3072
        HashAlgorithm = 'SHA256'
        KeyExportPolicy = 'NonExportable'
        NotAfter = (Get-Date).AddYears(3)
    }
    $certificate = New-SelfSignedCertificate @options
} else {
    $certificate = Get-Item -LiteralPath ('Cert:\CurrentUser\My\' + $SigningCertificateThumbprint)
}
if (-not $certificate.HasPrivateKey -or
    $certificate.NotBefore -gt (Get-Date) -or $certificate.NotAfter -le (Get-Date)) {
    throw 'The selected certificate must have a usable private key and be currently valid.'
}
$eku = $certificate.EnhancedKeyUsageList | Where-Object { $_.ObjectId.Value -eq '1.3.6.1.5.5.7.3.3' }
if (-not $eku) { throw 'The certificate is not a code-signing certificate.' }
if ($certificate.Subject -ne 'CN=SBMS Local Personal Code Signing' -or
    $certificate.Issuer -ne $certificate.Subject) {
    throw 'Use the dedicated personal SBMS signing certificate created by this script.'
}
$publicDirectory = Join-Path $PSScriptRoot 'target\local-signing'
New-Item -ItemType Directory -Path $publicDirectory -Force | Out-Null
$publicPath = Join-Path $publicDirectory ($certificate.Thumbprint + '.cer')
Export-Certificate -Cert $certificate -FilePath $publicPath -Type CERT -Force | Out-Null
Write-Host "Personal certificate thumbprint: $($certificate.Thumbprint)"
Write-Host "Public certificate: $publicPath"
Write-Host 'No private key is exported and no trust store is changed.'
if ($PSCmdlet.ParameterSetName -eq 'Create') {
    Write-Host 'Certificate created. Independently approve trust according to your administrator policy, then rerun with -SigningCertificateThumbprint.'
    return
}
& (Join-Path $PSScriptRoot 'build-installer.ps1') -SigningCertificateThumbprint $certificate.Thumbprint -InnoCompiler $InnoCompiler
