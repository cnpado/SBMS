# Kept separate so installation tests never touch machine certificate stores.
function Invoke-SbmsCertificateStore {
    param(
        [Parameter(Mandatory)][ValidateSet('Root', 'TrustedPublisher')][string]$Name,
        [Parameter(Mandatory)][Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
        [Parameter(Mandatory)][ValidateSet('Contains')][string]$Action
    )
    $store = [Security.Cryptography.X509Certificates.X509Store]::new($Name, 'LocalMachine')
    try {
        $store.Open('ReadOnly')
        return $store.Certificates.Find('FindByThumbprint', $Certificate.Thumbprint, $false).Count -gt 0
    }
    finally { $store.Close() }
}
# This boundary is mocked in installer tests; never run a real PnP mutation there.
function Invoke-SbmsDriverPnPUtil {
    param([Parameter(Mandatory)][string]$DriverInf)
    $pnpUtil = Join-Path ([Environment]::SystemDirectory) 'pnputil.exe'
    & $pnpUtil /add-driver $DriverInf /install | Out-Host
    return $LASTEXITCODE
}

function Invoke-SbmsDriverInstall {
    param(
        [Parameter(Mandatory)][string]$DriverInf,
        [switch]$TrustCertificate,
        [ref]$RestartRequired
    )

    $directory = Split-Path -Parent $DriverInf
    $certificatePath = Join-Path $directory 'SBMS.cer'
    # This installer never modifies certificate stores.
    if (Test-Path -LiteralPath $certificatePath) {
        $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($certificatePath)
        $catalog = Join-Path $directory 'SBMSIndirectDisplay.cat'
        $binary = Join-Path $directory 'SBMSIndirectDisplay.dll'
        foreach ($path in @($catalog, $binary)) {
            $signature = Get-AuthenticodeSignature -LiteralPath $path
            if (-not $signature.SignerCertificate -or
                $signature.SignerCertificate.Thumbprint -ne $certificate.Thumbprint) {
                throw "Bundled certificate does not match the driver signer: $path"
            }
            if ($signature.Status -eq 'HashMismatch' -or $signature.Status -eq 'NotSigned') {
                throw "Driver signature validation failed: $path ($($signature.Status))"
            }
        }
        foreach ($name in @('Root', 'TrustedPublisher')) {
            if (-not (Invoke-SbmsCertificateStore -Name $name -Certificate $certificate -Action Contains)) {
                throw 'The SBMS signing certificate is not already trusted. Setup will not enroll a root or publisher certificate.'
            }
        }
        foreach ($path in @($catalog, $binary)) {
            $signature = Get-AuthenticodeSignature -LiteralPath $path
            if ($signature.Status -ne 'Valid') {
                throw "Driver signature validation failed: $path ($($signature.Status))"
            }
        }
    }
    $driverExitCode = Invoke-SbmsDriverPnPUtil -DriverInf $DriverInf
    if ($driverExitCode -ne 0 -and $driverExitCode -ne 3010) {
        throw "pnputil add-driver failed with exit code $driverExitCode. See Windows\INF\setupapi.dev.log."
    }
    if ($null -ne $RestartRequired) {
        $RestartRequired.Value = $driverExitCode -eq 3010
    }
    if ($driverExitCode -eq 3010) {
        Write-Output 'Windows requested a restart to finish driver installation.'
    }
}
