$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

Describe 'Read-only driver certificate trust' {
    BeforeAll {
        . (Join-Path $PSScriptRoot '..\driver-trust.ps1')
        $script:driverInf = Join-Path $TestDrive 'SBMSIndirectDisplay.inf'
        # Fixed public DER fixture; no private key or certificate store access.
        # Avoid CertificateRequest, which is unavailable in Windows PowerShell 5.1.
        $publicDer = [Convert]::FromBase64String(
            'MIICtTCCAZ2gAwIBAgIJAM9XXuxy7z9WMA0GCSqGSIb3DQEBCwUAMBoxGDAWBgNVBAMTD1NCTVMgdHJ1c3QgdGVzdDAeFw0yNjEwMTkxNTU4MDNaFw0zNjEwMjAxNTU4MDNaMBoxGDAWBgNVBAMTD1NCTVMgdHJ1c3QgdGVzdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKHUpmoC5nfvo2xDn8kdWmidKwH0cucqTuX8O/0CrAc+hRCn9MEOtAchKXWS4TPK5QYG3/5GBWrzAkXSbn9OlD/tGAqYv7W20YWqyjObqgDupmcmVUL8y4zHk30J9I3VlZKe39x6UBs3nWu+mNR2zQvsVOhr/z7wiLYoNZd0jpuB6ZbVZSVsCCkWnwhqvloe4S4xS7OhsxEWCvMcmB0ZkVlqZ3QwZrCIBzg5NbAQzS4l6XoMO2HI5M2uZP2OmxcY2EEQgsJBUyoAdpbFbwYAGVSrUCeJqqp5BicJuDZ5pGD8Jktr9WXIpz5QjVkJet777Jh8Tfd82yOmC8yJJBMZIuUCAwEAATANBgkqhkiG9w0BAQsFAAOCAQEAS75nd1WQNCgTDCyQE2AfIWfKQ4KP7iVS7W2zakNUJQ4B5f0cjIHa29qlTGkToJS/kvdGAOVh31dalxBBOgh1/ktBo+mqFusEiggcn4GZ58RRHlFatiOSjY4pcIm22DmMD88XMnH/GAtxslaLiyS7Z3c/dZy2ctSIqXD/hP2Hz3m+Ay0EkrTw7jGar6I9Xv2lATaB96+QyFDVhRrAGBTJLF+xI+q2+TXwkDxy22sJGGPjtVW4ii2CEEObsZxsfwyn8cM2BfXLwrB8ruEGoogFidt/6prRTBYxRu2c3J67qznYXN1P6RiQVX34BCKe1+ChpGPKTAu05xKeF6tCgifTvg==')
        $script:testCertificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($publicDer)
        [IO.File]::WriteAllBytes((Join-Path $TestDrive 'SBMS.cer'),
            $script:testCertificate.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert))
    }

    BeforeEach {
        $script:trusted = @{ Root = $false; TrustedPublisher = $false }
        $script:events = [Collections.Generic.List[string]]::new()
        Mock Invoke-SbmsCertificateStore {
            param($Name, $Certificate, $Action)
            if ($Action -ne 'Contains') { throw 'Certificate mutation is forbidden' }
            $script:events.Add("$Action/$Name")
            return $script:trusted[$Name]
        }
        Mock Get-AuthenticodeSignature {
            [pscustomobject]@{ SignerCertificate = $script:testCertificate; Status = 'Valid' }
        }
        Mock Invoke-SbmsDriverPnPUtil { 0 }
    }

    AfterAll {
        $script:testCertificate.Dispose()
    }

    It 'rejects a signer mismatch before touching either trust store' {
        Mock Get-AuthenticodeSignature {
            [pscustomobject]@{ SignerCertificate = [pscustomobject]@{ Thumbprint = 'OTHER' }; Status = 'Valid' }
        }
        { Invoke-SbmsDriverInstall -DriverInf $script:driverInf -TrustCertificate } |
            Should Throw 'does not match'
        Assert-MockCalled Invoke-SbmsCertificateStore -Times 0 -Exactly -Scope It
        Assert-MockCalled Invoke-SbmsDriverPnPUtil -Times 0 -Exactly -Scope It
    }

    It 'rejects missing trust even when the legacy approval flag is supplied' {
        { Invoke-SbmsDriverInstall -DriverInf $script:driverInf -TrustCertificate } |
            Should Throw 'not already trusted'
        ($script:events -join ',') | Should Be 'Contains/Root'
        Assert-MockCalled Invoke-SbmsDriverPnPUtil -Times 0 -Exactly -Scope It
    }

    It 'rejects a missing publisher entry even with a trusted root' {
        $script:trusted.Root = $true
        { Invoke-SbmsDriverInstall -DriverInf $script:driverInf } |
            Should Throw 'not already trusted'
        ($script:events -join ',') | Should Be 'Contains/Root,Contains/TrustedPublisher'
        $script:trusted.Root | Should Be $true
        $script:trusted.TrustedPublisher | Should Be $false
        Assert-MockCalled Invoke-SbmsDriverPnPUtil -Times 0 -Exactly -Scope It
    }

    It 'rejects a corrupted signature before consulting trust' {
        Mock Get-AuthenticodeSignature {
            [pscustomobject]@{ SignerCertificate = $script:testCertificate; Status = 'HashMismatch' }
        }
        { Invoke-SbmsDriverInstall -DriverInf $script:driverInf } |
            Should Throw 'signature validation failed'
        Assert-MockCalled Invoke-SbmsCertificateStore -Times 0 -Exactly -Scope It
        Assert-MockCalled Invoke-SbmsDriverPnPUtil -Times 0 -Exactly -Scope It
    }

    It 'preserves both pre-existing trust entries if driver installation fails' {
        $script:trusted.Root = $true
        $script:trusted.TrustedPublisher = $true
        Mock Invoke-SbmsDriverPnPUtil { 5 }
        { Invoke-SbmsDriverInstall -DriverInf $script:driverInf } |
            Should Throw 'exit code 5'
        ($script:events -join ',') | Should Be 'Contains/Root,Contains/TrustedPublisher'
        $script:trusted.Root | Should Be $true
        $script:trusted.TrustedPublisher | Should Be $true
    }

    It 'rejects an untrusted signature even if both stores contain the certificate' {
        $script:trusted.Root = $true
        $script:trusted.TrustedPublisher = $true
        Mock Get-AuthenticodeSignature {
            [pscustomobject]@{ SignerCertificate = $script:testCertificate; Status = 'NotTrusted' }
        }
        { Invoke-SbmsDriverInstall -DriverInf $script:driverInf } |
            Should Throw 'signature validation failed'
        Assert-MockCalled Invoke-SbmsDriverPnPUtil -Times 0 -Exactly -Scope It
    }

    It 'propagates restart status without altering independently established trust' {
        $script:trusted.Root = $true
        $script:trusted.TrustedPublisher = $true
        Mock Invoke-SbmsDriverPnPUtil { 3010 }
        $restartRequired = $false
        Invoke-SbmsDriverInstall -DriverInf $script:driverInf `
            -RestartRequired ([ref]$restartRequired) | Should Match 'restart'
        $restartRequired | Should Be $true

        Mock Invoke-SbmsDriverPnPUtil { 0 }
        Invoke-SbmsDriverInstall -DriverInf $script:driverInf -RestartRequired ([ref]$restartRequired)
        $restartRequired | Should Be $false
        ($script:events -join ',') | Should Be 'Contains/Root,Contains/TrustedPublisher,Contains/Root,Contains/TrustedPublisher'
        Assert-MockCalled Invoke-SbmsDriverPnPUtil -Times 2 -Exactly -Scope It
    }
}
