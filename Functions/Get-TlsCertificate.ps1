<#

.SYNOPSIS
    View and optionally save to a file the Transport Layer Security (TLS) certificate for a website or service using HTTPS.

.PARAMETER Hostname
    The server name or Fully Qualified Domain Name (FQDN) of the target resource.

.PARAMETER Port
    The TCP port of the target resource. The default is 443.

.PARAMETER OutFile
    When specified, the TLS certificate will be saved to the current directory using the hostname as the filename with a .crt extension.

.PARAMETER FilePath
    When specified along with -OutFile, overrides the default filename and path used to save the certificate. Accepts a full or relative path including filename (e.g., C:\Certs\mycert.crt).

.PARAMETER IncludeChain
    When specified along with -OutFile, saves the TLS certificate and any intermediate CA certificates to a single file in PEM format. The self-signed root CA certificate is excluded. If -IncludeFullChain is also specified, it takes precedence and the root CA certificate is included.

.PARAMETER IncludeFullChain
    When specified along with -OutFile, saves the TLS certificate, any intermediate CA certificates, and the root CA certificate to a single file in PEM format. Takes precedence over -IncludeChain if both are specified.

.EXAMPLE
    .\Get-TlsCertificate -Hostname 'www.richardhicks.com'

    Displays the TLS certificate for the website https://www.richardhicks.com/.

.EXAMPLE
    .\Get-TlsCertificate -Hostname 'www.richardhicks.com' -Port 8443

    Displays the TLS certificate for the website https://www.richardhicks.com/ listening on the nonstandard port 8443.

.EXAMPLE
    .\Get-TlsCertificate -Hostname 'www.richardhicks.com, www.richardhicks.net'

    Displays the TLS certificates for the websites https://www.richardhicks.com/ and https://www.richardhicks.net/.

.EXAMPLE
    .\Get-TlsCertificate -Hostname 'www.richardhicks.com' -OutFile

    Displays the TLS certificate for the website https://www.richardhicks.com/ and saves the certificate to a file named www.richardhicks.com.crt in the current directory.

.EXAMPLE
    .\Get-TlsCertificate -Hostname 'www.richardhicks.com' -OutFile -FilePath 'C:\Certs\richardhicks.crt'

    Displays the TLS certificate for the website https://www.richardhicks.com/ and saves the certificate to C:\Certs\richardhicks.crt.

.EXAMPLE
    .\Get-TlsCertificate -Hostname 'www.richardhicks.com' -OutFile -IncludeChain

    Displays the TLS certificate for the website https://www.richardhicks.com/ and saves the certificate and any intermediate CA certificates to a file named www.richardhicks.com-chain.pem in the current directory.

.EXAMPLE
    .\Get-TlsCertificate -Hostname 'www.richardhicks.com' -OutFile -IncludeFullChain

    Displays the TLS certificate for the website https://www.richardhicks.com/ and saves the certificate, any intermediate CA certificates, and the root CA certificate to a file named www.richardhicks.com-fullchain.pem in the current directory.

.DESCRIPTION
    This PowerShell script is helpful for troubleshooting TLS issues associated with public websites or other HTTPS services like TLS VPNs. Using this script, administrators can view and optionally save the certificate returned during the TLS handshake. Administrators can confirm certificate details and perform revocation checks, if necessary. The script also reports the TLS protocol version and cipher suite negotiated for the session. Note that the reported TLS version is the highest version mutually supported by the remote host and the local operating system, not a complete list of protocol versions the remote host supports.

.INPUTS
    String[]]

    The Hostname parameter accepts a string array of public host names.

.OUTPUTS
    System.Management.Automation.PSCustomObject

    The output of this script is a custom object that contains the following properties:

    Subject                 - The subject name of the certificate.
    Issuer                  - The issuer name of the certificate.
    SerialNumber            - The serial number of the certificate.
    Thumbprint              - The SHA1 thumbprint of the certificate.
    SHA256Thumbprint        - The SHA256 thumbprint of the certificate.
    Issued                  - The date and time the certificate is valid from.
    Expires                 - The date and time the certificate expires.
    AlternativeNames        - The subject alternative names (SANs) of the certificate.
    EnhancedKeyUsage        - The enhanced key usage (EKU) values of the certificate.
    PublicKeyAlgorithm      - The public key algorithm used by the certificate.
    KeySize                 - The size of the public key in bits.
    SignatureAlgorithm      - The signature algorithm used by the certificate.
    TlsVersion              - The TLS protocol version negotiated for the session.
    CipherSuite             - The cipher suite negotiated for the session.

    If the OutFile parameter is specified, the certificate will be saved to a file in PEM format. When the IncludeChain or IncludeFullChain parameter is also specified, the certificate chain is saved as concatenated PEM blocks in a single file.

.LINK
    https://github.com/richardhicks/tlscertificate/blob/main/Get-TlsCertificate.ps1

.NOTES
    Version:        2.7.0
    Creation Date:  August 12, 2021
    Last Updated:   August 1, 2026
    Author:         Richard Hicks
    Organization:   Richard M. Hicks Consulting, Inc.
    Contact:        rich@richardhicks.com
    Website:        https://www.richardhicks.com/

#>

Function Get-TlsCertificate {

    [CmdletBinding()]

    Param (

        [Parameter(Mandatory, ValueFromPipeline)]
        [Alias('Name', 'Server')]
        [string[]]$Hostname,
        [int]$Port = 443,
        [switch]$OutFile,
        [string]$FilePath,
        [switch]$IncludeChain,
        [switch]$IncludeFullChain

    )

    Process {

        ForEach ($Server in $Hostname) {

            # Test connectivity before proceeding
            If (-not (Test-NetConnection -ComputerName $Server -Port $Port -InformationLevel Quiet)) {

                Write-Warning "Unable to connect to $Server on port $Port."
                Continue

            }

            # Initialize certificate and TLS session objects
            $Certificate = $Null
            $TlsVersion = $Null
            $CipherSuite = $Null

            # Create a TCP client object
            $TcpClient = New-Object -TypeName System.Net.Sockets.TcpClient

            # Connect to the remote host
            Try {

                Write-Verbose "Connecting to $Server on port $Port..."
                Try {

                    $TcpClient.Connect($Server, $Port)

                }

                Catch {

                    Write-Warning "Failed to connect to $Server on port $Port."
                    Continue

                }

                # Create a TCP stream object
                $TcpStream = $TcpClient.GetStream()

                # Collection to capture the certificate chain presented during the TLS handshake
                $ChainCertificates = New-Object -TypeName 'System.Collections.Generic.List[System.Security.Cryptography.X509Certificates.X509Certificate2]'

                # Create an SSL stream object with a validation callback
                $Callback = {

                    Param($Source, $Cert, $Chain, [System.Net.Security.SslPolicyErrors]$Errors)
                    If ($Errors -ne [System.Net.Security.SslPolicyErrors]::None) {

                        Write-Verbose "Ignoring certificate validation errors: $Errors"

                    }

                    # Capture a copy of each certificate in the chain. Copies are required because the chain object is disposed after the handshake completes.
                    ForEach ($Element in $Chain.ChainElements) {

                        $ChainCertificates.Add((New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $Element.Certificate.RawData)))

                    }

                    $True

                }

                $SslStream = New-Object -TypeName System.Net.Security.SslStream -ArgumentList @($TcpStream, $true, $Callback)

                # Retrieve the TLS certificate
                Try {

                    Write-Verbose 'Retrieving TLS certificate...'
                    $SslStream.AuthenticateAsClient($Server)
                    $Certificate = $SslStream.RemoteCertificate

                    # Capture negotiated TLS session details before the stream is disposed
                    $TlsVersion = $SslStream.SslProtocol

                    # NegotiatedCipherSuite requires .NET Core 3.0 or later (PowerShell 7). Fall back to CipherAlgorithm on Windows PowerShell 5.1.
                    If ($SslStream.PSObject.Properties['NegotiatedCipherSuite']) {

                        $CipherSuite = $SslStream.NegotiatedCipherSuite

                    }

                    Else {

                        $CipherSuite = $SslStream.CipherAlgorithm

                    }

                }

                Catch {

                    Write-Warning "Unable to retrieve TLS certificate from $Server."
                    Continue

                }

                Finally {

                    # Cleanup
                    $SslStream.Dispose()

                }

            }

            Finally {

                # Cleanup
                $TcpClient.Dispose()

            }

            # Output certificate properties as an object
            If ($Certificate) {

                If ($Certificate -IsNot [System.Security.Cryptography.X509Certificates.X509Certificate2]) {

                    Write-Verbose 'Converting certificate to X509Certificate2 object...'
                    $Certificate = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $Certificate

                }

                # Determine key size based on algorithm type
                $KeySize = $null

                # Try to get key size directly (works for RSA)
                If ($Certificate.PublicKey.Key -and $Certificate.PublicKey.Key.KeySize) {

                    $KeySize = $Certificate.PublicKey.Key.KeySize

                }

                # For EC certificates, need alternative approach
                ElseIf ($Certificate.PublicKey.Oid.FriendlyName -eq 'ECC' -or $Certificate.PublicKey.Oid.Value -eq '1.2.840.10045.2.1') {

                    # Try to get from encoded parameters OID
                    If ($Certificate.PublicKey.EncodedParameters -and $Certificate.PublicKey.EncodedParameters.Oid) {

                        $Oid = $Certificate.PublicKey.EncodedParameters.Oid
                        Switch ($Oid.Value) {

                            '1.2.840.10045.3.1.7' { $KeySize = 256 }  # secp256r1 (P-256)
                            '1.3.132.0.34' { $KeySize = 384 }         # secp384r1 (P-384)
                            '1.3.132.0.35' { $KeySize = 521 }         # secp521r1 (P-521)

                            Default {

                                # Try to infer from friendly name
                                If ($Oid.FriendlyName -match '256') { $KeySize = 256 }
                                ElseIf ($Oid.FriendlyName -match '384') { $KeySize = 384 }
                                ElseIf ($Oid.FriendlyName -match '521') { $KeySize = 521 }

                            }

                        }

                    }

                    # If still null, try to determine from the public key data length
                    If (-not $KeySize -and $Certificate.PublicKey.EncodedKeyValue) {

                        $KeyLength = $Certificate.PublicKey.EncodedKeyValue.RawData.Length
                        # EC public keys in uncompressed format: 0x04 + X + Y coordinates
                        Switch ($KeyLength) {

                            65 { $KeySize = 256 }   # P-256: 1 + 32 + 32
                            97 { $KeySize = 384 }   # P-384: 1 + 48 + 48
                            133 { $KeySize = 521 }  # P-521: 1 + 66 + 66
                            # ASN.1 encoded versions (with header bytes)
                            { $_ -in 67, 68, 69 } { $KeySize = 256 }
                            { $_ -in 99, 100, 101 } { $KeySize = 384 }
                            { $_ -in 135, 136, 137 } { $KeySize = 521 }

                        }

                    }

                }

                # Compute SHA256 fingerprint
                $Sha256 = [System.Security.Cryptography.SHA256]::Create()
                $Sha256Hash = ($Sha256.ComputeHash($Certificate.RawData) | ForEach-Object { $_.ToString('X2') }) -join ''
                $Sha256.Dispose()

                # Extract Subject Alternative Names (SANs) from the certificate
                $SubjectAlternativeNames = @()
                $SanExtension = $Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }

                If ($SanExtension) {

                    Write-Verbose 'Extracting Subject Alternative Names...'
                    $SanString = $SanExtension.Format($true)

                    # Parse the formatted SAN string to extract individual entries
                    ForEach ($Line in $SanString -split "`n") {

                        $Line = $Line.Trim()

                        If ($Line -match '^DNS Name=(.+)$') {

                            $SubjectAlternativeNames += $Matches[1].Trim()

                        }

                        ElseIf ($Line -match '^IP Address=(.+)$') {

                            $SubjectAlternativeNames += $Matches[1].Trim()

                        }

                        ElseIf ($Line -match '^RFC822 Name=(.+)$') {

                            $SubjectAlternativeNames += $Matches[1].Trim()

                        }

                        ElseIf ($Line -match '^URL=(.+)$') {

                            $SubjectAlternativeNames += $Matches[1].Trim()

                        }

                    }

                }

                # Extract Enhanced Key Usage (EKU) from the certificate
                $EnhancedKeyUsage = @()
                $EkuExtension = $Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' }

                If ($EkuExtension) {

                    Write-Verbose 'Extracting Enhanced Key Usage...'
                    $EkuExtensionTyped = [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]$EkuExtension

                    ForEach ($Eku in $EkuExtensionTyped.EnhancedKeyUsages) {

                        If ($Eku.FriendlyName) {

                            $EnhancedKeyUsage += $Eku.FriendlyName

                        }

                        Else {

                            $EnhancedKeyUsage += $Eku.Value

                        }

                    }

                }

                # Create custom object and populate with certificate properties
                $CertObject = [PSCustomObject]@{

                    Subject            = $Certificate.Subject
                    Issuer             = $Certificate.Issuer
                    SerialNumber       = $Certificate.SerialNumber
                    Thumbprint         = $Certificate.Thumbprint
                    SHA256Thumbprint   = $Sha256Hash
                    Issued             = $Certificate.NotBefore
                    Expires            = $Certificate.NotAfter
                    AlternativeNames   = $SubjectAlternativeNames
                    EnhancedKeyUsage   = $EnhancedKeyUsage
                    PublicKeyAlgorithm = $Certificate.PublicKey.Oid.FriendlyName
                    KeySize            = $KeySize
                    SignatureAlgorithm = $Certificate.SignatureAlgorithm.FriendlyName
                    TlsVersion         = $TlsVersion
                    CipherSuite        = $CipherSuite

                }

                # Output certificate details
                $CertObject

                # Save certificate to file if OutFile is specified
                If ($OutFile) {

                    # IncludeFullChain takes precedence if both chain switches are specified
                    If ($IncludeChain -and $IncludeFullChain) {

                        Write-Verbose 'Both -IncludeChain and -IncludeFullChain were specified. -IncludeFullChain takes precedence.'

                    }

                    # Determine default filename based on chain switches
                    $DefaultFileName = If ($IncludeFullChain) { "$Server-fullchain.pem" } ElseIf ($IncludeChain) { "$Server-chain.pem" } Else { "$Server.crt" }
                    $CurrentOutFile = If ($FilePath) { $FilePath } Else { $DefaultFileName }
                    $ValidPath = $true

                    If ($FilePath) {

                        $ParentDir = Split-Path -Path $FilePath -Parent

                        If ($ParentDir -and -not (Test-Path -Path $ParentDir -PathType Container)) {

                            Write-Warning "The directory '$ParentDir' does not exist. The certificate will not be saved."
                            $ValidPath = $false

                        }

                    }

                    If ($ValidPath) {

                        # Determine which certificates to export
                        If (($IncludeChain -or $IncludeFullChain) -and $ChainCertificates.Count -gt 0) {

                            Write-Verbose "Saving certificate chain to $CurrentOutFile..."

                            If ($IncludeFullChain) {

                                # Include all certificates in the chain, including the root CA certificate
                                $CertsToExport = $ChainCertificates

                            }

                            Else {

                                # Exclude the self-signed root CA certificate from the chain
                                $CertsToExport = $ChainCertificates | Where-Object { $_.Subject -ne $_.Issuer }

                            }

                        }

                        Else {

                            Write-Verbose "Saving certificate to $CurrentOutFile..."
                            $CertsToExport = @($Certificate)

                        }

                        $CertOut = New-Object System.Text.StringBuilder

                        ForEach ($ExportCert in $CertsToExport) {

                            [void]($CertOut.AppendLine("-----BEGIN CERTIFICATE-----"))
                            [void]($CertOut.AppendLine([System.Convert]::ToBase64String($ExportCert.RawData, 1)))
                            [void]($CertOut.AppendLine("-----END CERTIFICATE-----"))

                        }

                        [void]($CertOut.ToString() | Out-File $CurrentOutFile -Encoding ascii -Force)
                        Write-Output "Certificate saved to $((Resolve-Path $CurrentOutFile).Path)."

                    }

                }

            }

        }

    }

}

# SIG # Begin signature block
# MIIk7AYJKoZIhvcNAQcCoIIk3TCCJNkCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCLx4dC2+1w+mG4
# wgoSRYG5m2ueRB5b+n3Vjk42DduOwKCCH6YwggWNMIIEdaADAgECAhAOmxiO+dAt
# 5+/bUOIIQBhaMA0GCSqGSIb3DQEBDAUAMGUxCzAJBgNVBAYTAlVTMRUwEwYDVQQK
# EwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xJDAiBgNV
# BAMTG0RpZ2lDZXJ0IEFzc3VyZWQgSUQgUm9vdCBDQTAeFw0yMjA4MDEwMDAwMDBa
# Fw0zMTExMDkyMzU5NTlaMGIxCzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2Vy
# dCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xITAfBgNVBAMTGERpZ2lD
# ZXJ0IFRydXN0ZWQgUm9vdCBHNDCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoC
# ggIBAL/mkHNo3rvkXUo8MCIwaTPswqclLskhPfKK2FnC4SmnPVirdprNrnsbhA3E
# MB/zG6Q4FutWxpdtHauyefLKEdLkX9YFPFIPUh/GnhWlfr6fqVcWWVVyr2iTcMKy
# unWZanMylNEQRBAu34LzB4TmdDttceItDBvuINXJIB1jKS3O7F5OyJP4IWGbNOsF
# xl7sWxq868nPzaw0QF+xembud8hIqGZXV59UWI4MK7dPpzDZVu7Ke13jrclPXuU1
# 5zHL2pNe3I6PgNq2kZhAkHnDeMe2scS1ahg4AxCN2NQ3pC4FfYj1gj4QkXCrVYJB
# MtfbBHMqbpEBfCFM1LyuGwN1XXhm2ToxRJozQL8I11pJpMLmqaBn3aQnvKFPObUR
# WBf3JFxGj2T3wWmIdph2PVldQnaHiZdpekjw4KISG2aadMreSx7nDmOu5tTvkpI6
# nj3cAORFJYm2mkQZK37AlLTSYW3rM9nF30sEAMx9HJXDj/chsrIRt7t/8tWMcCxB
# YKqxYxhElRp2Yn72gLD76GSmM9GJB+G9t+ZDpBi4pncB4Q+UDCEdslQpJYls5Q5S
# UUd0viastkF13nqsX40/ybzTQRESW+UQUOsxxcpyFiIJ33xMdT9j7CFfxCBRa2+x
# q4aLT8LWRV+dIPyhHsXAj6KxfgommfXkaS+YHS312amyHeUbAgMBAAGjggE6MIIB
# NjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBTs1+OC0nFdZEzfLmc/57qYrhwP
# TzAfBgNVHSMEGDAWgBRF66Kv9JLLgjEtUYunpyGd823IDzAOBgNVHQ8BAf8EBAMC
# AYYweQYIKwYBBQUHAQEEbTBrMCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5kaWdp
# Y2VydC5jb20wQwYIKwYBBQUHMAKGN2h0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNv
# bS9EaWdpQ2VydEFzc3VyZWRJRFJvb3RDQS5jcnQwRQYDVR0fBD4wPDA6oDigNoY0
# aHR0cDovL2NybDMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0QXNzdXJlZElEUm9vdENB
# LmNybDARBgNVHSAECjAIMAYGBFUdIAAwDQYJKoZIhvcNAQEMBQADggEBAHCgv0Nc
# Vec4X6CjdBs9thbX979XB72arKGHLOyFXqkauyL4hxppVCLtpIh3bb0aFPQTSnov
# Lbc47/T/gLn4offyct4kvFIDyE7QKt76LVbP+fT3rDB6mouyXtTP0UNEm0Mh65Zy
# oUi0mcudT6cGAxN3J0TU53/oWajwvy8LpunyNDzs9wPHh6jSTEAZNUZqaVSwuKFW
# juyk1T3osdz9HNj0d1pcVIxv76FQPfx2CWiEn2/K2yCNNWAcAgPLILCsWKAOQGPF
# mCLBsln1VWvPJ6tsds5vIy30fnFqI2si/xK4VC0nftg62fC2h5b9W9FcrBjDTZ9z
# twGpn1eqXijiuZQwggW0MIIDnKADAgECAhAOxitIKuZQm69NGxw+uiH/MA0GCSqG
# SIb3DQEBDAUAMGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdpQ2VydCwgSW5j
# LjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBDb2RlIFNpZ25pbmcgUlNB
# NDA5NiBTSEEzODQgMjAyMSBDQTEwHhcNMjYwNTE2MDAwMDAwWhcNMjcwODE3MjM1
# OTU5WjCBhjELMAkGA1UEBhMCVVMxEzARBgNVBAgTCkNhbGlmb3JuaWExFjAUBgNV
# BAcTDU1pc3Npb24gVmllam8xJDAiBgNVBAoTG1JpY2hhcmQgTS4gSGlja3MgQ29u
# c3VsdGluZzEkMCIGA1UEAxMbUmljaGFyZCBNLiBIaWNrcyBDb25zdWx0aW5nMFkw
# EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEOooTPiege6mCA4AriPO+Xh3mymiiZ+3k
# kn31uJifB2ojzzfY7VkAVKhgj+rcVBnofnj2b8OhvAJ4YaQ2Iwuc6aOCAgMwggH/
# MB8GA1UdIwQYMBaAFGg34Ou2O/hfEYb7/mF7CIhl9E5CMB0GA1UdDgQWBBQJvGhl
# Ahwi6UKROatrFKBmPLmd5TA+BgNVHSAENzA1MDMGBmeBDAEEATApMCcGCCsGAQUF
# BwIBFhtodHRwOi8vd3d3LmRpZ2ljZXJ0LmNvbS9DUFMwDgYDVR0PAQH/BAQDAgeA
# MBMGA1UdJQQMMAoGCCsGAQUFBwMDMIG1BgNVHR8Ega0wgaowU6BRoE+GTWh0dHA6
# Ly9jcmwzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2VydFRydXN0ZWRHNENvZGVTaWduaW5n
# UlNBNDA5NlNIQTM4NDIwMjFDQTEuY3JsMFOgUaBPhk1odHRwOi8vY3JsNC5kaWdp
# Y2VydC5jb20vRGlnaUNlcnRUcnVzdGVkRzRDb2RlU2lnbmluZ1JTQTQwOTZTSEEz
# ODQyMDIxQ0ExLmNybDCBlAYIKwYBBQUHAQEEgYcwgYQwJAYIKwYBBQUHMAGGGGh0
# dHA6Ly9vY3NwLmRpZ2ljZXJ0LmNvbTBcBggrBgEFBQcwAoZQaHR0cDovL2NhY2Vy
# dHMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0VHJ1c3RlZEc0Q29kZVNpZ25pbmdSU0E0
# MDk2U0hBMzg0MjAyMUNBMS5jcnQwCQYDVR0TBAIwADANBgkqhkiG9w0BAQwFAAOC
# AgEAbaKnnRcJAMHjuWSc2PG/QhJ0jj4hQVwJIbddYDJNxPmD0cxuuorSiR9gX2nl
# ajqNI9N7Kl+FB3oheRTGh/wp4JgZMpCq0qS0zGJ/N6Js+HmVtbkFaPyYxJMXbIWq
# p9zKkoXtSXkpR6nGZnzYkn3EBcRlu4R6hIJHzM/C2PUztH/Hd4fGIryyD69iHvKx
# zotYdlHHY6+X1ACaQnuCz3TLxs3/CDKhPUXesKcISnXHmm4uCwyVdtGyl7wPuZVk
# +rfCIOeWn+XG5J7L8xwhXCPSJ5fKJ5m8/H5cICLR0I7hI4SUiybE1nG5CZ1hKhbW
# abSfNer1dHH/vSYi80YGXCej/88vZeCGQ9/rrjugsg0yN7WCPqNKjEMTYGWkrt37
# lp4cJqULS+alUbL6x1HBdoBStDE2CFmPivL7cCCtnudqCA6b3XB416/FlRo8t4Lw
# Dc2ty+RDKirWM84Zj3ANTVs5fi43rxClBQwngGdqi5TjriKHGTkEKYRIFTViy6Ie
# JDIboOkCFJU5vM7Curvh4rQnw+aM4CyjwnDwnzwcKQVZC3Iy1T4h/FvmpSgu5ouM
# wjdzaR3cSh4OPDRrfBl1YIOoZEOHcshCaHDC46t8+UyAf70BMlrB7Nj84ORTuKTi
# IlU062VzGeREc1KHJqp/S3/NtArpVUVQEgibRxQ99KJCOV8wggawMIIEmKADAgEC
# AhAIrUCyYNKcTJ9ezam9k67ZMA0GCSqGSIb3DQEBDAUAMGIxCzAJBgNVBAYTAlVT
# MRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5j
# b20xITAfBgNVBAMTGERpZ2lDZXJ0IFRydXN0ZWQgUm9vdCBHNDAeFw0yMTA0Mjkw
# MDAwMDBaFw0zNjA0MjgyMzU5NTlaMGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5E
# aWdpQ2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBDb2Rl
# IFNpZ25pbmcgUlNBNDA5NiBTSEEzODQgMjAyMSBDQTEwggIiMA0GCSqGSIb3DQEB
# AQUAA4ICDwAwggIKAoICAQDVtC9C0CiteLdd1TlZG7GIQvUzjOs9gZdwxbvEhSYw
# n6SOaNhc9es0JAfhS0/TeEP0F9ce2vnS1WcaUk8OoVf8iJnBkcyBAz5NcCRks43i
# CH00fUyAVxJrQ5qZ8sU7H/Lvy0daE6ZMswEgJfMQ04uy+wjwiuCdCcBlp/qYgEk1
# hz1RGeiQIXhFLqGfLOEYwhrMxe6TSXBCMo/7xuoc82VokaJNTIIRSFJo3hC9FFdd
# 6BgTZcV/sk+FLEikVoQ11vkunKoAFdE3/hoGlMJ8yOobMubKwvSnowMOdKWvObar
# YBLj6Na59zHh3K3kGKDYwSNHR7OhD26jq22YBoMbt2pnLdK9RBqSEIGPsDsJ18eb
# MlrC/2pgVItJwZPt4bRc4G/rJvmM1bL5OBDm6s6R9b7T+2+TYTRcvJNFKIM2KmYo
# X7BzzosmJQayg9Rc9hUZTO1i4F4z8ujo7AqnsAMrkbI2eb73rQgedaZlzLvjSFDz
# d5Ea/ttQokbIYViY9XwCFjyDKK05huzUtw1T0PhH5nUwjewwk3YUpltLXXRhTT8S
# kXbev1jLchApQfDVxW0mdmgRQRNYmtwmKwH0iU1Z23jPgUo+QEdfyYFQc4UQIyFZ
# YIpkVMHMIRroOBl8ZhzNeDhFMJlP/2NPTLuqDQhTQXxYPUez+rbsjDIJAsxsPAxW
# EQIDAQABo4IBWTCCAVUwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQUaDfg
# 67Y7+F8Rhvv+YXsIiGX0TkIwHwYDVR0jBBgwFoAU7NfjgtJxXWRM3y5nP+e6mK4c
# D08wDgYDVR0PAQH/BAQDAgGGMBMGA1UdJQQMMAoGCCsGAQUFBwMDMHcGCCsGAQUF
# BwEBBGswaTAkBggrBgEFBQcwAYYYaHR0cDovL29jc3AuZGlnaWNlcnQuY29tMEEG
# CCsGAQUFBzAChjVodHRwOi8vY2FjZXJ0cy5kaWdpY2VydC5jb20vRGlnaUNlcnRU
# cnVzdGVkUm9vdEc0LmNydDBDBgNVHR8EPDA6MDigNqA0hjJodHRwOi8vY3JsMy5k
# aWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVkUm9vdEc0LmNybDAcBgNVHSAEFTAT
# MAcGBWeBDAEDMAgGBmeBDAEEATANBgkqhkiG9w0BAQwFAAOCAgEAOiNEPY0Idu6P
# vDqZ01bgAhql+Eg08yy25nRm95RysQDKr2wwJxMSnpBEn0v9nqN8JtU3vDpdSG2V
# 1T9J9Ce7FoFFUP2cvbaF4HZ+N3HLIvdaqpDP9ZNq4+sg0dVQeYiaiorBtr2hSBh+
# 3NiAGhEZGM1hmYFW9snjdufE5BtfQ/g+lP92OT2e1JnPSt0o618moZVYSNUa/tcn
# P/2Q0XaG3RywYFzzDaju4ImhvTnhOE7abrs2nfvlIVNaw8rpavGiPttDuDPITzgU
# kpn13c5UbdldAhQfQDN8A+KVssIhdXNSy0bYxDQcoqVLjc1vdjcshT8azibpGL6Q
# B7BDf5WIIIJw8MzK7/0pNVwfiThV9zeKiwmhywvpMRr/LhlcOXHhvpynCgbWJme3
# kuZOX956rEnPLqR0kq3bPKSchh/jwVYbKyP/j7XqiHtwa+aguv06P0WmxOgWkVKL
# QcBIhEuWTatEQOON8BUozu3xGFYHKi8QxAwIZDwzj64ojDzLj4gLDb879M4ee47v
# tevLt/B3E+bnKD+sEq6lLyJsQfmCXBVmzGwOysWGw/YmMwwHS6DTBwJqakAwSEs0
# qFEgu60bhQjiWQ1tygVQK+pKHJ6l/aCnHwZ05/LWUpD9r4VIIflXO7ScA+2GRfS0
# YW6/aOImYIbqyK+p/pQd52MbOoZWeE4wgga0MIIEnKADAgECAhANx6xXBf8hmS5A
# QyIMOkmGMA0GCSqGSIb3DQEBCwUAMGIxCzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxE
# aWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xITAfBgNVBAMT
# GERpZ2lDZXJ0IFRydXN0ZWQgUm9vdCBHNDAeFw0yNTA1MDcwMDAwMDBaFw0zODAx
# MTQyMzU5NTlaMGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdpQ2VydCwgSW5j
# LjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3RhbXBpbmcgUlNB
# NDA5NiBTSEEyNTYgMjAyNSBDQTEwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIK
# AoICAQC0eDHTCphBcr48RsAcrHXbo0ZodLRRF51NrY0NlLWZloMsVO1DahGPNRcy
# bEKq+RuwOnPhof6pvF4uGjwjqNjfEvUi6wuim5bap+0lgloM2zX4kftn5B1IpYzT
# qpyFQ/4Bt0mAxAHeHYNnQxqXmRinvuNgxVBdJkf77S2uPoCj7GH8BLuxBG5AvftB
# dsOECS1UkxBvMgEdgkFiDNYiOTx4OtiFcMSkqTtF2hfQz3zQSku2Ws3IfDReb6e3
# mmdglTcaarps0wjUjsZvkgFkriK9tUKJm/s80FiocSk1VYLZlDwFt+cVFBURJg6z
# MUjZa/zbCclF83bRVFLeGkuAhHiGPMvSGmhgaTzVyhYn4p0+8y9oHRaQT/aofEnS
# 5xLrfxnGpTXiUOeSLsJygoLPp66bkDX1ZlAeSpQl92QOMeRxykvq6gbylsXQskBB
# BnGy3tW/AMOMCZIVNSaz7BX8VtYGqLt9MmeOreGPRdtBx3yGOP+rx3rKWDEJlIqL
# XvJWnY0v5ydPpOjL6s36czwzsucuoKs7Yk/ehb//Wx+5kMqIMRvUBDx6z1ev+7ps
# NOdgJMoiwOrUG2ZdSoQbU2rMkpLiQ6bGRinZbI4OLu9BMIFm1UUl9VnePs6BaaeE
# WvjJSjNm2qA+sdFUeEY0qVjPKOWug/G6X5uAiynM7Bu2ayBjUwIDAQABo4IBXTCC
# AVkwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQU729TSunkBnx6yuKQVvYv
# 1Ensy04wHwYDVR0jBBgwFoAU7NfjgtJxXWRM3y5nP+e6mK4cD08wDgYDVR0PAQH/
# BAQDAgGGMBMGA1UdJQQMMAoGCCsGAQUFBwMIMHcGCCsGAQUFBwEBBGswaTAkBggr
# BgEFBQcwAYYYaHR0cDovL29jc3AuZGlnaWNlcnQuY29tMEEGCCsGAQUFBzAChjVo
# dHRwOi8vY2FjZXJ0cy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVkUm9vdEc0
# LmNydDBDBgNVHR8EPDA6MDigNqA0hjJodHRwOi8vY3JsMy5kaWdpY2VydC5jb20v
# RGlnaUNlcnRUcnVzdGVkUm9vdEc0LmNybDAgBgNVHSAEGTAXMAgGBmeBDAEEAjAL
# BglghkgBhv1sBwEwDQYJKoZIhvcNAQELBQADggIBABfO+xaAHP4HPRF2cTC9vgvI
# tTSmf83Qh8WIGjB/T8ObXAZz8OjuhUxjaaFdleMM0lBryPTQM2qEJPe36zwbSI/m
# S83afsl3YTj+IQhQE7jU/kXjjytJgnn0hvrV6hqWGd3rLAUt6vJy9lMDPjTLxLgX
# f9r5nWMQwr8Myb9rEVKChHyfpzee5kH0F8HABBgr0UdqirZ7bowe9Vj2AIMD8liy
# rukZ2iA/wdG2th9y1IsA0QF8dTXqvcnTmpfeQh35k5zOCPmSNq1UH410ANVko43+
# Cdmu4y81hjajV/gxdEkMx1NKU4uHQcKfZxAvBAKqMVuqte69M9J6A47OvgRaPs+2
# ykgcGV00TYr2Lr3ty9qIijanrUR3anzEwlvzZiiyfTPjLbnFRsjsYg39OlV8cipD
# oq7+qNNjqFzeGxcytL5TTLL4ZaoBdqbhOhZ3ZRDUphPvSRmMThi0vw9vODRzW6Ax
# nJll38F0cuJG7uEBYTptMSbhdhGQDpOXgpIUsWTjd6xpR6oaQf/DJbg3s6KCLPAl
# Z66RzIg9sC+NJpud/v4+7RWsWCiKi9EOLLHfMR2ZyJ/+xhCx9yHbxtl5TPau1j/1
# MIDpMPx0LckTetiSuEtQvLsNz3Qbp7wGWqbIiOWCnb5WqxL3/BAPvIXKUjPSxyZs
# q8WhbaM2tszWkPZPubdcMIIG7TCCBNWgAwIBAgIQCE/cM09+RU7bww+P+ZIYNTAN
# BgkqhkiG9w0BAQsFADBpMQswCQYDVQQGEwJVUzEXMBUGA1UEChMORGlnaUNlcnQs
# IEluYy4xQTA/BgNVBAMTOERpZ2lDZXJ0IFRydXN0ZWQgRzQgVGltZVN0YW1waW5n
# IFJTQTQwOTYgU0hBMjU2IDIwMjUgQ0ExMB4XDTI2MDgwNTAwMDAwMFoXDTM3MTEw
# NDIzNTk1OVowYzELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lDZXJ0LCBJbmMu
# MTswOQYDVQQDEzJEaWdpQ2VydCBTSEEyNTYgUlNBNDA5NiBUaW1lc3RhbXAgUmVz
# cG9uZGVyIDIwMjYgMTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBALZ7
# pvLJ/s1K+NSbTGWz/TjGMPh8CQ6RucZCLv5anHzWJjF/NWJrFIhy24fcpKXlgRik
# y4WAawDfU3YP0BMxt9l3Dm5oCG5Z69AqEN1kgHg2epx+l+lZBcmJCcN0ASURML5u
# FIS80sZsDwO3BSkUxDjLJhBI+qiZP3aixAC/qEGLjsBNlLol9VZ7pfGEXiMlneJI
# C5/YKuizVzNFKZZEeoy/0B8Zm+nzKBgSWG52lCO1w+nCg6XpCtklTJXeIg283hw7
# TmmsZXR+SMbjbrEOvZ3fP2VxIgeR28Y90ZStd3F9VuA5RVynb/whITPAo9b75Zr4
# Ta6Mj3URm26QZYMn/FnbuTegcoRcFEZ9FOqM5T6MTdtr/n74lIT/ug0eeOzmZ6QT
# Fg33otX+bFRsIolvykE1jive4PuESaT8zzVeFWDAMDtozNgLctkGD1ZjkEyZtJrL
# l5ya0m5doH/ScpaZCZVl6pNUOCybMc/kxC6EAmSJY24L0yYKD1Nkddsnb/ItVKi/
# 2nXpQNMu1PT5prW83vV8d67WowuUs0HdY4H8AMLGvdL/WHEj3ZnqMqAQQP9u3Ai9
# t+5eQ02GDwy0ODjdzi0xlp70W+ow63/0++YDEX1M0iwgUHwbrJvfpklkZQvw3+kv
# 3vUPItdwroczk9icflf55W1zOEKAcJVAIXpcMCU9AgMBAAGjggGVMIIBkTAMBgNV
# HRMBAf8EAjAAMB0GA1UdDgQWBBQUyWOKMC7USvtulPPm40B+9ezN4jAfBgNVHSME
# GDAWgBTvb1NK6eQGfHrK4pBW9i/USezLTjAOBgNVHQ8BAf8EBAMCB4AwFgYDVR0l
# AQH/BAwwCgYIKwYBBQUHAwgwgZUGCCsGAQUFBwEBBIGIMIGFMCQGCCsGAQUFBzAB
# hhhodHRwOi8vb2NzcC5kaWdpY2VydC5jb20wXQYIKwYBBQUHMAKGUWh0dHA6Ly9j
# YWNlcnRzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2VydFRydXN0ZWRHNFRpbWVTdGFtcGlu
# Z1JTQTQwOTZTSEEyNTYyMDI1Q0ExLmNydDBfBgNVHR8EWDBWMFSgUqBQhk5odHRw
# Oi8vY3JsMy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVkRzRUaW1lU3RhbXBp
# bmdSU0E0MDk2U0hBMjU2MjAyNUNBMS5jcmwwIAYDVR0gBBkwFzAIBgZngQwBBAIw
# CwYJYIZIAYb9bAcBMA0GCSqGSIb3DQEBCwUAA4ICAQCNxTphHp1SCt+ZrAmAfn0o
# QLFr0mLywSLaDXQIENoyKqxrFbJblzCVP/pkXmwXOdrOpWygLzlT12os5ipDCy35
# RBCg2UMeApEtrfGhz45F4Wt4WGdNdIbRWt3YTYJmpR+b7lr4d7Uwn+H600u4D7Rn
# OGf8Wj4UNgAdZkfHhHv1mx9EVh71SJelcEN/oORSjXzdjfw1iZH9d8Nh/thn6hH2
# 3d+VsPAr6GAYyzSA02nXD1nYLI7Ijmiv+xLCiYC41DSFYL3GhTiy0PxpawPtGRya
# BVGzq+UiTfM8pD7KVyF5aQyWP4KhVGUUTnmm/RlYJoW3TiXA/+t0YcT2oRVBm3JE
# TjajHug2AL+v5jhtKVnd3D0rbHXEu27o+Q8p4sEWPMqKDB+qbceb6T/6WcwTwXmQ
# 9lOCLLYcsQeSWmvKqzpAec9etE14jOQAzLKWdE3w/TCaKtLRaRT7LCkRYVnhA2D7
# 3FLje1O5b3HR5eHs0NzU/+xX7NbEdcofy0W3Wdwd1XOqtlpg/JgwtKfZM5dqO94l
# bUveOiJBI+xZEbGRsMNbXmMREUTgu+Oca7Y73MPWcslIx2VhkSKSXjDbD6rgg39H
# 5Mh7QfieAIjWagkJNt68Yfim6cjEzVSiLSeZfdkr5dtFPTW6jATlWJdYeeDRGCya
# tf8R1hSjzSvdN8yWQPT9gzGCBJwwggSYAgEBMH0waTELMAkGA1UEBhMCVVMxFzAV
# BgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVk
# IEc0IENvZGUgU2lnbmluZyBSU0E0MDk2IFNIQTM4NCAyMDIxIENBMQIQDsYrSCrm
# UJuvTRscProh/zANBglghkgBZQMEAgEFAKCBhDAYBgorBgEEAYI3AgEMMQowCKAC
# gAChAoAAMBkGCSqGSIb3DQEJAzEMBgorBgEEAYI3AgEEMBwGCisGAQQBgjcCAQsx
# DjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCBK5VyOwK8tjur3VID6yf/U
# c8aBYfAJUghf6JIi6Q37YTALBgcqhkjOPQIBBQAERzBFAiB7/ZDgO01XiMGSDE2l
# dgIESqflJJQOrca2bnkrak1gVwIhAMi9wdET9+h+Azyg/ors5zqUD5tnNU0gXTmy
# rKL+WVcxoYIDJjCCAyIGCSqGSIb3DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UE
# BhMCVVMxFzAVBgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2Vy
# dCBUcnVzdGVkIEc0IFRpbWVTdGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENB
# MQIQCE/cM09+RU7bww+P+ZIYNTANBglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJ
# AzELBgkqhkiG9w0BBwEwHAYJKoZIhvcNAQkFMQ8XDTI2MTIxNjIyMzQxMFowLwYJ
# KoZIhvcNAQkEMSIEIGfux+yS008pIBnj5wCZCUw+2DgOt8yIw3L+fw+b6SW0MA0G
# CSqGSIb3DQEBAQUABIICAB+QFVExNtevH+QGPbzCZ6UvOdldELx3rD/SnwDMzj2k
# fB3JZFQAiD8ILJAxR/40i1/uK4yjTbg+o4CfyeGDgs1MV527XCDw+BW7VUUNTjiM
# A4EyNXyRQewT9EjI9F5/m3WQxlDVQTA/0vXWkvwnfJeqgtENXELxznO9t1l678OH
# 36hafXMoqZ6Jy3h1KwfEvKAgl2t6rCAwwD3GzW+dGTtPxx6gGmHRqjAzfjrX0DsK
# q2yJ0bDIJ4epEEQrzVU20pEafJ0vWSpTTqlGRFPkfSPMMrtMJx/k+skk736pymD3
# NUJpz3AMDut+v6wdFmsjK33SKN2UPazYrZW5G0lZFcORo8hJz3N3LD1IKU4O9FIn
# Eh84prTmCalZlISDZK39Zz1qwfoc6I85/R9rtE3QIWRzW1JPHQtckE8mFPoE9ch4
# 4liUoMY6+qxnprVmtJSdAUdJUkokCWmFLEGR0YOuZibCIemP0l4QTDYeBR7488N6
# VdaFSv8l7PzUPvWmTNTEPEPetl9DIqU+jxssof4ZG6cP6fXi0dlXx/KECB/q2HcU
# ppt5lRD2JnD82yDRxxEK1D1gQtvm8CBvt/8SInuTjLr5zL1fKMLYS7MRn2iu+yNb
# 6DW+Cdl66wtZepN6KuXPlhb8sKaapJYDN//OaUehO1tztR9xolV7R5GGPt+BFI7i
# SIG # End signature block
