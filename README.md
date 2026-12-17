# AOVPNTools

[![PowerShell Gallery](https://img.shields.io/badge/PowerShell%20Gallery-AOVPNTools-blue)](https://www.powershellgallery.com/packages/AOVPNTools) [![License](https://img.shields.io/badge/License-MIT-green)](https://github.com/richardhicks/aovpntools/blob/main/LICENSE) [![Version](https://img.shields.io/badge/Version-1.11.0-brightgreen)](https://github.com/richardhicks/aovpntools)

PowerShell module for configuring, optimizing, and troubleshooting Windows Server Routing and Remote Access Service (RRAS) for Always On VPN.

## Description

AOVPNTools is a collection of PowerShell functions designed to simplify the deployment, configuration, optimization, and troubleshooting of Microsoft Always On VPN. It provides tools for installing and configuring RRAS and NPS servers, managing VPN and TLS certificates, creating and removing VPN client connections, hardening IKEv2 and SSTP security settings, and more.

## Installation

### PowerShell Gallery

```
Install-Module -Name AOVPNTools -Scope CurrentUser
```

### Manual Installation

1. Download the module files from the [GitHub repository](https://github.com/richardhicks/aovpntools).
2. Copy the `AOVPNTools` folder to a PowerShell module directory (e.g., `$env:USERPROFILE\Documents\PowerShell\Modules\`).
3. Import the module:

```
Import-Module -Name AOVPNTools
```

## Functions

| Function                               | Description                                                                                                  |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `Clear-AutoTriggerDisabledProfile`     | Remove an Always On VPN profile from the AutoTriggerDisabledProfilesList                                      |
| `Enable-Ikev2CrlCheck`                 | Enable Certificate Revocation List (CRL) checking for IKEv2 VPN connections on RRAS servers                   |
| `Enable-SstpOffload`                   | Enable TLS offloading for SSTP VPN connections on RRAS servers                                                |
| `Enable-VpnServerIKEv2Fragmentation`   | Enable IKEv2 fragmentation support on Windows Server 1803 and later operating systems                        |
| `Export-VpnServerConfiguration`        | Export RRAS configuration to a text file                                                                     |
| `Get-EapConfiguration`                 | Extract EAP configuration from an existing Windows VPN connection                                             |
| `Get-PublicIpAddress`                  | Identify a client's public IP address                                                                        |
| `Get-RadiusSharedSecret`               | Enumerate RADIUS clients and extract their shared secrets from an NPS configuration export file               |
| `Get-SstpOffload`                      | Enumerate TLS offload settings for SSTP VPN connections on RRAS servers                                       |
| `Get-TlsCertificate`                   | View and optionally save the TLS certificate and chain for an HTTPS website or service, and report the negotiated TLS version and cipher suite |
| `Get-VpnClientMdmNodeCache`            | Retrieve VPN profile information from the Windows MDM node cache                                              |
| `Get-VpnClientProfileXml`              | Extract ProfileXML from an existing VPN connection                                                           |
| `Get-VpnServerTlsCertificate`          | Retrieve and display the TLS certificate used by the VPN server for SSTP                                      |
| `Import-VpnServerConfiguration`        | Import RRAS configuration from a text file                                                                   |
| `Install-VpnServer`                    | Install a baseline configuration for Windows Server RRAS servers                                              |
| `Install-VpnServerTlsCertificate`      | Assign a TLS certificate to the SSTP listener on RRAS servers                                                 |
| `New-AovpnConnection`                  | Create an Always On VPN user or device tunnel connection                                                      |
| `New-Csr`                              | Generate a Certificate Signing Request (CSR) for use with RRAS servers using RSA, ECDSA P-384, or ML-DSA keys |
| `New-TestVpnConnection`                | Create a test VPN connection for validating Always On VPN infrastructure                                      |
| `Optimize-VpnServerTlsConfiguration`   | Optimize TLS protocols, cipher suites, and elliptic curves (including hybrid post-quantum key exchange) for SSTP VPN connections |
| `Remove-AovpnConnection`               | Remove an Always On VPN profile and associated registry artifacts from Windows 10/11 clients                 |
| `Remove-VpnServerDuplicateConnection`  | Remove duplicate VPN connections on RRAS servers                                                              |
| `Remove-VpnServerStaleConnection`      | Remove stale VPN connections on an RRAS server                                                                |
| `Set-Ikev2VpnLoadBalancingConfiguration` | Increase concurrent IPsec connections from the same source IP and update IKEv2 idle timeout and network outage defaults |
| `Set-Ikev2VpnRootCertificate`          | Configure the trusted root certification authority (CA) for IKEv2 VPN connections on RRAS servers             |
| `Set-Ikev2VpnSecurityBaseline`         | Configure baseline IPsec security settings on RRAS servers                                                    |
| `Set-VpnServerPortConfiguration`       | Configure SSTP and IKEv2 VPN ports on an RRAS server                                                          |
| `Update-VpnServerDhcpPoolSize`         | Configure DHCP pool size when using the DHCP assignment method for VPN client IP addresses                    |

## What's New in 1.10.0

### Get-TlsCertificate

- New `-FilePath` parameter overrides the default filename and location when saving the certificate with `-OutFile`.
- New `-IncludeChain` parameter saves the certificate and any intermediate CA certificates to a single PEM file (`<hostname>-chain.pem`). The root CA certificate is excluded.
- New `-IncludeFullChain` parameter saves the certificate, any intermediate CA certificates, and the root CA certificate to a single PEM file (`<hostname>-fullchain.pem`). It takes precedence over `-IncludeChain`.
- Output now includes the certificate's `SHA256Thumbprint`, and the `TlsVersion` and `CipherSuite` negotiated for the session. The reported TLS version is the highest version supported by both the remote host and the local operating system, not a full list of the versions the remote host supports.
- The `-Hostname` parameter now accepts `Name` and `Server` as aliases.

### New-Csr

- New `-MLDSA` parameter generates a CSR using the post-quantum ML-DSA-44 (FIPS 204) signature algorithm. It requires Windows 11 24H2/25H2 with KB5067036 or later, or Windows Server 2025 with KB5087539 or later, and an issuing CA that supports ML-DSA. It cannot be used with `-EC` or `-Legacy`.
- The `-EC` parameter now generates an ECDSA P-384 key instead of P-256.

### Optimize-VpnServerTlsConfiguration

- TLS 1.3 is enabled on Windows Server 2022 and later. TLS 1.2 remains enabled to support Windows 10 and older Windows 11 clients.
- TLS 1.2 cipher suites are limited to ECDHE with AES-GCM. The default configuration prefers AES-128, and `-Security` prefers AES-256.
- The elliptic curve list is limited to NIST P-384. Curve25519 and NIST P-256 are disabled.
- On Windows Server 2025 with the July 14, 2026 security update (KB5099536, build 26100.33158) or later, the SecP384r1_MLKEM1024 hybrid post-quantum key exchange group is enabled and preferred for TLS 1.3. If the update is not installed, a warning is displayed.
- No changes are made if the SSTP certificate uses an ECDSA key other than P-384, because TLS 1.2 connections would fail.
- Settings are written to the Group Policy registry path (`HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002`). A Group Policy Object that sets cipher suite order or ECC curve order overrides these settings.
- Registry changes are made in a single transaction. If any step fails, no changes are applied.
- Windows Server 2012 and 2012 R2 are no longer supported. Windows Server 2016 or later is required.

## Requirements

- Windows Server with the Routing and Remote Access Service (RRAS) role installed (for VPN server functions).
- Windows Server with the Network Policy and Access Services (NPAS) role installed (for NPS/RADIUS functions).
- Windows 10/11 (for VPN client functions).
- Administrative privileges (for functions that modify server configuration or services).

## Author

**Richard Hicks** - [Richard M. Hicks Consulting, Inc.](https://www.richardhicks.com/)

- Website: <https://www.richardhicks.com/>
- GitHub: <https://github.com/richardhicks/aovpntools>
- X: [@richardhicks](https://x.com/richardhicks)

## License

This project is licensed under the [MIT License](https://github.com/richardhicks/aovpntools/blob/main/LICENSE).

## Copyright

© 2022-2026 Richard M. Hicks Consulting, Inc. All rights reserved.
