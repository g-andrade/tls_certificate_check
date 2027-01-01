# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/en/1.0.0/)
and this project adheres to [Semantic Versioning](http://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- module with bundled CAs to latest as of 2026/12/03, 04:12 UTC
(source: https://curl.se/ca/cacert.pem)

## [1.37.1] - 2026-12-30

### Fixed

- wrong trust in expired CAs with dates modified to pass (thanks
  https://github.com/rubas)
- validation of certificate dates set between 1950 and 1999 (thanks rubas)

## [1.37.0] - 2026-12-03

### Changed

- module with bundled CAs to latest as of 2026/12/03, 04:12 UTC
(source: https://curl.se/ca/cacert.pem)

### Removed

- [certificate authority] Buypass Class 2 Root CA
- [certificate authority] Buypass Class 3 Root CA
- [certificate authority] Certigna Root CA
- [certificate authority] quovadis root ca 1 g3
- [certificate authority] quovadis root ca 3 g3

## [1.36.0] - 2026-10-20

### Changed

- module with bundled CAs to latest as of 2026/10/20, 13:32 UTC
(source: https://curl.se/ca/cacert.pem)

### Removed

- [certificate authority] emsign ecc root ca - c3
- [certificate authority] emsign ecc root ca - g3
- [certificate authority] emsign root ca - c1

## [1.35.0] - 2026-08-13

### Added

- [certificate authority] secom tls ecc root ca 2024
- [certificate authority] secom tls rsa root ca 2024
- [certificate authority] Telia EC TLS Root CA v3
- [certificate authority] Telia RSA TLS Root CA v3

### Changed

- module with bundled CAs to latest as of 2026/08/13, 03:12 UTC
(source: https://curl.se/ca/cacert.pem)

### Removed

- [certificate authority] Atos TrustedRoot 2011
- [certificate authority] ePKI Root Certification Authority

## [1.34.0] - 2026-08-07

### Added

- formatter (erlfmt)
- linter (elvis + hank)
- OTP 29.0 to CI

### Changed

- module with bundled CAs to latest as of 2026/07/16, 03:12 UTC
(source: https://curl.se/ca/cacert.pem)
- structure of build rules and tooling config

### Removed

- [certificate authority] entrust root certification authority
- [certificate authority] securesign root ca12

### Fixed

- warnings emitted by formatter and linter
- CI test failures on OTP releases carrying the CVE-2026-42790 fix, by giving
  test fixture certificates a `subjectAltName` (the fix dropped the Subject
  CommonName fallback in TLS hostname verification)

## [1.33.0] - 2026-05-16

### Changed

- module with bundled CAs to latest as of 2026/05/14, 03:12 UTC
(source: https://curl.se/ca/cacert.pem)

### Removed

- [certificate authority] AffirmTrust Commercial
- [certificate authority] AffirmTrust Networking
- [certificate authority] AffirmTrust Premium
- [certificate authority] AffirmTrust Premium ECC
- [certificate authority] Certigna
- [certificate authority] certsign root ca
- [certificate authority] comodo certification authority
- [certificate authority] digicert assured id root ca
- [certificate authority] digicert global root ca
- [certificate authority] digicert high assurance ev root ca
- [certificate authority] entrust root certification authority - ec1
- [certificate authority] entrust root certification authority - g2
- [certificate authority] FIRMAPROFESIONAL CA ROOT-A WEB
- [certificate authority] globaltrust 2020
- [certificate authority] gts root r2
- [certificate authority] quovadis root ca 2
- [certificate authority] quovadis root ca 3
- [certificate authority] secure global ca
- [certificate authority] securetrust ca
- [certificate authority] swisssign gold ca - g2
- [certificate authority] TeliaSonera Root CA v1
- [certificate authority] Trustwave Global Certification Authority
- [certificate authority] trustwave global ecc p256 certification authority
- [certificate authority] trustwave global ecc p384 certification authority

## [1.32.4] - 2026-05-09

### Removed

- OTP 24 from supported versions

### Fixed

- CI

## [1.32.3] - 2026-05-09

### Added

- API info to `llms.txt`
- EEP-48 doc attributes to the public API module (OTP 27+)

## [1.32.2] - 2026-05-09

### Added

- llms.txt
- OTP 28.5 to CI

### Changed

- doc generation from `rebar3_ex_doc` to direct use of `ExDoc`

## [1.32.1] - 2026-04-06

### Added

- OTP 28.4 to CI

### Fixed

- documentation links to source code

## [1.32.0] - 2026-03-19

### Added

- [certificate authority] e-Szigno TLS Root CA 2023

### Changed

- module with bundled CAs to latest as of 2026/02/11, 18:26 UTC
(source: https://curl.se/ca/cacert.pem)

## [1.31.0] - 2025-12-02

### Changed

- module with bundled CAs to latest as of 2025/12/02, 04:12 UTC
(source: https://curl.se/ca/cacert.pem)

### Removed

- [certificate authority] CommScope Public Trust ECC Root-02
- [certificate authority] CommScope Public Trust ECC Root-01
- [certificate authority] CommScope Public Trust RSA Root-01
- [certificate authority] CommScope Public Trust RSA Root-02

## [1.30.0] - 2025-11-05

### Added

- [certificate authority] OISTE Server Root ECC G1
- [certificate authority] OISTE Server Root RSA G1
- OTP 28.1 to CI

### Changed

- module with bundled CAs to latest as of 2025/11/04, 04:12 UTC
(source: https://curl.se/ca/cacert.pem)

### Fixed

- throwing of `application_either_not_started_or_not_ready` when this lib is
  used as an _implicit_ dependency (i.e. called before it has started or
  finished initializing)

## [1.29.0] - 2025-08-14

### Added

- OTP 28.0 to CI
- OTP 27.3 to CI
- [certificate authority] swisssign rsa tls root ca 2022 - 1
- [certificate authority] trustasia tls ecc root ca
- [certificate authority] trustasia tls rsa root ca

### Changed

- module with bundled CAs to latest as of 2025/08/12, 03:12 UTC
(source: https://curl.se/ca/cacert.pem)

## [1.28.0] - 2025-05-23

### Changed

- module with bundled CAs to latest as of 2025/05/20, 03:12 UTC
(source: https://curl.se/ca/cacert.pem)
- oldest OTP version supported from 22 to 24
- CI from Ubuntu 20.04 to 22.04

### Removed

- [certificate authority] AAA Certificate Services
- [certificate authority] baltimore cybertrust root
- [certificate authority] entrust.net certification authority (2048)
- [certificate authority] globalsign root ca
- [certificate authority] go daddy class 2 certification authority
- [certificate authority] starfield class 2 certification authority
- [certificate authority] xramp global certification authority

## [1.27.0] - 2025-02-25

### Added

- [certificate authority] d-trust br root ca 2 2023
- [certificate authority] d-trust ev root ca 2 2023
- OTP 27.2 to CI

### Changed

- module with bundled CAs to latest as of 2025/02/25, 04:12 UTC
(source: https://curl.se/ca/cacert.pem)

### Removed

- [certificate authority] swisssign silver ca - g2

## [1.26.0] - 2025-01-09

### Changed

- module with bundled CAs to latest as of 2024/12/31, 04:12 UTC
(source: https://curl.se/ca/cacert.pem)

### Removed

- [certificate authority] securesign rootca11
- [certificate authority] security communication rootca3
- [certificate authority] entrust root certification authority - g4

## [1.25.0] - 2024-12-15

### Added

- OTP 27.1 to CI
- [certificate authority] globaltrust 2020

### Changed

- module with bundled CAs to latest as of 2024/11/26, 13:58 UTC
(source: https://curl.se/ca/cacert.pem)

### Fixed

- problematic lack of unix permissions for 'other' among some of the source
  files, affecting environments that preserve said permissions and import,
  process or in other ways depend on `tls_certificate_check` under a different
  user account & group from those that own the file (thanks
  https://github.com/kivra-pauoli, closes issue #52)

## [1.24.0] - 2024-09-24

### Added

- [certificate authority] securesign root ca12
- [certificate authority] securesign root ca14
- [certificate authority] securesign root ca15
- [certificate authority] twca cyber root ca

### Changed

- module with bundled CAs to latest as of 2024/09/24, 03:12 UTC
(source: https://curl.se/ca/cacert.pem)

## [1.23.0] - 2024-07-09

### Added

- [certificate authority] FIRMAPROFESIONAL CA ROOT-A WEB
- OTP 27.0 to CI

### Changed

- module with bundled CAs to latest as of 2024/07/02, 03:12 UTC
(source: https://curl.se/ca/cacert.pem)

### Removed

- [certificate authority] globaltrust 2020

## [1.22.1] - 2024-03-16

### Changed

- README

## [1.22.0] - 2024-03-16

### Added

- [certificate authority] Telekom Security TLS ECC Root 2020
- [certificate authority] Telekom Security TLS RSA Root 2023
- OTP 26.2 to CI

### Changed

- module with bundled CAs to latest as of 2024/03/11, 15:25 UTC
(source: https://curl.se/ca/cacert.pem)

### Fixed

- Elixir example of how to use `tls_certificate_check` with `ssl:connect/4`
(thanks https://github.com/macifell)

## [1.21.0] - 2023-12-12

### Added

- [certificate authority] CommScope Public Trust ECC Root-01
- [certificate authority] CommScope Public Trust ECC Root-02
- [certificate authority] CommScope Public Trust RSA Root-01
- [certificate authority] CommScope Public Trust RSA Root-02
- [certificate authority] TrustAsia Global Root CA G3
- [certificate authority] TrustAsia Global Root CA G4
- OTP 26.1 to CI

### Changed

- module with bundled CAs to latest as of 2023/12/12, 04:12 UTC
(source: https://curl.se/ca/cacert.pem)

### Removed

- [certificate authority] Autoridad de Certificacion Firmaprofesional CIF A62634068
- [certificate authority] security communication rootca1

## [1.20.0] - 2023-08-22

### Added

- [certificate authority] Atos TrustedRoot Root CA ECC TLS 2021
- [certificate authority] Atos TrustedRoot Root CA RSA TLS 2021
- [certificate authority] SSL.com TLS ECC Root CA 2022
- [certificate authority] SSL.com TLS RSA Root CA 2022
- [certificate authority] sectigo public server authentication root e46
- [certificate authority] sectigo public server authentication root r46

### Changed

- module with bundled CAs to latest as of 2023/08/22, 03:12 UTC
(source: https://curl.se/ca/cacert.pem)

### Removed

- [certificate authority] e-tugra global root ca ecc v3
- [certificate authority] e-tugra global root ca rsa v3

## [1.19.0] - 2023-05-30

### Added

- OTP 26.0 to CI
- [certificate authority] BJCA Global Root CA2
- [certificate authority] BJCA Global Root CA1

### Changed

- CI to use latest rebar3 version that's compatible with each covered OTP release
- module with bundled CAs to latest as of 2023/05/30, 03:12 UTC
(source: https://curl.se/ca/cacert.pem)

### Removed

- [certificate authority] hongkong post root ca 1
- [certificate authority] E-Tugra Certification Authority

## [1.18.1] - 2023-05-01

### Changed

- import of `ssl_verify_fun` to match latest allowed 1.x version

### Fixed

- failing tests and checks on macOS ventura (maybe ARM specific)

## [1.18.0] - 2023-03-20

### Added

- explicit SNI, to account for TCP sockets upgraded to `ssl`
with `ssl:connect/3`
- OTP 25.3 to CI

### Fixed

- CI deprecation warnings

## [1.17.4] - 2023-02-19

### Fixed

- error starting application when OS-trusted CAs fail to load on OTP 25
[present since 1.17.0]

## [1.17.3] - 2023-01-17

### Fixed

- (rare?) crash after reading OS-trusted CAs

## [1.17.2] - 2023-01-12

### Fixed

- listing of private modules and functions in generated reference

## [1.17.1] - 2023-01-12

### Fixed

- unreleased version in change log

## [1.17.0] - 2023-01-11

### Added

- ability to override trusted CAs
- Windows to CI
- OTP 25.2 to CI

### Changed

- default CAs to the ones trusted by OTP (typically provided by the OS), when available, on OTP 25+
- shared state owner to not erase its `persistent_term`s when crashing
- module with bundled CAs to latest as of 2023/01/10, 04:12 UTC
(source: https://curl.se/ca/cacert.pem)

### Removed

- [certificate authority] network solutions certificate authority
- [certificate authority] TrustCor ECA-1
- [certificate authority] TrustCor RootCert CA-1
- [certificate authority] Staat der Nederlanden EV Root CA
- [certificate authority] TrustCor RootCert CA-2

## [1.16.0] - 2022-10-11

### Added

- OTP 25.1 to CI
- [certificate authority] security communication ecc rootca1
- [certificate authority] security communication rootca3

### Changed

- module with bundled CAs to latest as of 2022/10/11, 03:12 UTC
(source: https://curl.se/ca/cacert.pem)

## [1.15.0] - 2022-07-20

### Added

- OTP 25 to CI
- [certificate authority] certainly root e1
- [certificate authority] digicert tls ecc p384 root g5
- [certificate authority] e-tugra global root ca ecc v3
- [certificate authority] certainly root r1
- [certificate authority] digicert tls rsa4096 root g5
- [certificate authority] e-tugra global root ca rsa v3

### Changed

- module with bundled CAs to latest as of 2022/07/19, 03:12 UTC
(source: https://curl.se/ca/cacert.pem)

### Removed

- [certificate authority] hellenic academic and research institutions rootca 2011

### Fixed

- fragile automated CHANGELOG updates
- flaky test case

## [1.14.0] - 2022-04-27

### Added

- [certificate authority] d-trust ev root ca 1 2020
- [certificate authority] d-trust br root ca 1 2020
- [certificate authority] Telia Root CA v2

### Changed

- module with bundled CAs to latest as of 2022/04/26, 03:12 UTC
(source: https://curl.se/ca/cacert.pem)

## [1.13.0] - 2022-03-18

### Changed

- module with bundled CAs to latest as of 2022/03/18, 12:30 UTC
(source: https://curl.se/ca/cacert.pem)

### Removed

- [certificate authority] ec-acc

## [1.12.0] - 2022-02-02

### Added

- [certificate authority] vtrus ecc root ca
- [certificate authority] isrg root x2
- [certificate authority] vtrus root ca
- [certificate authority] HiPKI Root CA - G1
- [certificate authority] Autoridad de Certificacion Firmaprofesional CIF A62634068

### Changed

- module with bundled CAs to latest as of 2022/02/01, 04:12 UTC
(source: https://curl.se/ca/cacert.pem)
- [certificate authority] gts root r4
- [certificate authority] gts root r3
- [certificate authority] gts root r1
- [certificate authority] gts root r2
- [certificate authority] GlobalSign ECC Root CA - R4

### Removed

- [certificate authority] GlobalSign Root CA - R2
- [certificate authority] cybertrust global root

## [1.11.0] - 2021-10-28

### Added

- [certificate authority] HARICA TLS ECC Root CA 2021
- [certificate authority] HARICA TLS RSA Root CA 2021
- [certificate authority] TunTrust Root CA

### Changed

- module with bundled CAs to latest as of 2021/10/26, 03:12 UTC
(source: https://curl.se/ca/cacert.pem)

## [1.10.0] - 2021-10-01

### Changed

- module with bundled CAs to latest as of 2021/09/30, 21:42 UTC
(source: https://curl.se/ca/cacert.pem)

### Removed

- [certificate authority] dst root ca x3

## [1.9.0] - 2021-09-03

### Added

- test coverage of certificates yet-to-be valid
- test coverage of misordered certificate chains

### Changed

- **partial chain validation to prepare for
[DST Root CA X3 expiration](https://blog.voltone.net/post/30)**
- documentation from edoc to ExDoc

### Removed

- dependency on badssl.com for important test cases

## [1.8.0] - 2021-08-31

### Added

- automated PR-based update of bundled CAs through GHA

### Changed

- app description to tentatively improve it

## [1.7.0] - 2021-07-08

### Added

- [certificate authority] certum ec-384 ca
- [certificate authority] globaltrust 2020
- [certificate authority] certum trusted root ca
- [certificate authority] anf secure server root ca

### Changed

- module with bundled CAs to latest as of 2021/07/05, 21:35 UTC
(source: https://curl.se/ca/cacert.pem)

### Removed

- [certificate authority] sonera class2 ca
- [certificate authority] trustis fps root ca
- [certificate authority] quovadis root certification authority

## [1.6.0] - 2021-05-30

### Changed

- module with bundled CAs to latest as of 2021/05/25, 03:12 UTC
(source: https://curl.se/ca/cacert.pem)

### Removed

- [certificate authority] global chambersign root - 2008
- [certificate authority] chambers of commerce root - 2008

## [1.5.0] - 2021-05-13

### Added

- OTP 24 to CI targets

### Removed

- compatibility with OTP 21

## [1.4.0] - 2021-04-16

### Added

- [certificate authority] globalsign root e46
- [certificate authority] AC RAIZ FNMT-RCM SERVIDORES SEGUROS
- [certificate authority] globalsign root r46

### Changed

- module with bundled CAs to latest as of 2021/04/13, 03:12 UTC
(source: https://curl.se/ca/cacert.pem)

### Removed

- [certificate authority] geotrust primary certification authority - g2
- [certificate authority] verisign universal root certification authority
- [certificate authority] Staat der Nederlanden Root CA - G3

## [1.3.0] - 2021-04-02

### Added

- `tls_certificate_check:trusted_authorities/0` to API

### Changed

- list of authoritative certificates, from hardcoded to one that's generated on application boot
  and stored on `persistent_term`
- set of trusted public keys, from hardcoded to one that's generated on application boot
  and stored on `persistent_term`

### Removed

- compatibility with OTP 19
- compatibility with OTP 20
- compatibility with OTP 21.0 and 21.1
- priv/cacerts.pem

### Fixed

- unwarranted and risky hardcoding of record values

## [1.2.0] - 2021-03-12

### Added

- elements for easily updating bundled CAs
- [certificate authority] NAVER Global Root Certification Authority

### Changed

- module with bundled CAs to latest as of 2021/01/19, 04:12 UTC
(source: https://curl.se/ca/cacert.pem)

### Removed

- [dependency] `certifi`
- [dependency] `parse_trans`
- [certificate authority] thawte primary root ca - g2
- [certificate authority] geotrust global ca
- [certificate authority] geotrust primary certification authority
- [certificate authority] verisign class 3 public primary certification authority - g4
- [certificate authority] geotrust primary certification authority - g3
- [certificate authority] thawte primary root ca
- [certificate authority] thawte primary root ca - g3
- [certificate authority] verisign class 3 public primary certification authority - g5
- [certificate authority] geotrust universal ca
- [certificate authority] geotrust universal ca 2

### Fixed

- misuse of `tls_certificate_` namespace (all modules start with `tls_certificate_check` now)

## [1.1.1] - 2020-12-08

### Fixed

- compilation errors on OTP 20.1+ when on top of macOS Big Sur

## [1.1.0] - 2020-12-05

### Changed

- CA bundles, based on the latest mkcert.org full CA list as of Nov 13, 2020

## [1.0.2] - 2020-10-16

### Fixed

- misdetection of Mix as being rebar 2 and the erronous compilation warning that followed it

## [1.0.1] - 2020-05-21

### Fixed

- missing links to source code in application metadata

## [1.0.0] - 2020-05-21

### Added

- `:options` function to API, for easily securing connections
