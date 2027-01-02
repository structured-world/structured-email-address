# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.0.23](https://github.com/structured-world/structured-email-address/compare/v0.0.22...v0.0.23) - 2027-01-02

### Documentation

- replace wallet links with foundation funding ([#115](https://github.com/structured-world/structured-email-address/pull/115))

## [0.0.22](https://github.com/structured-world/structured-email-address/compare/v0.0.21...v0.0.22) - 2026-10-21

### Added

- *(npm)* publish WebAssembly and TypeScript packages ([#100](https://github.com/structured-world/structured-email-address/pull/100))

### Fixed

- *(npm)* let the TypeScript backend track the newest PSL ([#105](https://github.com/structured-world/structured-email-address/pull/105))
- *(npm)* embed the same Public Suffix List in both backends ([#103](https://github.com/structured-world/structured-email-address/pull/103))

## [0.0.21](https://github.com/structured-world/structured-email-address/compare/v0.0.20...v0.0.21) - 2026-10-11

### Added

- validate SMTP mailboxes without allocation ([#95](https://github.com/structured-world/structured-email-address/pull/95))

## [0.0.20](https://github.com/structured-world/structured-email-address/compare/v0.0.19...v0.0.20) - 2026-09-05

### Documentation

- name the copyright holder and the wallet owner in the README ([#92](https://github.com/structured-world/structured-email-address/pull/92))

## [0.0.19](https://github.com/structured-world/structured-email-address/compare/v0.0.18...v0.0.19) - 2026-09-01

### Fixed

- *(ci)* stop the disarm step firing on reruns and on a moved head ([#88](https://github.com/structured-world/structured-email-address/pull/88))

## [0.0.18](https://github.com/structured-world/structured-email-address/compare/v0.0.17...v0.0.18) - 2026-09-01

### Added

- read the Mailbox grammar exactly, and say how far the domain reaches ([#84](https://github.com/structured-world/structured-email-address/pull/84))

## [0.0.17](https://github.com/structured-world/structured-email-address/compare/v0.0.16...v0.0.17) - 2026-09-01

### Added

- build without std, and read the RFC 5321 address-literal grammar in full ([#76](https://github.com/structured-world/structured-email-address/pull/76))

### Fixed

- *(psl)* accept any published PSL release instead of one pinned snapshot ([#75](https://github.com/structured-world/structured-email-address/pull/75))

## [0.0.16](https://github.com/structured-world/structured-email-address/compare/v0.0.15...v0.0.16) - 2026-07-15

### Data

PSL data: bump structured-public-domains to v0.0.17.

## [0.0.15](https://github.com/structured-world/structured-email-address/compare/v0.0.14...v0.0.15) - 2026-07-14

### Data

PSL data: bump structured-public-domains to v0.0.16.

## [0.0.14](https://github.com/structured-world/structured-email-address/compare/v0.0.13...v0.0.14) - 2026-07-08

### Data

PSL data: bump structured-public-domains to v0.0.15.

## [0.0.13](https://github.com/structured-world/structured-email-address/compare/v0.0.12...v0.0.13) - 2026-07-07

### Data

PSL data: bump structured-public-domains to v0.0.14.

## [0.0.12](https://github.com/structured-world/structured-email-address/compare/v0.0.11...v0.0.12) - 2026-07-02

### Data

PSL data: bump structured-public-domains to v0.0.13.

## [0.0.11](https://github.com/structured-world/structured-email-address/compare/v0.0.10...v0.0.11) - 2026-06-30

### Testing

- move inline test modules to sibling files ([#59](https://github.com/structured-world/structured-email-address/pull/59))

## [0.0.10](https://github.com/structured-world/structured-email-address/compare/v0.0.9...v0.0.10) - 2026-06-30

### Data

PSL data: bump structured-public-domains to v0.0.12.

## [0.0.9](https://github.com/structured-world/structured-email-address/compare/v0.0.8...v0.0.9) - 2026-06-29

### Added

- *(normalize)* extensible provider registry ([#52](https://github.com/structured-world/structured-email-address/pull/52))

## [0.0.8](https://github.com/structured-world/structured-email-address/compare/v0.0.7...v0.0.8) - 2026-06-28

### Data

PSL data: bump structured-public-domains to v0.0.10.

## [0.0.7](https://github.com/structured-world/structured-email-address/compare/v0.0.6...v0.0.7) - 2026-06-28

### Added

- *(deps)* migrate PSL to structured-public-domains + cascade releases ([#48](https://github.com/structured-world/structured-email-address/pull/48))

## [0.0.6](https://github.com/structured-world/structured-email-address/compare/v0.0.5...v0.0.6) - 2026-06-23

### Fixed

- *(parser)* harden RFC 5321/5322 conformance (CFWS, CR/LF, IP literals) ([#45](https://github.com/structured-world/structured-email-address/pull/45))

## [0.0.4](https://github.com/structured-world/structured-email-address/compare/v0.0.3...v0.0.4) - 2026-04-04

### Fixed

- *(parser)* strip CFWS from obs-local-part and obs-domain spans ([#32](https://github.com/structured-world/structured-email-address/pull/32))

## [0.0.3](https://github.com/structured-world/structured-email-address/compare/v0.0.2...v0.0.3) - 2026-04-03

### Documentation

- add IDN homograph safety note to domain_unicode() ([#30](https://github.com/structured-world/structured-email-address/pull/30))

## [0.0.2](https://github.com/structured-world/structured-email-address/compare/v0.0.1...v0.0.2) - 2026-04-03

### Added

- batch parsing API for bulk import/validation ([#19](https://github.com/structured-world/structured-email-address/pull/19))
- initial implementation — RFC 5322/6531 email parser, normalizer, validator ([#11](https://github.com/structured-world/structured-email-address/pull/11))

### Fixed

- strict mode (RFC 5321) rejects quoted-strings and comments ([#25](https://github.com/structured-world/structured-email-address/pull/25))
