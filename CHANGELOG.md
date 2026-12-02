# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [3.2.0](https://github.com/worldcoin/pontifex/compare/3.1.0...3.2.0) - 2026-12-02

### Added

- allow reusing ResponseSealer and ResponseOpener ([#66](https://github.com/worldcoin/pontifex/pull/66))

### Other

- run PR title validation on pull_request ([#80](https://github.com/worldcoin/pontifex/pull/80))
- *(deps)* bump amannn/action-semantic-pull-request ([#77](https://github.com/worldcoin/pontifex/pull/77))
- *(deps)* bump taiki-e/install-action from 2.87.29 to 2.90.5 ([#76](https://github.com/worldcoin/pontifex/pull/76))
- *(deps)* bump EmbarkStudios/cargo-deny-action from 2.1.1 to 2.1.2 ([#78](https://github.com/worldcoin/pontifex/pull/78))
- *(deps)* consolidate dependency updates ([#72](https://github.com/worldcoin/pontifex/pull/72))
- *(deps)* bump taiki-e/install-action from 2.87.14 to 2.87.29 ([#69](https://github.com/worldcoin/pontifex/pull/69))
- *(deps)* bump release-plz/action from 0.5.138 to 0.5.142 ([#70](https://github.com/worldcoin/pontifex/pull/70))

## [3.1.0](https://github.com/worldcoin/pontifex/compare/3.0.0...3.1.0) - 2026-10-19

### Added

- let a channel domain set its key commitment domain ([#63](https://github.com/worldcoin/pontifex/pull/63))
- allow persisting a ResponseOpener ([#61](https://github.com/worldcoin/pontifex/pull/61))
- deliver renewable host AWS credentials to the enclave ([#65](https://github.com/worldcoin/pontifex/pull/65))
- add host-side vsock-to-TCP proxy ([#64](https://github.com/worldcoin/pontifex/pull/64))

### Other

- *(deps)* update getrandom requirement from 0.2 to 0.4 ([#62](https://github.com/worldcoin/pontifex/pull/62))
- *(deps)* bump taiki-e/install-action from 2.87.4 to 2.87.14 ([#60](https://github.com/worldcoin/pontifex/pull/60))
- *(deps)* bump release-plz/action from 0.5.131 to 0.5.138 ([#59](https://github.com/worldcoin/pontifex/pull/59))
- *(deps)* update p384 requirement from 0.13 to 0.14 ([#56](https://github.com/worldcoin/pontifex/pull/56))
- *(deps)* update sha2 requirement from 0.10 to 0.11 ([#54](https://github.com/worldcoin/pontifex/pull/54))
- *(deps)* update base64 requirement from 0.22 to 0.23 ([#58](https://github.com/worldcoin/pontifex/pull/58))
- release v3.0.0 ([#52](https://github.com/worldcoin/pontifex/pull/52))

## [3.0.0](https://github.com/worldcoin/pontifex/compare/2.1.0...3.0.0) - 2026-09-30

### Added

- *(channel)* [**breaking**] release Pontifex 3.0.0 with quantum-box 0.2 ([#51](https://github.com/worldcoin/pontifex/pull/51))

## [2.1.0](https://github.com/worldcoin/pontifex/compare/2.0.1...2.1.0) - 2026-09-28

### Added

- *(attestation)* add dangerous measurement bypass ([#50](https://github.com/worldcoin/pontifex/pull/50))

## [2.0.1](https://github.com/worldcoin/pontifex/compare/2.0.0...2.0.1) - 2026-09-18

### Fixed

- support attestation and channels in browser WASM ([#47](https://github.com/worldcoin/pontifex/pull/47))

### Other

- *(deps)* update aws-nitro-enclaves-nsm-api requirement ([#39](https://github.com/worldcoin/pontifex/pull/39))

## [2.0.0](https://github.com/worldcoin/pontifex/compare/1.2.0...2.0.0) - 2026-09-04

### Added

- [**breaking**] attestation verification & attested channel ([#44](https://github.com/worldcoin/pontifex/pull/44))

## [1.2.0](https://github.com/worldcoin/pontifex/compare/1.1.2...1.2.0) - 2026-09-03

### Added

- sealed channel for communication ([#34](https://github.com/worldcoin/pontifex/pull/34))

### Fixed

- improve crate docs & remove connector cache limit ([#36](https://github.com/worldcoin/pontifex/pull/36))
- drop unmaintained rustls-pemfile from the dependency tree ([#32](https://github.com/worldcoin/pontifex/pull/32))

### Other

- pin gh actions ([#42](https://github.com/worldcoin/pontifex/pull/42))
- *(deps)* update sha2 requirement from 0.10 to 0.11 ([#41](https://github.com/worldcoin/pontifex/pull/41))
- release workflow ([#37](https://github.com/worldcoin/pontifex/pull/37))
- add kilianglas to CODEOWNERS ([#33](https://github.com/worldcoin/pontifex/pull/33))
- Update .github/workflows/relyance-sci.yml
- Update .github/workflows/relyance-sci.yml

## [1.1.2] - 2025-11-03

### What's Changed
* feat: Setup dependabot by @Takaros999 in https://github.com/worldcoin/pontifex/pull/22
* feat: Expose nsm init and parse attestation by @Takaros999 in https://github.com/worldcoin/pontifex/pull/26

**Full Changelog**: https://github.com/worldcoin/pontifex/compare/1.1.1...1.1.2

## [1.1.1] - 2025-09-25

### What's Changed
* ci: Fix CI by adding toolchain componenents by @Takaros999 in https://github.com/worldcoin/pontifex/pull/20

**Full Changelog**: https://github.com/worldcoin/pontifex/compare/1.1.0...1.1.1

## [1.1.0] - 2025-09-25

### What's Changed
* feat: Support http2 only client  by @Takaros999 in https://github.com/worldcoin/pontifex/pull/18

**Full Changelog**: https://github.com/worldcoin/pontifex/compare/1.0.1...1.1.0

## [1.0.1] - 2025-09-11

### What's Changed
* feat: Remove Arc by default states by @Takaros999 in https://github.com/worldcoin/pontifex/pull/16

**Full Changelog**: https://github.com/worldcoin/pontifex/compare/1.0.0...1.0.1

## [1.0.0] - 2025-09-11

### What's Changed
* feat: Add Router API (Breaking Change) by @Takaros999 in https://github.com/worldcoin/pontifex/pull/14

**Full Changelog**: https://github.com/worldcoin/pontifex/compare/0.1.5...1.0.0

## [0.1.5] - 2025-09-08

### What's Changed
* chore: Add `HttpClient` Type by @Takaros999 in https://github.com/worldcoin/pontifex/pull/12

### New Contributors
* @Takaros999 made their first contribution in https://github.com/worldcoin/pontifex/pull/12

**Full Changelog**: https://github.com/worldcoin/pontifex/compare/0.1.4...0.1.5

## [0.1.4] - 2025-09-04

### What's Changed
* fix: fix release issues by @andy-t-wang in https://github.com/worldcoin/pontifex/pull/9

### New Contributors
* @andy-t-wang made their first contribution in https://github.com/worldcoin/pontifex/pull/9

**Full Changelog**: https://github.com/worldcoin/pontifex/compare/0.1.3...0.1.4

## [0.1.3] - 2025-09-03

### What's Changed
* feat: initial repository by @paolodamico in https://github.com/worldcoin/pontifex/pull/1
* chore: clarify serde_cbor maintenance by @paolodamico in https://github.com/worldcoin/pontifex/pull/2
* feat: workflows to publish crate by @paolodamico in https://github.com/worldcoin/pontifex/pull/4
* Add KMS utils by @m1guelpf in https://github.com/worldcoin/pontifex/pull/3
* feat: http client by @m1guelpf in https://github.com/worldcoin/pontifex/pull/7

### New Contributors
* @paolodamico made their first contribution in https://github.com/worldcoin/pontifex/pull/1
* @m1guelpf made their first contribution in https://github.com/worldcoin/pontifex/pull/3

**Full Changelog**: https://github.com/worldcoin/pontifex/commits/0.1.3

## [0.1.2] - 2025-07-08

- Initial published version.
