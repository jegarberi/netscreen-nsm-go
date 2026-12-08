# Changelog

All notable changes to **netscreen-nsm-go** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial release with full NSM/CSP protocol implementation
- Web UI for managing ScreenOS devices (SSG/NS series) over SSH
- Scheduled backup and config-check jobs
- Policy alignment operations across multiple devices
- NACN phone-home listener for device registration

### Changed
- Replaced Python-based `nsm_server.py`, `web.py` with Go implementation

### Deprecated
- Legacy Python stack (no longer maintained)

## [0.1.0] - YYYY-MM-DD

### Added
- Basic NSP/CSP wire protocol codec
- RSA key exchange and MTM handshake
- SQLite persistence for device passwords and paired keys
- Config diff and re-download functionality
- Device status monitoring with ping/SSH checks

## Versioning Notes

This project is in active development. Breaking changes may occur without a major version bump as the architecture stabilizes.

See the [README.md](README.md) for build instructions and the [USAGE.md](USAGE.md) for a complete reference of all commands and UI pages.
