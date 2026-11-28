# netscreen-nsm-go

A Go reimplementation of the Juniper/NetScreen **NSM** (Network and Security
Manager) server, plus a web UI for managing **ScreenOS** firewalls (SSG / NS
series) over SSH. It replaces an earlier Python stack (`nsm_server.py`,
`web.py`, `nsp_*.py`, …) with a single statically-linked binary.

The NSM side speaks the proprietary **NSP/CSP** wire protocol and completes the
full `nsCryptoMTMPlug` man-in-the-tunnel handshake, so a real device dials in,
pairs, and streams its logs and config events into the UI. The format of each
message was reverse-engineered from the bundled `.devSvrManager` /
`devSvr.cfg`.

> Lab / research project. Built and tested against a ScreenOS 5.4 NS5GT.

**Full usage guide:** [USAGE.md](USAGE.md) — what every web tab and CLI command does.

## Handshake & tunnel

```
PET 0x81000102 -> #1 EX_ASYM_KEY_MSG      (OTP HMAC + device RSA pubkey)
               <- #2 EX_ASYM_KEY_ACK_MSG   (server RSA pubkey + OTP HMAC)
               -> #3 EX_SYM_KEY_MSG        (RSA-signed & -encrypted keylen + 48B rand)
               <- #4 EX_SYM_KEY_ACK_MSG    (RSA-signed & -encrypted keylen + 48B rand)
              <-> #5 EX_DATA_MSG           (AES-CBC + HMAC-SHA1 tunnel carrying NthConn/NSP)
```

Paired device RSA public keys are persisted in SQLite so later *Nth-connects*
(message #3 only) survive a server restart.

## Build

Pure Go — no cgo, no C toolchain (SQLite via `modernc.org/sqlite`):

```sh
CGO_ENABLED=0 go build ./...        # or: go build -o nsm ./cmd/nsm
go test -race ./...
```

Requires Go 1.26+.

## Binaries

### `cmd/nsm` — everything in one process (web UI + NSM listeners)

```sh
nsm -web 127.0.0.1:8080 -db fw_data.db -nsm -nsm-host 0.0.0.0
```

| flag | default | purpose |
|------|---------|---------|
| `-web` | `127.0.0.1:8080` | web UI listen address |
| `-db` | `fw_data.db` | SQLite path (devices, backups, jobs, paired keys) |
| `-nsm` | `true` | also run the NSM/NACN listeners |
| `-nsm-host` | `0.0.0.0` | NSM/NACN listen address |
| `-nsm-keylen` | `128` | minimum negotiated AES key length (0/128/192/256) |
| `-otp` | `pepe00,netscreen-ssp-otp-default` | candidate OTPs for hello verification |

### `cmd/nsmd` — NSM server only (no web UI)

NACN phone-home listener + the NSP responder on port 7800.
Flags: `-host`, `-csp-port`, `-otp`, `-keylen`, `-keys`.

### `cmd/fwtool` — one-shot SSH read of a device → JSON

```sh
FW_PASSWORD=... fwtool -host 192.168.1.1 -user netscreen interfaces|addresses|policies|services|system|nsmgmt
```

Also crawls the device's `?` command help (`-walk`, `-walk-roots`,
`-walk-depth`, `-walk-max`, `-help-probe`).

## Ports

| port | listener |
|------|----------|
| 8080 | web UI (configurable) |
| 7800 | NSM / CSP (NSP responder) |
| 11122 | NACN phone-home |

## Web UI

- **Firewalls** — load devices, live ping/SSH status, per-device config view,
  and a running-config-vs-last-backup check with diff and re-download.
- **Operations** — preview-then-apply policy edits, cleanup, and
  deterministic policy alignment across devices.
- **Scheduled jobs** — recurring *backup* and *config-check* jobs; per-device
  backups with retention; order-independent, block-aware config diff (running
  vs backup vs flash-saved); upload a diff back to the device.
- **NSM** — paired devices and a live event feed from the handshake/tunnel.

## Data & secrets

`fw_data.db` stores device SSH passwords (needed to reconnect unattended); it
and its `-wal`/`-shm` sidecars are gitignored and never rendered in any page.
`DefaultServerKeyHex` in `internal/nsp/rsa.go` is the vendor's default server
RSA key extracted from the bundled firmware; override it for a real
deployment.

## Layout

```
cmd/            nsm, nsmd, fwtool entry points
internal/nsp    NSP/CSP wire codec, RSA, MTM handshake, tunnel, decoders
internal/nacn   NACN phone-home protocol
internal/screenos  SSH client, device ops, CLI-help crawler
internal/fw     device registry, SQLite, scheduler, monitor, diff, align, find
internal/web    HTTP UI
```
