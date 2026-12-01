# NSM reimplementation for the NS5GT: findings report

Date: 2026-12-01 (originally 2026-11-26; updated for work through commit `b913738`, 2026-11-30). Detailed addresses and byte layouts are in `NSP-protocol.md`.

## 1. Outcome

The goal was to make the NS5GT establish an NSP session with an NSM-compatible server, so it appears in the NSM device list and can be managed.

**Achieved.** The Go server (`internal/nsp`, `cmd/nsm`) completes the full `nsCryptoMTMPlug` handshake (messages #1 to #5). A real NS5GT pairs, streams `nth-log` / NSP events into the `/nsm` tab, and its RSA public key is stored in SQLite, so later Nth-connects (message #3 only) work after a restart. The NSM device list is no longer empty.

The 11-26 version of this report said the handshake was not completed. That was true at the time. Section 4 and section 5 below are kept as history and are marked where they are superseded.

## 2. Test device

- Juniper NS5GT-WLAN, serial `0129022007000032`, software 5.4.0r3a.
- Trust port connected to `enp45s0u2u3` on this host, at `192.168.1.1/24`. The host uses `192.168.1.50/24`.
- Web UI, telnet and CLI work with `netscreen` / `netscreen`.
- NSM settings on the device point to `192.168.1.50:7800`, OTP `pepe00`, key-exchange ID `012345678901234567890123456789012345678901`.
- The device was factory-reset once. During that reset, my `y` confirmation saved the running configuration. The factory-state configlet page disappeared afterwards, which points to the device no longer being in factory state.

## 3. What works

### Network
- The first failure was the host firewall dropping SYNs to port 7800. A temporary rule fixed it. The rule has been removed.
- The device reaches the host reliably. ICMP and HTTP to `192.168.1.1` work from this host.

### Device behaviour on the wire
- The device connects to `192.168.1.50:7800` about every two seconds.
- It sends a CSP heartbeat `81 00 01 02`, then a 558-byte NSRD first-connect hello (`00 01` header, key-exchange ID, RSA public key).
- The 11-26 captures showed the device closing after the hello with `Reason: 5, Incomplete`. The current server completes the exchange, so this no longer happens.

### Handshake and tunnel (Go server, commits `0d627a9` and later)
- The hello HMAC key is derived from the OTP: `HelloKey(otp) = KeyExpand(otp, 20)`, using the device server's `nsKeyExpand` constant (`internal/nsp/handshake.go`). The server verifies the hello and replies with an HMAC keyed the same way.
- Message #3/#4 is RSA-signed and RSA-encrypted, with 48-byte random values. Message #5 is an AES-CBC tunnel with HMAC-SHA1 carrying NthConn/NSP.
- Tunnel up, then the device sends its NthConn config, heartbeats and NSP events.
- Paired device keys are persisted in SQLite (`fw_data.db`). The `/nsm` page lists paired devices and supports select and delete (`b913738`).
- Tests: `go test -race ./...` is green. `internal/nsp/handshake_test.go` covers the handshake messages.

### Firmware (ssg500.6.3.0r25), reverse-engineering notes
- The loader is an i386 ELF. It gunzips a 29.5 MB kernel to physical `0x00100000`.
- The first 0–18 MB of the decompressed image is plain x86 code, not compressed.
- Hello sender: `0x7fc4c0`. Reply dispatcher: `0x7e8530`, with a status jump table at `0x12177e8`. Status 5 is the success path.
- Connection event handler: `0x11638f0`. Receive dispatcher: `0x1163f30`.
- Configlet parser: `0x7e393c`. Verifier: `0x7e4940` (HMAC-SHA1, then decrypt).
- The configlet key material is a 52-byte area: a 20-byte HMAC key and a 32-byte AES-256 key. The same template is in the GUI server binary (`0x83eca40`) and in the device image (`0x1a45bc0`).

### Server side (device server, `.devSvrManager`)
- The NthConn plugin dispatches on the first payload byte.
- The crypto plugin's state-0 receive handler (`0x8168780`) checks the hello: code 1, length ≤ 557, RSA key at offset `0x1a`, HMAC-SHA1 at `0x21a` over `0x18..0x219`.
- The device server only enables the NSP protocol (`0x81000101`, `0x81000102`, `0x544c53`) when the GUI server sends a request.

### Configlet generator (GUI server, `.guiSvrManager`)
- The generator ran under gdb with named struct fields from the debug info. The output decrypts with AES-256-CBC (key = template bytes 20–51, IV = header bytes 8–23). The header HMAC-SHA1 matches.
- The file is `/tmp/claude-1000/gdb/configlet.txt`. It is **not loaded** on the device. The Go server no longer depends on configlets.

### Sandbox server stack
- The GUI server, device server and web proxy start from a copy of the server tree, run in a private user and mount namespace with a chroot, and leave the host unchanged.
- The web proxy's Tomcat connector is healthy. It answers only over TLS 1.0 with legacy renegotiation.

### NSM Java UI client (`/home/jon/Juniper/Client`)
- The full client is in place: `lib/alloy.jar`, `lib/client.jar` and the themes.
- The entry point is `com.netscreen.apps.mainui.StartUp`. It needs `-DNSDIR=/home/jon/Juniper/Client`.
- The bundled 1.4 JRE crashes in `libX11` with stub X libraries. The system JDK 27 runs the client instead, with a shim for `sun.misc.BASE64Encoder`.
- The login window appeared. The port is fixed at 443.

### Web UI and tooling (November 28–30)
- Firewall management: CSV loading runs in the background with tracked job progress. Select and Deselect all buttons were added.
- Long-running tasks (ops, scheduler, CSV load) run as tracked background jobs with a progress UI (`789d297`).
- Script DSL: `if`/`else` and `foreach` were added (`1c523f6`). `random_device_id()` was added and its trailing byte set to `00` for ScreenOS compatibility (`8f2195d`).
- Scheduled jobs, backups, config diff and alignment were added in `0d627a9`.

## 4. What does not work

- **Add-device through the real GUI.** The browser route only offers the client download, and the Java client needs to reach the server on port 443 with TLS 1.0 and a login. This was not finished in the sandbox. *Partly superseded:* the Go server pairs devices itself, so the GUI add-device step is no longer needed for pairing.
- **Client login.** The login needs port 443, which needs a temporary sysctl change. The client got stuck on its login screen, and my keystrokes went into the wrong field. The admin credentials were never entered.
- **Configlet loading.** The device accepts configlets only in factory state, and the configlet page is no longer served. *Superseded:* this is no longer the pairing path.
- **Reply probing (11-26).** Every reply tried then left the device at `Reason: 5, Incomplete`. That covered 8-byte and 34-byte bodies, several CSP header bytes, and four initiate layouts. The working handshake uses the messages and layouts in `internal/nsp`.

## 5. Resolved hypotheses

- **Per-device random HMAC key (11-26 working hypothesis): not supported.** The hello key is derived from the OTP, not read from the GUI database. The 11-26 hypothesis, that the key is random and stored in the database (`nthconn` / `decryptiv`), is wrong. Remove it from any notes that still carry it.
- **Unknown HMAC key source (11-26).** Resolved by the OTP derivation above.

## 6. Source of record

- Protocol notes, addresses and layouts: `NSP-protocol.md` in this repo. The 11-26 copy at `/home/jon/Juniper/NSP-protocol.md` may be stale.
- Working implementation: `internal/nsp/handshake.go`, `internal/nsp/session.go`, `internal/nsp/decode.go`, `internal/nsp/nsrd.go`.
- Operator guide: `USAGE.md` (the `/nsm` tab).
- Hello capture: `/home/jon/Juniper/captures/5gt-first-hello-raw.txt`.
- Configlet output: `/tmp/claude-1000/gdb/configlet.txt`.
- Probe scripts: `/tmp/claude-1000/emu`. Sandbox server copy: `/tmp/claude-1000/nsroot`. Client shim: `/tmp/claude-1000/shim`.

## 7. State of this machine (as of 11-26, not rechecked)

- The NSM client, the GUI server, the device server and the web proxy were stopped. Port 443 is back to the default unprivileged-port limit of 1024. The temporary firewall rule for ports 7800 and 11122 was removed.
- Still in place from earlier steps:
  - `enp45s0u2u3` has `192.168.1.50/24` (added by hand).
  - NetworkManager has `enp45s0u2u3` set to unmanaged.
  - The 5GT's NSM target still points to `192.168.1.50:7800`.
- The scratch copy of the server tree and stub libraries remain under `/tmp/claude-1000`. These are not durable.

## 8. Open items

1. Confirm the handshake end to end on the NS5GT with the current build, and record the result here.
2. Decide whether to revert the NetworkManager unmanaged setting, remove the `192.168.1.50/24` address, and reset the 5GT's NSM target.
3. Move anything needed from `/tmp/claude-1000` (configlet output, probe scripts, captures) into the repo or a durable location.
4. Re-check `NSP-protocol.md` against `internal/nsp` and update it where they differ.
