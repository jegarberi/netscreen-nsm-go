# NSM reimplementation for the NS5GT: findings report

Date: 2026-11-26. Detailed addresses and byte layouts are in `NSP-protocol.md`.

## 1. Outcome

The goal was to make the NS5GT establish an NSP session with an NSM-compatible server, so it appears in the NSM device list and can be managed.

**Not achieved.** The device reaches the server and sends its hello, but it never completes the first-connect handshake. The NSM device list is empty. The add-device step, which would make the server ask the device to enable the protocol, was not reached.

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
- It sends a CSP heartbeat `81 00 01 02`, then a 558-byte NSRD first-connect hello. The hello starts `00 01`, contains the key-exchange ID, and carries an RSA public key.
- The device waits for a reply. After its timeout it closes the connection and retries.
- With a server that answers the heartbeat, the device stays connected for the hello and then closes. The event reason changes from `Application level timeout` to `Reason: 5, Incomplete`.

### Firmware (ssg500.6.3.0r25)
- The loader is an i386 ELF. It gunzips a 29.5 MB kernel to physical `0x00100000`.
- The first 0–18 MB of the decompressed image is plain x86 code, not compressed.
- Hello sender: `0x7fc4c0`. It writes header bytes `0x23 00 05` and appends fields through list helpers.
- Reply dispatcher: `0x7e8530`, with a status jump table at `0x12177e8`. Status 5 is the success path, which sets the state to "first connect complete".
- Connection event handler: `0x11638f0`, with an event entry at `0x11641e0`. The handler is registered for protocol class `0x11` at `0x1162b20`.
- Receive dispatcher: `0x1163f30`. It switches on the first payload byte (types 1, 2, 4, 5).
- Configlet parser: `0x7e393c`. Verifier: `0x7e4940`, which does HMAC-SHA1 over the message, compares the header MAC, then decrypts.
- The device's configlet key material is a 52-byte area: a 20-byte HMAC key and a 32-byte AES-256 key.
- The same 52-byte template is in the GUI server binary (`0x83eca40`) and in the device image (`0x1a45bc0`).

### Emulation
- Under unicorn, running the event handler on a fake connection, only event byte `0x0a` takes a non-error branch in the connection-wait state. This is a candidate for the reply the device accepts. It is not confirmed.

### Server side (device server, `.devSvrManager`)
- The NthConn plugin dispatches on the first payload byte. A type-0 payload (the device hello) is ignored in the states I could reach.
- The crypto plugin's state-0 receive handler (`0x8168780`) checks the hello: code 1, length ≤ 557, the RSA key at offset `0x1a`, and an HMAC-SHA1 at `0x21a` over `0x18..0x219`, keyed with a 20-byte key at session offset `+0x364`.
- The device server only enables the NSP protocol (`0x81000101`, `0x81000102`, `0x544c53`) when the GUI server sends a request. That path is gated by a device record in the GUI database.

### Configlet generator (GUI server, `.guiSvrManager`)
- The generator ran under gdb with named struct fields from the debug info. I called `nsConfigletBase64` on an input with a real serial and produced a configlet.
- The output decrypts with AES-256-CBC (key = template bytes 20–51, IV = header bytes 8–23). The header HMAC-SHA1 (key = template bytes 0–19, over the header with its auth field zeroed plus the body) matches.
- The file is `/tmp/claude-1000/gdb/configlet.txt`, in the banner format `-----BEGIN CONFIGLET-----` / `-----END CONFIGLET-----`. It is **not loaded** on the device.

### Sandbox server stack
- The GUI server, device server and web proxy all start from a copy of the server tree, run in a private user and mount namespace with a chroot, and leave the host unchanged.
- The GUI and device server talk to each other over loopback. Their XML database starts once its init data is copied in.
- The web proxy's Tomcat connector is healthy. It answers only over TLS 1.0 with legacy renegotiation.

### NSM Java UI client (`/home/jon/Juniper/Client`)
- The Client folder had to be copied in by hand. It now holds the full client, with `lib/alloy.jar`, `lib/client.jar` and the themes.
- The entry point is `com.netscreen.apps.mainui.StartUp`. It needs `-DNSDIR=/home/jon/Juniper/Client`.
- The bundled 1.4 JRE in the GUI tree crashes in `libX11` with stub X libraries. The system JDK 27 runs the client instead.
- JDK 27 lacks `sun.misc.BASE64Encoder`. A small shim class works when loaded through `--patch-module jdk.unsupported=…`.
- The login window appeared. It has a Login field, a Password field and a Server field. The port is fixed at 443.

## 4. What does not work

- **The NSP handshake.** Every reply I tried left the device at `Reason: 5, Incomplete`. That covers 8-byte and 34-byte bodies, several CSP header bytes, and four initiate layouts sent first or after the hello.
- **The HMAC key.** The server checks the hello against a key at session `+0x364`. I have not found where that key is set. Tested against the captured hello, with no match: the configlet template, zeros, the OTP, the key-exchange ID, and 95 slices and derivations across 48 spans.
- **Configlet loading.** The device accepts configlets only in factory state, and the configlet page is no longer served.
- **Add-device.** No device record exists in the sandbox GUI database. The browser route only offers the client download, and the Java client needs to reach the server on port 443 with TLS 1.0 and a login.
- **Client login.** The login needs port 443, which needed a temporary sysctl change. The client was stuck on its login screen, which was off-screen, and my keystrokes went into the wrong field. The admin credentials you provided were never entered.

## 5. Working hypothesis

The per-device HMAC key is random. It is generated by the GUI (`nsConfigletGenRandKeys`) and stored in the database (category `nthconn`, field `decryptiv`, per device). The device server reads it through its database plugin. My configlet used the fixed template key instead, because the random-key step was not run. This is unverified. Testing it needs the GUI database to hold a device record, which in turn needs the add-device wizard or the database write route.

## 6. Source of record

- Protocol notes, addresses and layouts: `/home/jon/Juniper/NSP-protocol.md`.
- Hello capture: `/home/jon/Juniper/captures/5gt-first-hello-raw.txt`.
- Configlet output: `/tmp/claude-1000/gdb/configlet.txt`.
- Probe scripts: `/tmp/claude-1000/emu` (reply_probe*.py, init_probe*.py, event_probe.py).
- Sandbox copy of the server: `/tmp/claude-1000/nsroot`. Namespace launch scripts: `/tmp/claude-1000/jail_*.sh`.
- Client shim: `/tmp/claude-1000/shim`. Stub X libraries: `/tmp/claude-1000/xpstub`.

## 7. State of this machine

Stopped: the NSM client, the GUI server, the device server, and the web proxy. No sandbox listeners remain. Port 443 is back to the default unprivileged-port limit of 1024. The temporary firewall rule for ports 7800 and 11122 has been removed.

Still in place, from earlier steps:
- `enp45s0u2u3` has `192.168.1.50/24` (added by hand).
- NetworkManager has `enp45s0u2u3` set to unmanaged (set when stopping the host DHCP client).
- The 5GT's NSM target still points to `192.168.1.50:7800`, and its running configuration was saved during the reset.
- The Client folder now holds the NSM client files, copied by hand.
- The scratch copy of the server tree, the Python venvs and the stub libraries remain under `/tmp/claude-1000`.

## 8. Open items

1. The NSP reply and the HMAC key source. Needs either a real NSM server capture, or running the full GUI database with a device record.
2. The add-device path. Needs the GUI client over port 443, or a database write of a device record.
3. Decide whether to revert the NetworkManager unmanaged setting, remove the `192.168.1.50/24` address, and reset the 5GT's NSM target.
