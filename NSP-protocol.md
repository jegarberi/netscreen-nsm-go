# NSP — NetScreen/ScreenOS ↔ NSM management protocol

Reconstructed from ScreenOS SSG500 firmware (`ssg500.6.3.0r25`, cross-checked
5.4–6.3). This is the protocol an NSM-compatible server must speak to manage
these firewalls. Sourced from firmware strings/symbols, plus the NSM server's
own `nslib.jar` bytecode for the wire format and OID numbers (§4a, confirmed).
Remaining unknowns are in §5 and need a live capture (`debug nsmgmt nsp-decode`
on a device, or a pcap off the server socket).

Device-side process names: `NSRD` (NetScreen Resident Daemon, does first-connect
bootstrap), `SME` (the long-lived agent task), `IMSAGENT` (the connection).

---

## 1. Roles & transport

- **Device = client.** It dials out ("phone home"); the server never needs
  inbound reachability to the device. This is the whole point of NSM vs. SSH.
- **Transport = TLS over TCP.** Device config: `set nsm server primary <host> [port <u>]`.
  Firmware: `phonehomesslcfg`, `ssl send/recv packet`, `Sending to ssl_cfg`.
- **Server auth:** device optionally validates the server cert by subject and/or
  CA (`set global-pro policy-manager … cert-subj <s>`, `ca-hash <h>`, `ca-idx <i>`).
  Leave these unset on the device for a permissive bootstrap during development.
- **FIPS:** if FIPS mode is on, `src-interface` must be a 256-bit-AES VPN tunnel
  interface — otherwise the agent stays disabled.

## 2. Connection lifecycle

```
                 device (NSRD/SME)                         NSM server
  boot / configlet ──────────────────────────────────────────────────
  (1) NACN  ── UDP/TCP notify: serial#, domain, IP, cert hash ───────▶   (enroll)
  (2) TCP connect + TLS handshake  ──────────────────────────────────▶
  (3) NSP_PROTOCOL_CONNECTION_VERSION  ◀───────── negotiate ─────────▶
  (4) NSP_NSRD_1ST_CONN_HELLO (V2/V3/V4)  ──────── OTP + key-exch ───▶   first ever conn
      └ exchanges RSA public keys; server stores device pubkey        │
      NSP_PROTOCOL_ENCRYPTION_TYPE / _ENCRYPTION_KEY  ◀──────────────▶
      NSP_PROTOCOL_HANDSHAKE_COMPLETE  ◀────────────────────────────▶
  (4') NSP_NSRD_NTH_CONN_HELLO ── every later reconnect (uses stored key, no OTP)
  (5) steady state:
      device ─ NSP_DEVINFO_* / NSP_*_STATS / logs / alarms ─────────▶  (monitoring)
      server ─ NSP_DEVICE_DIRECTIVE_* (config push, bulkcli, reboot) ▶  (management)
      both   ─ NSP_PROTOCOL_KEEP_ALIVE ◀──────────────────────────▶   (heartbeat)
```

Firmware evidence for the ladder:
`NSP_PROTOCOL_CONNECTION_INIT`, `…_INIT_NTHCONN`, `…_CONNECTION_VERSION`,
`…_ENCRYPTION_TYPE`, `…_ENCRYPTION_KEY`, `…_HANDSHAKE_COMPLETE`, `…_KEEP_ALIVE`,
`…_CMD_SHUTDOWN`, `…_CMD_ADMIN_TOOL[_COMPRESSED]`.
Hello: `NSP_NSRD_1ST_CONN_HELLO`, `…_V3`, `…_V4`, `NSP_NSRD_NTH_CONN_HELLO`.
`"No RSA public key in PKI, probably 1st conn"` confirms 1st-vs-Nth branch on
stored key presence. Versions: V2 = IPv4 legacy, V4 = IPv4 current, V2/V4 IPv6.

### First-connect credentials (device side)
```
set nsm init id  <key-exchange-id>      # pre-shared id agreed with NSM
set nsm init otp <one-time-password>    # single-use, consumed at 1st conn
set nsm init installer name <n> password <p>
```
After a successful first conn, RSA keypairs are exchanged and persisted; reconnects
use `NTH_CONN` with the stored key. `delete nsm private/public keys` forces a new 1st conn.

### Live capture 2026-11-26 (SSG5GT-WLAN, factory reset, NSM primary 192.168.1.50:7800)
- Device connects TCP to 7800 and sends a **plaintext** first message, NOT a TLS ClientHello
  (TLS server got `WRONG_VERSION_NUMBER`). So the first connect is not TLS-wrapped on this build.
- Message layout seen (hex in captures/5gt-first-hello-raw.txt):
  `00000004 81000102` (4-byte wrapper, then 4 bytes) + `0000022e` (u32 = 558) + body starting
  `0001` then the key-exchange ID `012345678901...` (matches `get nsmgmt` key exchange ID).
  Looks like NSP_NSRD_1ST_CONN_HELLO with the RSA public key following. Not yet decoded.
- Device logs `NSM: Cannot connect to NSM server ... Reason: 2` when TCP is blocked, and
  `Application level timeout` when the server does not answer. The server reply is unknown.
- Retry interval about 2 s while the server is unreachable.

## 3. Message model: OID = (group, index)

Every NSP message is addressed by an **OID = (group, index)**. Firmware:
`"NSP API not registered.  OID: group %d, index %d"`,
`"Received NSP message ID %d (%s, %d, %d)"`,
`"NSP message received (length = %u)"`.

Groups (`NSP_GROUP_*`), each holding indexed items (`NSP_<item>`):

| Group | Purpose | Example items |
|---|---|---|
| `NSP_GROUP_NSP_PROTOCOL` | connection control | CONNECTION_VERSION, ENCRYPTION_KEY/TYPE, HANDSHAKE_COMPLETE, KEEP_ALIVE, CMD_SHUTDOWN, CMD_ADMIN_TOOL[_COMPRESSED] |
| `NSP_GROUP_NSRD` | first/nth connect | 1ST_CONN_HELLO[_V3/_V4], NTH_CONN_HELLO |
| `NSP_GROUP_DEVINFO` | device inventory | SERIAL_NUMBER, VERSION, DEVICE_TYPE, MAC/IP_ADDRESS, UPTIME, RESOURCE_UTILIZATION, INTERFACE_STATE[_VSYS], SUB_INTERFACES[_EXT], VIRTUAL_SYSTEMS, VLAN_IDS, VIRTUAL_IF_TO_PHY[_EXT], GET_SYSTEM |
| `NSP_GROUP_DEVICE_DIRECTIVE` | **server→device actions** | CLI, BULKCLI[_INSTRUCTION/_STATUS], POLICYUPDATE, CERTIFICATE, CRL, FIRMWAREUPDATE[2], IDPDETECTOR, SIGPACK, ENTITLEMENT, REBOOT, NSMGMT_DIRTY |
| `NSP_GROUP_DEVICE_MANAGE` | add/stop/list device | NSP_ADD_DEVICE, NSP_STOP_DEVICE, NSP_DEVICE_LIST |
| `NSP_GROUP_COMMAND` | pull tables / push events | DEVINFO_*_RELOAD, POLICY_TABLE, PROTDIST_TABLE, INTERFACE_*_STATS, SAVE_CONFIGURATION, SME_ADDRESS, SME_MANAGEMENT, PUSH_{TRAFFIC,ATTACK,MISC}_ALARM, PUSH_{CONFIG,INFO,SELF,TRAFFIC}_LOG |
| `NSP_GROUP_CONFIG` | config object classes | ADDRESS, ADMIN, AUTH, BGP, OSPF, ROUTE[_MAP], POLICY, SERVICE, INTERFACE, ZONE, VPN, NSRP, DIP/MIP/VIP, DHCP_*, DNS[_REP], IDS, PKI, SNMP, SSH, SSL, SYSLOG, URL, USER, VSYS, SCHEDULE, SHAPER, PPP[OE], CMS, CLS, CLOCK, CONSOLE, HOSTNAME, FIREWALL, SESSION, SOFTKEY, ERASE, OTHERS |
| `NSP_GROUP_POLICY_TABLE` | policy dumps | GET_ALL_ENTRIES, ALL_ENTRIES_LONG, EXT_GET_ALL[_LONG], GET_NAME, GET_SUMMARY |
| `NSP_GROUP_PROT_DIST_TABLE` | protocol-distribution | GET_ALL_ENTRIES, ALL_ENTRIES_LONG, ALL_NAMES, GET_SUMMARY |
| `NSP_GROUP_INTERFACE_STATS` | per-if counters | STATS_GET_ALL[_EXT][_VSYS], *_LONG, SUMMARY, ATTACK_STATS_*, IDS_STATS_*, VIRTUAL_STATS_* |
| `NSP_GROUP_SESSION` | flow sessions | ACTIVE, ACTIVE_CNT, ACTIVE_DATA[_LONG] |
| `NSP_GROUP_NSRP` | HA/clustering | ENABLED, GENERAL_CONFIG[_EXT], CLUSTER_CONFIG[_EXT], VSD_GROUP_CONFIG, RTO_GROUP_CONFIG, VSD/RTO_COUNTERS, PKT_FWD_COUNTERS[_LONG], IPTRACK_STATUS, RTMS_QUERY[_DONE] |
| `NSP_GROUP_*` VPN | VPN config/monitor | VPN_TBL_CONFIG, _MONITOR[_LONG], _SESSIONS[_LONG], DIALUP_GROUP_CONFIG, REMOTE_USER_CONFIG, DN_AND_SA_ID[_ONE], RTMS_QUERY[_DONE] |
| `NSP_GROUP_{AUTH_TABLE,ADMIN_TABLE,ACTIVE_VPN,AUTHENTICATE}` | auth/admin/active tables | AUTH_USER_ID_PASSWD[_LIST], AUTH_USER_PRIVILAGES, ADMIN_TABLE_ALL, ACTIVE_VPN_ALL |
| `NSP_GROUP_{ALARM_TRAFFIC,ALARM_ATTACK,ALARM_MISC}` | alarms | ALARM_TRAFFIC[_EXT], ALARM_ATTACK_* (SYN/LAND/PING_DEATH/…), ALARM_MISC_* (NSRP_*, VPN_*, CPU/MEM/HW, …) |
| `NSP_GROUP_{INFO_LOG,CONFIG_LOG,SELF_LOG,TRAFFIC_LOG,STANDARD_LOG,NORMALIZED_LOG,IDP_NON_LOG}` | log streams | INFO_* , TRAFFIC_POLICY_LOG[_EXT], TRAFFIC_SELF_LOG, STANDARD_LOG[_LIST], NORMALIZED_LOG[_CNT/_RT], QUERY_LIST[_DONE], ABORT_QUERY/_DONE |
| `NSP_GROUP_CERTIFICATE` | PKI push | CERTIFICATE_FILENAME, TFTP_ADDR, LOAD_IMAGE, GEN_CERT_{AUTO,MANUAL}_ENROLL |
| `NSP_GROUP_FIRMWARE` / `SOFTWARE_KEYS` | image/license | FIRMWARE_FILENAME/VERSION/TFTP_ADDR/LOAD_IMAGE, SOFTWARE_KEY_LOAD_IMAGE |
| `NSP_GROUP_NOTIFICATION` | server-side events | DEV_{ADD,DELETE,UP,DOWN,ACCEPT,REJECT,UPDATE}, DC_*, RMA, GS_CLUSTER_* |
| `NSP_GROUP_MCGUID` | NSM DB objects (server-internal) | DB_DEV_INFO, DB_IF_INFO, DB_VSYS_INFO, DB_GLOBAL_PROPERTIES, DB_DC_*, polling intervals |
| `NSP_GROUP_SETLIST` / `GLOBAL_PRO_*` | legacy Global-PRO | SETLIST_GENERAL, GLOBAL_PRO_{DCMC,DCFM,DCGM,DCRM} |

Request/response verbs (firmware: `GetReq`, `GetRes`, `SetReq`;
`NspCreateSetRequest`, `NspCreateResponse`, `SEND NspCreateSetRequest(seq %d,
len %d, done %d)`): messages carry a **sequence number** and a **`done` flag**
for multi-fragment transfers (large tables / configlets stream across frames).

## 4. The management operations you must implement

1. **Enrollment (NACN).** Accept the device's address-change notification
   (serial#, policy-domain, IP, cert hash), match it to a configured device, and
   be ready for its TLS connect. Device side: `set global-pro policy-manager
   primary host <h> password <pw> policy-domain <d> port <p> nacn enable`.
2. **First-connect handshake.** Validate `init id` + consume `init otp`, exchange
   RSA public keys, store the device key for `NTH_CONN`.
3. **Config push = configlets.** Config is delivered as **encrypted configlets**
   (`Configlet decryption failed/authentication failed`), applied by NSRD, with
   **reboot-on-fail rollback** (`reboot-timeout`, `reboot-wait`,
   `BulkCLI failed. rebooting...`). Safest/laziest push path for v1 of your server
   is **BulkCLI** (next item) — plaintext CLI, no configlet crypto needed.
4. **BulkCLI.** `NSP_DEVICE_DIRECTIVE_BULKCLI*`: stream raw CLI lines to the
   device, receive per-command output + status, states: In-progress / Error
   {Sent,Disconnect,Timeout} / Success Disconnect / Stopped. This is effectively
   "SSH over the NSP channel" and is the pragmatic way to configure a device from
   your server without reversing configlet encryption.
5. **Monitoring pull.** Issue `GetReq` on `NSP_GROUP_{DEVINFO,POLICY_TABLE,
   INTERFACE_STATS,SESSION,NSRP,…}`; device streams `GetRes` (seq + done).
6. **Async push.** Device sends alarms/logs/stats per `set nsm report …` toggles.
7. **Heartbeat.** Honor `NSP_PROTOCOL_KEEP_ALIVE` on the device's `hb-interval`;
   missing `hb-threshold` beats marks it disconnected.

## 4a. Wire format — CONFIRMED from the server's bytecode

Source: `Server/usr/netscreen/DevSvr/lib/classes/nslib.jar`, package `com.netscreen.nsp`
(the NSM device server's own NSP codec). Disassembled with a small class-file
dumper (`scratchpad/tools/jp.py`; no javap on this box). Codec: `nsp_wire.py`
(`python3 nsp_wire.py` runs the self-test). OID numbers: `nsp_oids.py` (188 entries).

Everything is big-endian. Header and PDU header total 30 bytes, then varbinds:

```
[0]      01                      marker
[1..4]   u32 total length        includes the trailing 00000000 terminator
[5..7]   02 01 <proto>           proto = 2 (NSP)
[8..10]  02 01 <version>         NspGetVersion; server echoes the device's value (learned from its first message)
[11..13] 02 01 <encryption>      0 = none
[14..16] 02 01 00                reserved (NO_RESERVE_TYPE)
[17]     <pdu>                   112=GET_REQ  113=GET_RES  114=SET_REQ
[18..23] 02 04 <u32 request-id>  counter on requests (skips 0 on wrap)
[24..26] 02 01 <error-status>    NSP_NO_ERROR=0 ... NSP_GENERIC_ERROR=6
[27..29] 02 01 <error-index>
[30..]   varbinds: u32 OID, then optional value:
           02 <len8> <bytes>     INTEGER-style TLV (1-byte length)
           03 <len32> <bytes>    octet-string TLV (4-byte length)
           (no tag)              OID only; a bare GET is OID + 00000000 terminator
end      u32 0                   OID 0 terminates the varbind list
```

A bare GET for `OID_DEV_INFO` (group 5, index 1) is 38 bytes:
`01 00 00 00 26 02 01 02 02 01 05 02 01 00 02 01 00 70 02 04 00 00 00 01 02 01 00 02 01 00 01 00 00 05 00 00 00 00`

**OID packing** (`NSPoid.getNSPoid`): `index<<24 | ifnum<<16 | group`, where
`group` is the NSP_GROUP_* number and `index` is the item. The group numbers match
the firmware's NSP_GROUP_* symbols (`NSPConstants`: DEVINFO=5, POLICY_TABLE=10,
NSP_PROTOCOL=22, DEVICE_DIRECTIVE=33, NOTIFICATION=34, …), which is good evidence
the server's (group, index) table is the on-wire one. Note `NSPoidConstants` holds
server-side names (`OID_DEV_INFO`, `OID_DEVICE_DIRECTIVE_CLI`, …), not the device's
own names. The item indexes still need confirming against a live device.

Parser behaviour (`ParseNspPdu`) worth knowing: a tag other than 02/03 means "no
value" and the position is not advanced, so a zero OID ends the list cleanly.

Earlier draft framing (`u32 length | msg_id | group | index | seq | done`, little-endian,
in `nsp_handshake.py` / `nsm_server.py`) is **wrong** and should be replaced by `nsp_wire.py`.

## 4b. Confirmed since §4a

- **Protocol group 22 item indexes** (NSPConstants `NSP_PROTOCOL_*`): CMD_SHUTDOWN 1,
  KEEP_ALIVE 2, ENCRYPTION_TYPE 3, ENCRYPTION_KEY 4, CONNECTION_INIT 5,
  HANDSHAKE_COMPLETE 6, CONNECTION_VERSION 7, CMD_ADMIN_TOOL 8, CMD_ADMIN_TOOL_COMPRESSED 9.
  `nsp_handshake.py` maps these to wire OIDs.
- **Response rows** (NSPProtocol.NspGetResponseBuffer / AddScalarListItems): each
  response message is the header (type 113, same request id), the OID as an octet
  string (`03 <u32 length>`), then the rows. The length is the byte count of the rows,
  so the row count is implicit: rows are read by their column types until it runs out.
  (The EOM is written as the last 4 bytes of this value and the length is adjusted to
  include it, per NspSendResponseBufferWithEom. Medium confidence, not seen on the wire.)
  A large response is split across messages. The last one is sent with NSP_EOM
  (0xFF77FF77, written as a u32). Whether that replaces the 00000000 terminator is not
  confirmed: the parser would read 0xFF77FF77 as an OID.
- **Row values** (AddScalarListItems): columns concatenated, no per-value tag.
  0 BYTE (1), 1 SHORT (2, BE), 2 INT (4, BE), 3 LONG (8, BE), 4 STRING (u32 BE length +
  bytes), 5 BYTE_ARRAY (u32 length + bytes), 6 DATETIME (4-byte int), 7 DEVSN (8-byte long).
  DATETIME is sent as unix_ts - 852076800 (1997-01-01) when `convertTimestamp` is set.
  `SmeApiDc` sets it to true after device authentication. DEVSN's string form
  (`convertDevSerialNum`) is never set in the shipped jars. `nsp_wire.encode_value`.
- **Protocol item layouts** (from `nsp_api.py`, NSPApiDict), group 22:
  - CONNECTION_VERSION (7): GET with no args. Reply columns: STRING, INT, INT.
  - CONNECTION_INIT (5): request columns DEVSN, INT, INT, INT, INT. Reply: INT.
    DEVSN is an 8-byte long, so the device serial is not a C string. This suggests the
    hello's serial field is binary. The NSRD hello itself is still unmapped.
  - CMD_ADMIN_TOOL (8): request STRING, reply STRING. CMD_ADMIN_TOOL_COMPRESSED (9):
    request STRING + INT, reply BYTES.
  - CONNECTION_INIT_NTHCONN has no index in the server's group-22 name table
    (indexes 0–9 are fixed). It's probably a body variant of CONNECTION_INIT, unverified.
- **Per-OID column types**: `nsp_api.py` (399 entries from NSPApiDict.<clinit>): each
  OID's request argument types and response column types.

## 5. Still UNCONFIRMED — pin these from a live capture

- Whether the body format differs by version (NSP_VERSION_* 3/4/5 suggest it may).
- Device's reply to a server SET. The codec now sends server-initiated protocol
  items (shutdown, encryption, handshake) as SET_REQ (114), from the server's
  `NSPUtil.sendNspSetMsg` call sites. The device's own PDU choice is still unseen.
- NSRD hello body layout (`NSP_NSRD_*` have no index in the server codec, so they're
  device-only). The handshake's `_h_version` still sends a guessed 4-byte
  little-endian body where the layout above (STRING, INT, INT) applies.

## 6. NACN phone-home (device registration), TCP 11122

Source: `backend.jar` package `com.netscreen.nacn` (`PhoneHomeManager`,
`PhoneHomeManagerThread`, `BasicTLVProtocol`, `PhoneHomeProtocol`, `NacnManager`).
Codec: `nacn.py`. All integers are big-endian.

- Header (8 bytes): `01 01 00 00` then u32 body length.
- Request body: `u32 1` (version), `u32` (body length, inferred), then three TLVs:
  `0x7001` password, `0x7002` device serial, `0x7003` policy domain.
  TLV = `u32 type | u32 length | value`.
- Reply: header, then TLV `0x0002` containing TLV `0x8004` (u32 status) and
  TLV `0x7005` (message string).
- Status (NacnManager): 1 `NS_NACN_SUCCESS`, 2 `NS_NACN_UPDATE_SUCCESS`,
  3 `NS_NACN_AUTH_FAILURE`, 4 `NS_NACN_DEVICE_NOT_FOUND`, 6 `NS_NACN_BAD_IP_ADDRESS`,
  -1 general error.
- Server behaviour in `nacn.py`: auto-accept, ignores the password, status 1 for a new
  serial and 2 for one seen before.

Unverified: the body[4:8] meaning, the device's reaction to the reply, and the real
server's behaviour when the device uses an unknown domain. The device hasn't been seen
connecting.

## 7. OID catalogue and config coverage

`nsp_oid_catalog.txt` lists all 399 OID keys the server knows, from `nsp_api.py`.
Names come from two places:
- 188 server labels (`OID_*`, `nslib.jar` NSPoidConstants).
- 15 firmware-style names (`NSP_*`), from NSPMessagePrint's static group tables,
  emulated with `scratchpad/tools/names.py`.
- 196 remain unnamed. They are log, alarm, session and IDP streams: group 7 config-change
  log records, 16/17 alarms, 8 info log, 28 session, 40/41 IDP.

Config object classes (46 `NSP_CONFIG_*` symbols in firmware: address, service,
policy, zone, route, and so on) are not in any group the server speaks. Group 32
(SETLIST) and group 4 (COMMAND) have no config objects in the catalogue. So the
only OID route to policies is group 10 (`OID_POLICY_EXT_GET_ALL`). Addresses,
objects and full configuration need the CLI directive (`web.py`).

### CSP framing (from nslib.jar, `com/netscreen/nsp/csp/CSPHeader`, `NSPReceiverThread`)
- Stream framing on the socket: `u32 BE length` → CSP header → `u32 BE length` → NSP message.
  `NSPReceiverThread` reads an int, then `CSPHeader.parseCSPHeader`, then the NSP payload.
- CSP opcodes (top byte of the header word): NOOP 0x00, HB 0x01, HB_RESP 0x02,
  INITIATE 0x03, INITIATE_RESP 0x04, FLOW 0x05, DATA 0x06, DISC 0x07, DIAG 0x08, TUNNEL 0x09.
  Short header = 4 bytes, long header = 12 bytes (adds src/dst session ids). Init service name `NSP_SERVICE`.
- The device's first wire bytes `81 00 01 02` decode as a CSP control packet with flag bit 0x80
  set, so the low 7 bits are opcode 0x01 (HB). Not yet confirmed against parseCSPHeader bytecode.
- The server must answer HB with HB_RESP, and the device's INITIATE with INITIATE_RESP.
  Not implemented: the server is still TLS-only.

### Hello reply: not in the NSM server tree (checked 2026-11-26)
- No NSRD_* hello handler in any `Server/` jar (backend.jar, nslib.jar, jsafe.jar) or native binary.
  Only NSRDValidator (setlist) and NSP steady-state items (ENCRYPTION_KEY, HANDSHAKE_COMPLETE) exist.
- So the server reply to the NSRD 1st-conn hello must come from device-side behaviour: the NSRD
  binary in the firmware zips (ssg500.6.3.0r25.zip, gzip payload at offset 26151) is the next source.

### Firmware status (2026-11-26)
- ssg500.6.3.0r25 zip → single member; gzip at offset 26151 decompresses to 19.7 MB that starts with
  raw MIPS big-endian code (`eb 02 89 f6 b8 00 50 d2`). NSRD strings are in it (NSP_NSRD_1ST_CONN_HELLO,
  NSRD_FIRST_CONN_COMPLETE, "Send NSP_NSRD_1ST_CONN_HELLO message... (ver = %d)").
- No ELF (MIPS BE header `7f 45 4c 46 01 02 01`) and no squashfs/cramfs/cpio found. JFFS2-style magic
  hits are noise: a naive scanner found no valid node chain in either byte order.
- Next: identify the ScreenOS container format (or the loader that unpacks it), then disassemble
  the NSRD code with `objdump -b binary -m mips -EB`.

### Firmware analysis, update (2026-11-26)
- The SSG500 is an x86 appliance. The first bytes of the decompressed blob are x86 boot code
  (`lgdt`, `mov cr0`), not MIPS. The earlier MIPS assumption was wrong.
- Entropy by 1 MB block: about 6.3–6.5 from 0 to 18 MB (compressed or packed), 7.8 at 18 MB,
  then 4–5.7 from 22 MB (strings and tables). The NSRD strings sit in the low-entropy part.
- No LZMA stream decodes at the 232 `5d 00 00` candidates, no xz/bzip2/lz4/zstd headers,
  and no ELF. The compression scheme for the code region is still unidentified.
- Absolute-address search (push/mov imm32 into the string table) gave no base with real
  support. Repeated hits on one string at many scattered addresses are false positives.

### Firmware analysis, update 2 (2026-11-26)
- The decompressed blob is 29,507,640 bytes (not 19.6 MB). The 0–18 MB region disassembles as valid
  x86 (0 invalid instructions in samples), so it is plain code, not compressed. The earlier
  "compressed" reading was wrong.
- NSRD strings are at file offsets ~0x165f21c–0x1794684. The code's immediates reference them with a
  different mapping than file offset (the "Send NSP_NSRD_1ST_CONN_HELLO" format string at 0x1794684
  is referenced by immediate 0x00136684, which implies a delta of 0x1660000). The 0xfe9a2000 base has
  233 exact hits, but those hits do not line up with instruction starts in the windows checked.
- Not solved: the function that sends NSP_NSRD_1ST_CONN_HELLO and reads the reply. Needs the image's
  real load map (ScreenOS kernel section table) to resolve the references.

### Firmware load map (resolved 2026-11-26)
- Raw image: loader ELF (i386, 32-bit) at raw offset 0x20. Sections: .text 0x04000000 (18 KB),
  .data 0x04005000 (11 MB, holds the gzip payload at 0x04005607). Symbols are present:
  `gunzip` 0x040046d3, `inflate` 0x04000290, `setup` 0x04004871.
- `setup` calls gunzip(dst=0x00100000, dstlen=0x02000000, src=__image_begin 0x04005607,
  srclen=0x4b1680b-0x4005607). So the decompressed 29.5 MB payload (payload.bin) is the kernel,
  linked at physical 0x00100000: payload file offset X is at VA 0x00100000 + X.
- Payload entry (0x100000) is real-mode-to-protected-mode boot code, then calls 0xd145f0 (main).
- NSRD strings referenced with absolute addresses (exact 4-byte hits at base 0x100000):
  `%s: Send NSP_NSRD_1ST_CONN_HELLO message...` (format at 0x1894684 VA), configlet parser strings
  around 0x6e3xxx–0x6e4xxx, `NSRD err msg`, `NSRD: Input installer name`.
- Hello sender: function at VA 0x7fc4c0 (payload 0x6fc4c0). Writes header bytes 0x23, 0x00, 0x05
  (movw $0x23, movb $0, movb $5) into the output buffer, then appends fields via helpers at
  0x1146690, 0x1146980, 0x7fc2f0, 0xe6d7a0. Returns 0 (ok) or -1 (error). Its debug path loads the
  "Send NSP_NSRD_1ST_CONN_HELLO" string.
- Caller: function at VA 0x7fcc70 is a state dispatcher that calls the sender with the 1st-conn
  or NTH-conn variant (its arguments `0x16f1835`, `0x16f1841` are the hello format/ids).
- Reply handling and the hello field layout are NOT yet decoded (next: the receive path after
  the hello, and the helper at 0x1146980).

### NSRD reply dispatcher (resolved 2026-11-26)
- Function at VA 0x7e8530 handles the NSRD first-connect reply. Its argument is a status code.
  Jump table at VA 0x12177e8, indexed by status+4 (valid -4..+5):
  -4 → 0x7e86ca, -3 → 0x7e86c3, -2 → 0x7e86a3, -1 → 0x7e8650,
  0..3 → 0x7e8554 (error: logs with code -36 via 0x7e4620), 4 → 0x7e8626 (no-op return),
  5 → 0x7e859d (success path: sets state 0x1eb3ea8=4, then the "FirstConn is complete" message).
- Not yet done: which NSP message/field the device parses into this status (the caller of
  0x7e8530 on the receive path), and the exact success reply format (status 5 would need to be sent).

### Connection event handler (2026-11-26)
- Callers of the NSRD dispatcher 0x7e8530: 0x806814 (sends status 5 locally, after 0x8067a0 setup),
  0x115d59e, 0x115d79e, 0x11639ed (status -4), 0x1163ae4 (status -1).
- Event handler at VA 0x11638f0: args (conn, event_byte). Conn state at conn+4:
  state 2 → if event == 0x0a go to 0x1163add (sends status -1), else status -4 path;
  state 3 → 0x11639f7; other → reset to state 4 via 0x1161480/0x1163110.
- Status -1 path (0x7e8650) only logs with code -34 unless the conn flag bit 0x4 is set. So
  "-1" reads as an error, which conflicts with treating event 0x0a as success. Unresolved.
- No direct callers of 0x11638f0: it is reached through a function pointer / state table.
- Next: find that table, and the NSP message type byte that maps to event 0x0a on the wire.
- Tail jumps into the event handler 0x11638f0 come from 0x1163b88 and 0x116423a. The second is
  the event entry 0x11641e0 (args: conn, event byte): it clears conn+0x18, calls 0x806860, then jumps.
- No stored 32-bit pointers to 0x11638f0, 0x11641e0 or 0x7e8530 exist in the image, and the only direct
  calls to the entry are none. Callers are therefore indirect (computed call or table offset).
- Next: find where the entry is invoked indirectly, probably from the NSP receive loop that maps the
  wire message type to an event byte.

### Emulation probe (unicorn 2.1.4, scratch venv /tmp/claude-1000/emu, script event_probe.py)
- Loaded kernel at 0x100000, ran event handler 0x11638f0 on a fake conn. Scheduler loop needed one
  pending slot (conn+0x4c flag 0x02); a stub returning the conn for 0x7e45e0 was added.
- State 2: event 0x0a → NSRD dispatch status -1 (the only non-error event). Events 0x00–0x09 and
  0x0b–0x0f → status -4 (error). Every path ends in state 4 (the reset at 0x1163972).
- State 3: no dispatch, ends in state 4.
- Interpretation (not yet confirmed): event 0x0a is the reply the device accepts in state 2. Whether
  the device maps a wire message type to 0x0a, and what the success status looks like, is still open.

### Receive path (2026-11-26)
- Protocol class 0x11 is registered at VA 0x1162b20 via 0x1160a90 with callbacks: recv 0x1163f30,
  0x1164140, event 0x11641e0, close 0x11642c0.
- Receive handler 0x1163f30 switches on the signed first byte of the payload: 1, 2, 4, 5 (others: log).
  Type 1 reads a big-endian u32 at payload+4 (0x1162110) and branches on 1 / 2 / other.
- Type 2 path (0x1163fd8) calls 0x1161470 and then 0x1163bc0, which reaches the event handler.
- Live probes against the 5GT (reply_probe*.py in /tmp/claude-1000/emu):
  * 8-byte bodies [type,0,0,0,BE32 code] with CSP header 0x04/0x06/0x84/0x86 → event reason
    changed from "Application level timeout" to "Reason: 5, Incomplete". No reply from device.
  * Complete 34-byte NSP messages (nsp_wire.build, PDU 112/113/114) → still "Reason: 5, Incomplete".
- Not resolved: what the device needs to see before it treats the exchange as complete. The device
  may expect a server-initiated CSP INITIATE_RESP or version exchange first.

### Configlet load (web wizard), checked 2026-11-26
- Wizard page: nsrdwz_cfg_load.html (other wizard pages: nsrdwz_index/installer/isp/msg/password/wan.html).
- Web login works with the given credentials: POST /index.html with time, un=base64(user), pw=base64(pass);
  the device redirects to nswebui.html?hashed_sid=...
- Firmware rules for a configlet: "Configlet file loading is only allowed in factory" (factory state only);
  must be AES-encrypted with HMAC-SHA1 authentication, a version the parser supports, a user or default
  password, and an optional serial-number restriction (`exec startup configlet-match serial-number`);
  it may carry an installer ID and OTP for the NSM phone-home.
- The NSM server's own configlet generator is in backend.jar (`transformation/genconfig`, "Extracting NSRD
  Info"). That is the likely way to produce a valid configlet. Not checked yet.

### Configlet generator (2026-11-26)
- The generator is in the GUI server binary Server/usr/netscreen/GuiSvr/bin/.guiSvrManager
  (i386 ELF, not stripped, symbols present). Java side (backend.jar, apps/nsrd/ConfigletGeneration)
  only packages a request and sends it to the server.
- Server functions: nsConfigletBase64 (0x80e03b0): buildCmds (0x80df600) → cmdListToBlock (0x80e0200) →
  nsAesEncryptWrapper (0x82bf8a0) → nsHmacSha1Hash (0x82c7a00) → soBase64Encode (0x8291560).
  Key expansion: nsKeyExpand (0x82bfc10). Random keys: nsConfigletGenRandKeys (0x80e0350).
  Decode side: nsConfigletDecoded (0x80e0de0).
- Banners (literals): "-----BEGIN CONFIGLET-----" and "-----END CONFIGLET-----", with a base64
  body between them. Matches the firmware's "unrecognized beginning/ending banner" checks.
- Not yet decoded: the exact order of the base64 body (version, cipher, auth, key length, serial
  restriction, IV, encrypted commands, HMAC), and the key derivation from the configlet password.

### Configlet layout (from nsConfigletBase64, 2026-11-26)
- Header is 0x2c (44) bytes, copied from the caller's struct: [0] flag (1 = alternate path),
  [1] flag, [4..5] key bits (hton16 0x100 = AES-256), [6..7] total length (hton16 = body + 44),
  [8..23] 16-byte IV, [24..43] HMAC-SHA1 over the whole buffer.
- Body: buildCmds → cmdListToBlock, AES-CBC encrypted (nsAesEncryptWrapper mode 2), blocks = len/16.
- Base64 of (header + body), wrapped as "-----BEGIN CONFIGLET-----" … "-----END CONFIGLET-----".
- HMAC key: 52-byte copy of global 0x83eca40 (.data). That value looks like a random-key template
  (nsConfigletGenRandKeys / nsConfigletSaveRandKeysDB), so it is per-server, not a fixed device key.
- Still unknown: the caller's 44-byte header contents (version, serial restriction, password type),
  and how the device derives the same AES/HMAC keys from the configlet password (firmware:
  nsrd configlet decrypt / "default password" / "user defined password" paths).

### Device-side configlet verify (2026-11-26)
- Parser at VA 0x7e393c: checks header bytes against the cipher and HMAC-SHA1 constants, returns
  error codes (-6 ... -12), then calls verifier 0x7e4940 (args: msg, 20-byte key, msg length).
- Verifier 0x7e4940: HMAC-SHA1 over the message (init with key, update, final), memcmp against the
  header HMAC at msg+0x18, then decrypts the body (memcpy/alloc helpers 0x127420, 0xe69cb0).
- The HMAC key passed is at [pointer 0x1eb3eb8] + 0x20 (20 bytes). The pointer global is at
  VA 0x1eb3eb8. Writers of the key are not found yet (accessed indirectly, no direct refs).
- Next: find which code writes [0x1eb3eb8]+0x20 when the configlet password is entered
  ("NSRD: Web input configlet password" string, parser entry near 0x7e3b56).
- Device connection/configlet struct (via pointer at 0x1eb3eb8): +0x08 buffer pointer, +0x0c buffer
  length, +0x10..+0x14 cleared, +0x20..+0x53 = 52-byte key area, +0x5a flag (cleared by 0x7e4e00).
  0x7e4f00 returns 1 when any key byte is non-zero (key present check).
- 52 bytes = 20-byte HMAC-SHA1 key + 32-byte AES-256 key. The server side (GUI binary) uses the same
  52-byte split: nsConfigletBase64 copies 0x34 bytes from 0x83eca40 as its key context.
- Still unknown: the function that fills the 52 bytes from the configlet password (KDF or stored random
  keys). Next: find the writer of +0x20 that copies 0x34 bytes.
- Password path (device): installer name/password stored at struct +0x118 / +0x13c by 0x7e4440.
  Readers of +0x13c in the NSRD parser range: 0x7e44af (store), 0x7e536b (log helper), 0x7e58dd
  (flag checks, then call 0xe6b880 and getter 0x807fa0, which only returns a global flag).
  None of these derives the 52-byte key. Derivation still unidentified; it may use the header
  fields or a salt not yet traced.

### Configlet generated with the server's own generator (2026-11-26)
- Ran .guiSvrManager under gdb (NSROOT=/home/jon/Juniper/Server/usr/netscreen, LD_LIBRARY_PATH to the
  bundled dbxml libs). Called nsConfigletBase64(hdr, cdef, &out) with named struct fields (debug info).
- Inputs: name/type ns5gt, interface ethernet0/0, connType dhcp, prompt false, configPass
  configpass1, serial 0129022007000032 (from get system), adminName/adminPass netscreen,
  keyExchID 012345678901234567890123456789012345678901, OTP pepe00, imsServers {192.168.1.50, 7800}.
- Output: header version 1, password_type 0, auth HMAC-SHA1 (1), decrypt AES-256 (key bits 256),
  file_size 524 = 44 + 480 bytes of plaintext commands.
- Verified: AES-256-CBC (key = template[20:52], IV = header[8:24]) decrypts to the plaintext block;
  HMAC-SHA1 (key = template[0:20], over header-with-zero-auth + body) matches header[24:44].
- The 52-byte template (0x83eca40 in GUI binary) is also present in the device image at 0x1a45bc0,
  so the device uses the same key when password_type = 0.
- Saved: /tmp/claude-1000/gdb/configlet.txt (banner format, base64 wrapped at 64).
- Not loaded on the device.

### Server-side initiate (DevSvr/bin/.devSvrManager, 2026-11-26)
- packNthConnInitiateMsg (0x80a34c0) packs: word 0x03000000 (CSP INITIATE), then a 1-byte flag 0x01,
  then a string. The device server's Nth-conn plugin sends this (nsNthConnSendInitMsgtoDevBroker).
- Tested after the device hello (init_probe.py): four layouts (sess 1/0, with or without flag). The device
  stayed at "Reason: 5, Incomplete" and sent no reply. Layout not confirmed; hello reply still unknown.

### NthConn server dispatch (DevSvr .devSvrManager, 2026-11-26)
- nsNthConnPlugLowerPlugData (0x80a4080) dispatches on the first payload byte (types 0-9 via jump table
  0x82361f8). The device's hello starts with 0x00, which falls to the default branch 0x80a4100.
- A second path (conn+0x38 == 1, at 0x80a4134) handles the connection-start state.
- Tested: server sends each initiate variant first on accept (init_probe2.py). Device still sends its
  heartbeat and the 558-byte hello, and ignores the initiate. Reason stays "Incomplete".
- Next would be: which conn state the server expects before the hello, and the reply format for
  type 0 or state 1. Not determined.
- Connection state conn+0x38 = 1 is set by the plug constructor near VA 0x80c1bea (soChainZero then store).
  The state-1 path in NthConn ignores a type-0 payload, so the device hello is not handled there.
- helloServ plugin (helloServFlow 0x808a060, helloServConnect 0x808a100, helloServData 0x808a010) only logs
  and passes the connection to netPlugConnect. No NSRD hello reply is built there.
- Conclusion: the server code that answers the NSRD first-connect hello is not in these plugins. Not found.

### Server-side hello verification (DevSvr .devSvrManager, nsCryptoMTMPlugServerRecv_S0 0x8168780)
- Hello layout checked by the server: bytes 0-1 BE16 code must be 1 (device hello starts 00 01: OK);
  total length must be <= 557; bytes 0x18-0x19 BE16 key length; RSA public key at 0x1a (stored in
  session +0x37c via nsRsaPublicKeyConstructFromMem); HMAC-SHA1 over bytes 0x18..0x219 (514 bytes)
  with a 20-byte key at session +0x364, compared with bytes 0x21a..0x22d (20 bytes).
- Connect path (nsCryptoMTMPlugLowerPlugConnect 0x816a60b) also signs with key +0x364 and stores at +0x21a.
- The key at +0x364 is set elsewhere (not found yet). Tested and rejected for the captured hello: template
  bytes 0-19 and 20-51, zeros, OTP "pepe00", sha1(OTP), key-exchange ID, combinations, several spans.
- Next: find where +0x364 is filled (probably from the device database record, via the crypto plugin's
  GetData/SaveData functions).
- Device server crypto-data getter (DbServerGetDataDefault 0x8168520) reads values via nsCfgFileGetVal
  with the name "clientId" and hex-decodes them (nsHexStr2Buf). devSvr.cfg has clientId = 1 and no key.
  So the +0x364 key is not stored on disk; it is created at runtime or derived in code not yet found.
- Wider search (95 key slices/derivations x 48 spans) against the captured hello MAC: no match.
- Offset 0x364 writes in the device server are mostly OpenSSL struct fields. The app writer found at
  0x80e2708 belongs to processHashingSet, a logging/DB query routine, not the crypto session.
- Working hypothesis: the per-device HMAC key comes from nsConfigletGenRandKeys (GUI) and is stored in the
  DB by nsConfigletSaveRandKeysDB. My generated configlet used the fixed template instead, because the
  random-key step was skipped. Test: load a GUI-generated configlet and see whether the hello MAC verifies.

### Deeper search: where the device key lives (2026-11-26)
- GUI nsConfigletGenRandKeys uses soRandor (random source). nsConfigletSaveRandKeysDB hex-encodes the
  keys and writes them through nsSetDbMgrRunQueryWithStr: an updateRequest on domainId/category "nthconn"
  in store "deviceobjsvr", setting path "<device>.decryptiv" where ID = device.
- Device schema (lib/initVar/be/schemas/deviceobjsvr.schema): nthconn has decryptiv, serial, connectiontype,
  interface, PPPoE/PPPoA fields. No attribute for the HMAC key. Nothing in the DevSvr binary refers to
  "decryptiv" by name.
- DevSvr crypto plug: nsCryptoMTMPlugDbServerGetDataDefault (0x8168520) is the fallback. It loads a hex
  value from a config file (clientId) into a local buffer. The DB-backed getter is the one the real server uses.
- Conclusion: the per-device keys are random, saved in the NSM database (nthconn/decryptiv), and read by the
  device server through its DB plugin. Testing the hello MAC against the real key needs the NSM database
  running (the GUI and DevSvr stack with DBXML), not just the binaries.

### Sandbox NSM stack (2026-11-26)
- Copy of the server tree: /tmp/claude-1000/nsroot (usr/netscreen, var/netscreen). Host paths unchanged.
- Run inside a private user/mount namespace with a chroot (/tmp/claude-1000/jail, script jail_both.sh):
  /usr/netscreen bound to the sandbox copy; GuiSvr and DevSvr var dirs bound; xdb spec data copied from
  lib/initVar/xdb; haSvr.cfg with highAvail.primaryServerIp 192.168.1.50 and isHaEnabled 0;
  devSvr.cfg gets highAvail.isHaEnabled 0.
- Both servers run. Services bind host ports 7800 (device protocol and DD loopback) and 7801 (GUI).
  Loopback connections between DevSvr and GUiSvr are established.
- Device connects and is still refused: "Protocol not enabled 81000102". nsDdNspServerProcessRequest
  enables 0x81000101, 0x81000102 and 0x544c53 only on a GUI request path. That path needs a device record
  in the GUI database (deviceobjsvr). Next: create the device object through the GUI (add-device path).
- Add-device attempt (2026-11-26): no device object exists in the sandbox GUI DB. The GUI web proxy is not
  running (no web listener), so the add-device wizard is not reachable. The shipped XDB data has no example
  deviceobjsvr document, so an XDIF import would need the full schema mapped by hand (xdifImporter.sh takes
  an XDIF file and the xdb init dir). Options: start guiSvrWebProxy and drive the wizard, or write XDIF.
- Web proxy (2026-11-26): started by running its Java command in the chroot (jail_web.sh; guiSvrWebProxy.port set
  to 8443 in the sandbox config; the launcher's su to user nsm fails here). It listens on 127.0.0.1:8443 but
  returns no HTTP response to plain HTTP and TLS 1.0/1.2 attempts. Add-device still not done.
- Thread dump (2026-11-26): Tomcat's connector is healthy and waiting in accept. The page is reachable only
  with TLS 1.0 and legacy renegotiation: openssl s_client -tls1 -cipher 'ALL:@SECLEVEL=0' -legacy_renegotiation.
  The root page is a download page for the NSM UI clients (Windows and Linux). The installer folders in this
  tree are empty. The add-device wizard is in the Java UI client, which is not in the tree, so there is no
  browser route to add-device here.
- NSM Java UI client (2026-11-26): no installer in the tree. The client code is in GuiSvr/lib/classes/backend.jar;
  entry com/netscreen/apps/mainui/StartUp (main). Launched with the bundled JRE on DISPLAY=:0 after stubbing
  libXp/libXt/libXtst (/tmp/claude-1000/xpstub). It stops at com/incors/plaf/alloy/themes/glass/GlassTheme:
  the Alloy look-and-feel classes are not in the tree (backend.jar has only com/incors/plaf/kunststoff), and no
  prefs.cfg exists. No javac on this machine to write a stand-in class.
- NSM UI client from Client/ (2026-11-26): needs -DNSDIR=/home/jon/Juniper/Client (PreferenceManager reads the
  NSDIR property). Runs on system JDK 27 (the bundled 1.4 JRE crashes in libX11 with the stub libs). Reached the
  login dialog (MainClient.loginLoop). The login window has only a host field; the port is fixed at 443 (HTTPS
  through the GUI web proxy). Sandbox proxy is on 8443, so the connect hangs. Fixing needs port 443 (root:
  sysctl ip_unprivileged_port_start or an iptables redirect 443->8443) and TLS 1.0 allowed in JDK 27
  (jdk.tls.disabledAlgorithms). Login also needs an NSM admin username and password.

### Working session capture: capturaf020.pcap (2026-11-26, analysed)
- Single TCP session 10.30.214.133:55511 -> 10.30.24.8:7801 (the GUI server port), 125 s, 2,867 packets.
  Framing: u32 BE length + body, both directions. No FIN/RST in the capture.
- Order of the handshake:
  1. Client sends a 4-byte CSP header 83 00 04 03 (opcode INITIATE with flag 0x80).
  2. Client sends 00 01 00 80 00 00 00 01 (8-byte init body; 0x80 = 128).
  3. Server sends a 522-byte frame: 00 02 00 01 | 00 85 | 00 80 | 128-byte RSA modulus (1024-bit) | padding.
  4. Client sends a 516-byte frame: 00 03 00 8c | 00 00 00 01 | 00 00 00 84 | 00 00 00 34 | 128-byte block.
     The 128-byte block is consistent with an RSA ciphertext of a 52-byte key (length prefix 0x34).
- Steady state: 130 client and 319 server messages, all prefixed 00 04 00 01. Server sends about 1.8 MB,
  including frames up to 597 KB. Client sends about 42 KB of short requests.
- Implication: this peer is server-first. The server sends its RSA public key right after INITIATE, and the
  client sends a 52-byte key wrapped in RSA. The device probes never gave the server a chance to send its key.
- Not verified: the RSA private key is not available, so the wrapped key cannot be read. Later frames carry no
  HMAC under the configlet template keys (0 matches), consistent with per-session keys.

### Rejected device sessions: capturaf003-f889.pcap (2026-11-26, analysed)
- 809 packets, 99 s. 53 TCP sessions to port 7800 from two device addresses:
  - 10.161.47.2 -> 10.30.24.8:7800 (47 sessions). In 23 sessions the server completes the handshake (SYN-ACK), the
    device sends the 8-byte CSP heartbeat 81 00 01 02 (twice), and the server answers with a FIN straight away:
    no HB_RESP, no data, no hello. In the other 24 sessions the device sends the same heartbeat and no SYN-ACK
    shows in the capture (the server reply may not be in this capture).
  - 10.162.7.2 -> 10.30.24.86:7800 (6 sessions). No SYN-ACK in 4 sessions; 2 sessions end in RST from the server.
- The 23 closed-after-heartbeat sessions match the sandbox device server's log: "Protocol not enabled 81000102".
  The real server closes connections for a device whose NSP protocol is not enabled, and it does not send the
  heartbeat reply. This supports the conclusion that a device record on the server is needed before NSP is enabled.
- Background traffic in the same capture: SNMP (161) from 10.30.24.100, DNS (53), syslog (514) from 10.162.7.2 to
  10.30.24.73, and UDP to port 58807 from 10.30.251.71.

### SSH management (2026-11-27)
- The device answers SSH on port 22 (banner "NetScreen"). Offered algorithms: kex diffie-hellman-group1-sha1,
  host key ssh-dss, cipher 3des-cbc, MAC hmac-sha1. OpenSSH 10 cannot negotiate these (it has dropped ssh-dss).
- paramiko 3.4.1 negotiates them. Login works with netscreen/netscreen. Exec and pty requests close the channel;
  an interactive shell (invoke_shell, no pty) works.
- Implementation: /home/jon/Juniper/ssh_mgmt.py (class ScreenOS: run(command), close()). Selftest passes:
  'get system' returns NS5GT details, and 'get nsmgmt' returns the NSM settings.
- Scope: CLI management over SSH. This does not establish the NSP session, which still needs the server-side
  handshake and device record.
- ssh_mgmt.py now has: parse_nsmgmt, nsm_status(dev), set_nsm_primary(dev, host, port),
  set_nsm_init(dev, id, otp), save_config(dev). Tested: set_nsm_primary with the current value (idempotent), read
  back 192.168.1.50:7800. set_nsm_init and save_config are not run on the device yet.
- Reader waits for the prompt and two quiet polls; an earlier read after a write returned a cut-off status.
- firewall_ssh.py (2026-11-27): read functions (system, interfaces, policies, addresses, routes, admins, nsm, config),
  parsers, command builders (address, policy, interface zone and IP, route, admin), apply(dry_run=True by default),
  save_config(dry_run=True). Inventory JSON with password_env. Tested on the lab device: reads, a reversible address
  add and delete in zone Trust, and the report command. Save was not run. ssh_mgmt pages long output and drains
  stale output before each command.
- Web UI firewall loader (2026-11-27): fw_web.py plus a card in web.py (route POST /firewalls/load, POST
  /firewalls/remove). CSV: ip_or_hostname,user,password (optional header; quoted fields allowed). Each entry is probed
  over SSH (get system). Passwords stay in server memory only and are not rendered. Tested: CSV parsing, load of the
  lab device (connected, product and version shown), a failing login (error shown, password not visible), removal.
- Hang fix (2026-11-27): ssh_mgmt waited the full timeout on every read because the prompt test ran on text with its
  trailing space stripped. Now it checks the last line for '->', '#', '>' or '--- more ---' after two quiet polls.
  Connect ~1.3 s, get system ~6.6 s. The web UI load of the lab device now returns in about 8 s.
- Web UI operations (2026-11-27): fw_ops.py plus an Operations card in web.py. Actions: backup (get config, download
  from /backup/<id>.txt), address create, modify (unset then set), delete, policy create, modify (unset policy id then
  recreate, new id), delete by id, raw CLI. Preview stores the exact command list per device; Apply runs only that
  stored list (one-time, 15 min). Optional save config after changes. Tested on the lab device through the HTTP routes:
  backup download; address add, modify, delete; policy add (deny on a test address), modify (reject), delete; raw read.
  Test objects were removed and the device is back to its original policies and addresses. Changes are not saved.
- Visualize tab (2026-11-27): fw_view.py, route GET /view?host=<ip>, link in the page header. Reads zones (interfaces),
  addresses and policies live over SSH (about 6 s per device), draws zones on a circle with one arrow per policy
  (green permit, red deny or reject), and lists policies and addresses. Tested on the lab device: diagram, tables.
- Visualize filters and zoom (2026-11-27): one filter bar (action, zone, text) drives both the diagram arrows and the
  policy table rows. Zoom with + and - buttons, the mouse wheel, and drag to pan. The page script passes a node
  syntax check; it has not been run in a browser yet.
- Duplicate and overlap audit (2026-11-27): fw_policy_audit.py. Exact duplicates = same from, to, src, dst, service and
  action (case-insensitive). Normalize = keep the lowest ID, remove the rest, via the same preview and apply. Overlaps
  (an Any rule covering a specific one with the same zones, service and action) are reported only. The audit is on the
  Visualize page; POST /policies/cleanup makes the preview. Tested on the lab device: two identical deny policies were
  flagged, previewed as 'unset policy id 3', applied, and one remained. Test objects were removed.
  ScreenOS cannot renumber a policy in place, so kept IDs do not change.
- Policy ID alignment (2026-11-27): fw_id_align.py. Rules on two or more selected firewalls get one ID each; the target is
  the shared current ID when every device agrees and no other policy uses it, otherwise the lowest free ID across the
  selected devices. A move is create at the target, then delete the old ID, in one session. Skipped: disabled, NAT on,
  web filtering, shaping, scheduler, VPN policies. Device-local rules are excluded: a source or destination that is an
  interface IP or subnet, or an address object inside one, or a literal address inside one. Web: card on the main page,
  POST /ids/align, preview and apply through the existing plan.
- ScreenOS: 'set policy ...' needs no exit. 'exit' at the root logs the admin out, and any later command is lost. The
  builders no longer add exit. Tested: create at id 62, same-session list, unset, cleanup. Move 63->64 tested.
- Not tested: a real cross-device alignment (only one firewall is available). Policy order: unconfirmed whether ID or
  position decides evaluation order; a moved rule could change order.
- Reachability monitor (fw_monitor.py): every 60 s, ping each loaded firewall (1 packet, 2 s); if it answers, TCP port 22.
  Labels: ssh open / ping only (ssh closed) / offline / not checked. Shown in the Reachable column of the firewall table.
  Started from web.start(). Tested: lab device shows ssh open; 192.0.2.1 offline (test entry removed).
- Device database (fw_db.py, file fw_data.db, git-ignored): table devices (host, user, product, version, status, error,
  first/last seen, removed_at) and table history (time, host, action, label, commands, ok, output, error). No password
  column: passwords stay in memory, so devices must be loaded again after a restart. Written by fw_web.load/remove and by
  fw_ops.apply_plan (every action and backup). The page shows a Devices table and a History card with commands and output.
  Tested: backup applied on the lab device, one history row with ok=1 and backup id, device row stored.
- Filtered policy delete (fw_ops action policy_select_delete): filters from zone, to zone, policy action, and text
  (searched in src, dst, service; not the id). At least one filter is required. Each device is read at preview time, its
  matches are found, and one 'unset policy id N' per match is listed per device. Hosts with no match are left out; if no
  host matches, the preview is refused. Tested on the lab device: two test deny policies matched by text were removed,
  policy 1 kept, test address removed.
- Scripting (fw_script.py): one statement per line. 'let NAME = find src= dst= port=' stores policy IDs; 'let NAME = get
  <command>' stores output (get/show only); 'delete $NAME' queues an unset per ID; 'run <command>' queues a CLI command with
  ${NAME} substituted; 'echo <text>' shows text. Reads run at preview on each firewall, variables are per firewall, queued
  commands go to the normal preview and run only on Apply. Web: script card, POST /script/preview. Tested on the lab device:
  get + echo + run applied (1/1 ok); delete previewed as 'unset policy id 1' and not applied; unset variable refused with line number.
- Device snapshots (fw_db table snapshots, fw_device.refresh): each fetch stores the time, ping/ssh/telnet results, ok/error
  and the objects read (JSON). Failed polls are stored too. The device page shows the latest stored data with its poll time,
  the live reachability, and a 'Fetch again' button, enabled only when ping and telnet (23) answer. The server refuses the
  fetch otherwise. Reads still use SSH. Tested: fetch stored one row; unreachable 192.0.2.1 refused and stored as failed.

- Go protocol port (2026-11-27): the NACN, NSP and CSP protocols are implemented in Go.
  - internal/nsp: NSP wire codec (Build/Parse/SplitStream, OID pack/unpack, typed row values), OID table
    generated from nsp_oids.py (188 names), and a plaintext CSP/NSP session responder (ServeCSP, ListenCSP).
  - internal/nacn: NACN phone-home codec and auto-accept server (new serial -> status 1, repeat -> status 2).
  - internal/csp: CSP stream framing (u32 length + body), opcodes, heartbeat HB_RESP.
  - cmd/nsmd: runs the NACN listener (11122) and the CSP/NSP responder (7800).
  - Tests: go test ./internal/{nsp,nacn,csp} pass; the NSP build matches the Python reference bytes.
  - Live loopback check: NACN round-trip returned status 1 then 2; the CSP responder answered the device
    heartbeat with HB_RESP and decoded an NSP GET_REQ (pdu 112, 1 varbind).
  - Still blocked, same as the Python server: the first-connect NSP handshake does not complete. The device's
    hello is HMAC-verified with a per-device key that an NSM install generates and stores in its DB; that key
    is not reproduced here, so a real device connects, exchanges heartbeats, sends its hello, and times out.

### BREAKTHROUGH: hello HMAC key derives from the OTP (2026-11-27, Opus)
- Earlier conclusion (random per-device key in the NSM DB) was WRONG for the default/OTP bootstrap path.
- devSvr.cfg holds: clientOneTimePassword (default "netscreen-ssp-otp-default"), ourRsaPrivateKey, theirRsaPublicKey.
- The DevSvr xdb database is EMPTY (no device records, no stored keys). So the first-connect key is not from the DB.
- nsCryptoMTMPlugDbGetDataDefault (0x8167a80) reads config keys clientId, ourRsaPrivateKey, clientOneTimePassword.
  The OTP string (clientOneTimePassword) is the RAW seed fed to nsKeyExpand -> session+0x24.
- nsKeyExpand (0x81740d0) is a counter-mode HMAC-SHA1 KDF with a fixed 56-byte constant at .rodata 0x8298580
  (296f58a0 ad84ab3c ...519cd). Reconstructed and matched to ground truth:
  KeyExpand(seed, 20) = HMAC-SHA1(key = BE32(0) || const56[4:], msg = seed). Verified by calling the binary's own
  nsKeyExpand under gdb: KeyExpand("pepe00")=96d5a028..8e49, KeyExpand("netscreen-ssp-otp-default")=03b015b9..1b64.
- nsCryptoMTMPlugServerRecv_S0 (0x8168780) verifies the hello: HMAC-SHA1(key@+0x364, hello[0x18:0x21a]) == hello[0x21a:0x22e].
- PROVEN against the real captured 5GT hello (OTP pepe00): HMAC-SHA1(KeyExpand("pepe00"), hello[0x18:0x21a]) equals the
  hello's trailing 20-byte MAC exactly. The device and server use the same KDF; the key IS reproducible from Server files.
- Go: internal/nsp/handshake.go (KeyExpand, HelloKey, ParseHello, Verify); tests verify the captured hello and reject a wrong OTP.
- To make a device connect: the device's `set nsm init otp <X>` must equal the server's clientOneTimePassword. Then the
  server verifies the hello, replies with its RSA pubkey (hello+0x1a stored at +0x37c; server builds its own at +0x340,
  signs with +0x364), and the exchange proceeds to the encryption/handshake-complete steps. Next: implement the S0 reply
  (server RSA pubkey message #2) and the S1 key-unwrap, which use ourRsaPrivateKey from devSvr.cfg.

### Project converted to Go (2026-11-27, Opus)
- All Python replaced by Go (~5,290 lines, 27 files). Backup of the removed .py: legacy-python-backup.tgz (git-ignored).
- Packages: internal/screenos (SSH client with legacy algorithms via x/crypto@v0.52.0, parsers, command builders),
  internal/fw (registry/CSV, ops+plans, find, audit, id-align, script, monitor, SQLite db via modernc.org/sqlite, device),
  internal/web (shell+CSS embedded, all pages, HTTP server with tabs), internal/nsp+nacn+csp (protocol codecs + KDF).
- Binaries: cmd/nsm (web UI + optional NSM listeners), cmd/nsmd (protocol-only), cmd/fwtool (CLI JSON reader).
- Verified against the lab device through the Go web server: load, Visualize (diagram+tables+audit), Find,
  Device overview + refresh (snapshot stored), backup preview+apply (1/1 ok). Screenshot matches the Python UI.
- Not carried over (never functional, needs the NSP handshake): the NSP-LIVE device tab, schedules tied to NSP sessions,
  and config_gen bulk-object push over the NSP CLI directive. The NSP/NACN/CSP codecs and the hello-key KDF ARE ported.
- Toolchain note: use /home/jon/.local/share/mise/installs/go/1.27.4/bin/go with GOTOOLCHAIN=local (the PATH `go`
  mismatches its own GOROOT). SSH host-key ssh-dss needs x/crypto pinned at v0.52.0 (newer drops it).

### RSA reply + key unwrap implemented (2026-11-27, Opus)
- NetScreen RSA key format = 2-byte-BE length-prefixed fields: pub = len(n) n len(e) e; priv = len(p) p len(q) q len(n) n len(e) e len(d) d.
  devSvr.cfg ourRsaPrivateKey parses cleanly: p*q==n, e=0x23, e*d==1 mod phi, 256-bit modulus. Both device and server keys are 256-bit.
- Device hello structure (558 B): [0:2]=0x0001 code; [2:0x17]=key-exchange ID; [0x18:0x1a]=pubkey len (BE16, 0x25);
  [0x1a:...]=device RSA pubkey (NetScreen fmt, n=32B e=0x25); [0x18:0x21a]=HMAC'd region; [0x21a:0x22e]=HMAC-SHA1(KeyExpand(OTP)).
- ServerRecv_S0 (0x8168780): verify hello HMAC with +0x364 (= KeyExpand(OTP)); store device pubkey at +0x37c; build reply #2
  carrying the server pubkey, HMAC it, send via netPlugSendData; generate random (session key) via nsRandorConstruct; save device record.
- Go: internal/nsp/rsa.go (ParseNetScreen{Public,Private}Key, EncryptRaw/DecryptRaw textbook RSA, Marshal, DefaultServerKeyHex from devSvr.cfg),
  handshake.go (BuildHelloReply = code 0x0002 + server pubkey + OTP HMAC, by symmetry with the hello; UnwrapSessionKey = RSA decrypt).
  session.go ServeCSP now: verify hello -> send reply #2 -> unwrap #3. nsmd loads the server key.
- Self-test (loopback replay of the captured hello to nsmd): HB->HB_RESP, HELLO VERIFIED (pepe00), sent reply #2 (558 B, code 0002, valid HMAC). PASS.
- Tests: internal/nsp TestNetScreenRSAKey (p*q=n, RSA round-trip, reply frame verifies), TestVerifyCapturedHello, TestKeyExpandGroundTruth.
- NOT yet validated live: whether the REAL device accepts #2 and sends #3. Blocked by the host firewall.
- FIREWALL BLOCKER: /etc/nftables.conf has `policy drop` on input (only icmp + ssh allowed). The device pings OK (icmp) but its
  TCP SYN to 7800 is dropped, so it never reaches nsmd. Passwordless sudo is no longer available this session. To test live, open the ports:
    sudo nft add rule inet filter input tcp dport '{ 7800, 11122 }' accept
  Then the device (rebooted, pointed at 192.168.1.33:7800, OTP pepe00) will reach nsmd and we can observe #2 acceptance / #3.
- Message #2 layout beyond the skeleton, and the 52-byte session-key wrapping into 256-bit RSA (needs splitting or a seed), are the
  remaining unknowns; a live #3 from the device would pin them down.

### LIVE: real device authenticates to the Go server (2026-11-27, Opus)
- After opening the host firewall (ufw allow 7800/tcp, 11122/tcp — the box uses ufw/iptables-nft, not the nftables.conf), the
  real NS5GT (192.168.1.1) reaches nsmd and retries every ~2 s. Each cycle:
    [+] connected (CSP); HB -> HB_RESP; HELLO VERIFIED (OTP "pepe00") — device authenticated; sent reply #2; closed: EOF.
- MILESTONE: the device's hello verifies LIVE with KeyExpand("pepe00"). First successful device authentication to the reimplemented server.
- The device reads our reply #2 and closes without sending #3. Tried reply variants (all EOF, no device response):
  code 0x0002; first byte 0x02; first byte 0x04 (INITIATE_RESP); a 4-byte INITIATE_RESP frame before #2; a CSP DATA(0x06) header prefix.
- So #2's exact structure is wrong. The device's CSP/NSRD receive path (SSG500 6.3 notes: handler 0x1163f30 dispatches on first
  byte in {1,2,4,5}; the event handler accepts event 0x0a in state 2) rejects our reply. Pinning the correct #2 needs the NS5GT
  5.4.0r3a firmware's hello-reply parser (not extracted here; only the SSG500 zips are present), or a packet capture of a genuine
  NSM server answering this device. The reply HMAC (KeyExpand(OTP)) and the server RSA key are in hand; the message framing is the gap.

### Handshake TCP analysis (2026-11-28, Opus) — device receives #2 but rejects its content
- tcpdump of the live NS5GT first-connect (port 7800), decisive:
  * Device: SYN; after connect, sends HB (8B frame: 00000004 81000102); waits ~0.65s; then sends the hello in a FP. segment
    (FIN+PUSH, 562B) — it half-closes its WRITE side immediately with the hello, but keeps its READ side open.
  * Server (nsmd): HB_RESP; then sends reply #2 (seq 9:571 = 562B). The device ACKs 572 — it RECEIVES #2 fully.
  * ~1s later the device reconnects and sends the SAME hello. So the device gets #2 and does not accept it.
- So the blocker is #2's CONTENT, not TCP framing. Earlier "device ignores #2" was wrong; it reads and evaluates #2.
- Fixes kept in nsmd (more correct, did not by themselves complete the handshake):
  * Graceful lingering close after #2 (SetLinger + CloseWrite + delay) instead of an immediate close that RST'd the conn.
  * HB_RESP now echoes the device's HB header with the HB_RESP opcode (81 00 01 02 -> 82 00 01 02) rather than 02 00 00 00.
- Most likely reason the device rejects #2: the HMAC key it uses to VERIFY the server's reply differs from KeyExpand(OTP)
  (our hello-verify key), and/or #2's header/field layout differs from the hello's. Both need the NS5GT 5.4.0r3a firmware's
  reply parser (device side) or a capture of a genuine NSM server answering this device. The device-side event path
  (SSG500 notes: receive handler 0x1163f30 first byte in {1,2,4,5}; reply dispatcher 0x7e8530 status 5 = success; emulated
  event 0x0a accepted in state 2) is where the exact #2->success mapping lives.


### Complete MTM handshake, PET root cause, and NthConn framing (2026-11-28, Antigravity)
Full disassembly of `Server/usr/netscreen/DevSvr/bin/.devSvrManager` (unstripped i386 ELF with DWARF debug info) pinned down every remaining layer from TCP connect through encrypted NSP transport, and identified the exact bug blocking the live NS5GT handshake:

1. **Root cause — `81 00 01 02` is a Protocol Edition Tag (PET), NOT a CSP heartbeat**:
   - `tcpPlugSendProtocolEditionTag` (`0x0816efc0`) writes `BE32(4) || BE32(PET)` immediately on TCP connect.
   - `connMgrDataHandler` (`0x08097ad0`) → `incomingDeviceConnection` (`0x080a2e40`) dispatches the protocol stack from the 4-byte PET and sends **zero bytes in reply**:
     * `0x81000102`: `tcpPlug` → `nsCryptoMTMPlug` (server, `cryptoKeyLength=128`) → `nsNthConnPlug` (`protocolType=0`) → `CSP`
     * `0x81000101`: `tcpPlug` → `nsNthConnPlug` (`protocolType=0`, no encryption) → `CSP`
     * `0x00544c53` (`"TLS"`): `incomingIdpDeviceConnection` (`nsNthConnPlug`, `protocolType=1`)
   - Previously `internal/nsp/session.go` treated `81 00 01 02` as a CSP heartbeat and sent back `00 00 00 04 | 82 00 01 02`. That 4-byte frame landed directly in the NS5GT's `nsCryptoMTMPlug` (waiting for 538-byte Message #2), causing an immediate length/code rejection and TCP FIN before #2 was processed.

2. **Complete `nsCryptoMTMPlug` state machine (all frames `BE32(len) || body`)**:
   - **#1 `EX_ASYM_KEY_MSG` (Client → Server, first connect, `0x22e` = 558 B)**:
     `[0:2]=BE16(1)`, `[2:23]=id[21]`, `[23]=pad`, `[0x18:0x1a]=BE16(pubLen)`, `[0x1a:0x21a]=clientPub` (NetScreen `BE16(len(n)) n BE16(len(e)) e`), `[0x21a:0x22e]=HMAC-SHA1(KeyExpand(otp, 20), body[0x18:0x21a])`.
   - **#2 `EX_ASYM_KEY_ACK_MSG` (Server → Client, `0x21a` = 538 B)**:
     `[0:2]=BE16(2)`, `[2:4]=BE16(1)` (`3` on HMAC fail), `[4:6]=BE16(pubLen)`, `[6:0x206]=serverPub` (zero-padded), `[0x206:0x21a]=HMAC-SHA1(KeyExpand(otp, 20), body[4:0x206])`.
     On the client (`nsCryptoMTMPlugLowerPlugData` `0x0816b03d`), receiving valid #2 saves the keys and immediately calls `nsCryptoMTMPlugClientSend_S1` to send #3 on the **same** TCP connection. On subsequent reconnects (`isFirstConn == 0`), the client skips #1/#2 and sends #3 directly after the PET; the server looks up `(devicePub, serverPriv)` by `id[21]`.
   - **#3 `EX_SYM_KEY_MSG` (Client → Server, `0x41c` = 1052 B)**:
     `[0:2]=BE16(3)`, `[2:23]=id[21]`, `[23]=pad`, `[0x18:0x1a]=BE16(encLen)`, `[0x1a:0x21a]=enc`, `[0x21a:0x21c]=BE16(sigLen)`, `[0x21c:0x41c]=sig`.
     * `enc = nsRsaEncryptText2(serverPub, BE32(clientSymKeyBits) || clientRand[48])`
     * `sig = nsRsaSignText(clientPriv, enc)` (signs the **ciphertext** slice!)
   - **#4 `EX_SYM_KEY_ACK_MSG` (Server → Client, `0x408` = 1032 B)**:
     `[0:2]=BE16(4)`, `[2:4]=BE16(1)`, `[4:6]=BE16(encLen)`, `[6:0x206]=enc2`, `[0x206:0x208]=BE16(sigLen)`, `[0x208:0x408]=sig2`.
     * Allowed `symKeyBits` (`nsCryptoMTMCheckKeyLength`): `{0, 128, 192, 256}`; negotiated = `max(serverBits, clientBits)`.
     * `enc2 = nsRsaEncryptText2(clientPub, BE32(negotiatedBits) || serverRand[48])`; `sig2 = nsRsaSignText(serverPriv, enc2)`.
   - **Session keys & #5 `EX_DATA_MSG` (Bidirectional steady state)**:
     * `combined[0..47] = serverRand XOR clientRand`
     * `hmacKey = combined[0:16]` (**16 bytes**, not 20); `ivEnc = ivDec = combined[0:16]` (**stateful CBC** chained across packets); `aesKey = combined[16 : 16+bits/8]` (AES skipped if `bits == 0`).
     * Frame: `[0:2]=BE16(5)`, `[2:4]=BE16(1)`, `[4:8]=BE32(plainLen)`, `[8:8+padded]=AES-CBC(zero-padded plain)`, `[8+padded:+20]=HMAC-SHA1(hmacKey[0:16], frame[4 : 8+padded])` (Encrypt-then-MAC).

3. **Exact NetScreen RSA primitives (`rsa_ops.asm`, verified byte-for-byte against `.devSvrManager` under gdb)**:
   - `nsBigIntGetToMem`: minimal big-endian bytes (`0` → `0x00`).
   - `nsRsaEncryptText(pub, m)`: `BE32(len(m)) || minimalBE(m^e mod n)`.
   - `nsRsaEncryptText2(pub, in)`: `chunkSize = (bitLen(n)>>3) - (1 if bitLen(n)%8==0 else 0)` (`31` B for 256-bit → 2 chunks for 52 B; `127` B for 1024-bit → 1 chunk). Output: `BE32(numChunks) || concat(BE32(len(enc_i)) || enc_i)`.
   - `nsRsaSignText(priv, data)`: `minimalBE(BigInt(SHA1(data))^d mod n)` (unpadded textbook RSA).

4. **Post-handshake `nsNthConnPlug` inner-tunnel framing (ScreenOS `protocolType=0`, inside #5 `EX_DATA_MSG`)**:
   - Every inner frame begins with a 4-byte tag header (`tag 00 00 00`):
     * `0x01`: `CFG_MSG_TAG` — immediately upon entering state 5 (`nsNthConnPlugLowerPlugConnect` phase 3), server sends `nsNthConnSendEndianConfig` (`01 00 00 00 00 00 00 02`).
     * `0x02` / `0x05`: Inner heartbeat request (`02 00 00 00`) ↔ heartbeat response (`05 00 00 00`).
     * `0x04`: `IMSAGENT_NSP_MSG_TAG` — `04 00 00 00` followed directly by a raw NSP PDU (`0x01 ...`).
     * `0x03` / `0x09`: `IMSAGENT_THREAT_FLOW_MSG_TAG` / `IMSAGENT_TF_MSG_TAG` (log/flow messages).

5. **Go implementation**:
   - Implemented in `internal/nsp/rsa.go`, `internal/nsp/handshake.go`, `internal/nsp/session.go`, and `cmd/nsmd/main.go`.
   - Verified with unit, loopback (same-conn + Nth-connect reconnect + wrong-OTP reject + plain PET `0x81000101`), and `.devSvrManager` gdb golden-vector tests in `internal/nsp/handshake_test.go`.
