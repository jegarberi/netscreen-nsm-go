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
