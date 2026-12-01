# Usage

What you can do with this software, and how. It has two faces that share one
database:

- a **firewall manager** — a web UI (and CLI) that drives ScreenOS devices over
  SSH to read, edit, back up, and diff their configuration; and
- an **NSM server** — the NSP/CSP listeners a real NetScreen device dials into,
  completing the encrypted handshake so it pairs and streams events.

Run both at once with `nsm`, or run them separately with `nsmd` (server) and
`fwtool` (one-shot SSH reads).

---

## Quick start

```sh
CGO_ENABLED=0 go build -o nsm ./cmd/nsm
./nsm -web 127.0.0.1:8080 -db fw_data.db -nsm -nsm-host 0.0.0.0
```

Open <http://127.0.0.1:8080>. Paste your firewalls into the **Firewalls** card
(one `ip,user,password` per line) and click *Load and check*. From there every
tab below is live.

---

## Web UI

The main page is tabbed: **Firewalls**, **Operations**, **Script**, **History**.
Other pages (**Manage**, **Find**, **Scheduled jobs**, **NSM**) open from links
or the nav bar.

### Firewalls
- Load devices from CSV: `ip_or_hostname,user,password`, one per line (a header
  line is allowed). Credentials are saved to the database so devices reconnect
  after a restart.
- See each device's connect **status**, product/version **detail**, and live
  **reachability** (background ping/SSH monitor).
- A per-device check of **running config vs. last backup**, with a link to the
  diff and to re-download the backup.
- Remove a device.

### Operations
Pick one or more firewalls, choose an **action**, fill the fields, and
**Preview** — the exact CLI commands are shown and are sent verbatim only when
you **Apply**. Optionally *save config after changes*. Available actions:

| Area | Actions |
|------|---------|
| Backup | `get config` → stored backup |
| Address objects | create · modify (replace IP/mask) · delete |
| Service objects | create · modify · delete |
| Address groups | create · modify · delete |
| Service groups | create · modify · delete |
| Policies | create · modify (preserves ID) · enable/disable by ID · delete by ID · delete all matching (zone/action/text) |
| Raw | arbitrary CLI, one command per line |

Per-firewall **placeholders** are filled in from each device's interfaces:
`{ip:X}` interface address, `{net:X}` network, `{mask:X}` netmask, `{cidr:X}`
network/prefix — where `X` is an interface (e.g. `eth1`) or a zone with one
addressed interface.

### Manage (interactive, per device)
`/manage?host=…` — browse a single device's existing addresses, services,
groups, and policies; **stage** changes, review them, and **push** (or clear)
the staged batch. Use this for hands-on editing of one device; use Operations
to apply the same action across many.

### Script
A tiny DSL that runs reads immediately (per firewall) and queues edits for
preview/apply:

```
let web = find port=80 src=lan     # run a lookup, bind the result
let ver = get system               # run a read command, bind output
echo ${web}                        # print a variable
delete $web                        # queue a delete of the found policy
run get config                     # queue a raw command
```

The script runs once **per selected firewall**, so "for each device" needs no
loop. It also has **conditionals and loops**: `if … [else] … end` and
`foreach VAR in $LIST … end`. Conditions and loop lists are evaluated during the
preview (from live reads), so the previewed command list already reflects the
branches taken — what you see is exactly what Apply runs.

**Grammar**

| Statement | Runs at | Binds / does |
|-----------|---------|--------------|
| `let X = find src= dst= port=` | preview | `X` = list of matching policy IDs (≥1 key; values have no spaces) |
| `let X = get <cmd>` / `show <cmd>` | preview | `X` = the command's text output |
| `let X = random_device_id()` | preview | `X` = fresh cryptographically random 42-char lowercase hex device ID (20 random bytes + `00`) |
| `echo <text>` | preview | writes to the preview log (`host: text`) |
| `delete $X` | **Apply** | queues a delete for every ID in list `X` (find-vars only) |
| `run <cmd>` | **Apply** | queues the raw command verbatim |
| `if [not] $X [contains T \| == T \| != T]` … `else` … `end` | preview | runs a branch; bare `$X` is true when the list is non-empty / the string is set |
| `foreach V in $X` … `end` | preview | repeats the body with `$V` set to each ID in list `X` |

`$X` / `${X}` expand inside `get`/`run`/`echo` and in a loop body; a list
expands to `1, 2, 3`, a `foreach` variable to a single ID. `#` starts a comment.
Errors name the line number. There is no `while`, so a script always terminates.

**Complex examples**

Decommission a host — drop every rule referencing it as source or destination,
then save:

```
# retire 10.0.5.9
let inbound  = find dst=10.0.5.9
let outbound = find src=10.0.5.9
echo inbound ${inbound} / outbound ${outbound}
delete $inbound
delete $outbound
run save
```

Audit only (queues nothing — just lists IDs in the preview log):

```
let ssh = find port=22 src=lan
let rdp = find port=3389 src=lan
echo SSH rules: ${ssh}
echo RDP rules: ${rdp}
```

Surgical delete with a combined match (source + destination subnet + port):

```
# remove just the HTTPS path app-vip -> DB subnet
let narrow = find src=app-vip dst=10.2.0.0/24 port=tcp/443
echo removing ${narrow}
delete $narrow
run save
```

Pull a live table into the preview, then queue a new object + rule and save:

```
let pols = get policy
echo ${pols}
run set address Trust web-srv 10.1.1.20 255.255.255.255
run set policy from Trust to Untrust web-srv Any HTTP permit
run save
```

Conditionals and a loop — *disable* (not delete) every Telnet rule if any exist,
otherwise note none:

```
let tel = find port=23
if $tel
  foreach id in $tel
    run set policy id $id disable
  end
  run save
else
  echo no telnet rules
end
```

### Align policy IDs
Select two or more firewalls: rules that exist on several of them are given the
**same policy ID** on each. Rules that reference a device's own local addresses
(its interface IPs/subnets) are left alone. Preview-then-apply like Operations.

### Find
`/find` — search a device's policies by **source**, **destination**, and
**port**, matching real addresses (including `Any` and CIDR containment), not
just literal names. It searches the **last stored config** (its time is shown);
**Fetch live config** updates it in the background.

### Device / View / History
- **Device** `/device?host=…` — full parsed detail for one firewall.
- **View** `/view?host=…` — its configuration.
- **History** `/history?host=…` — stored config backups over time.

### Scheduled jobs
`/jobs` — recurring automation. Create a **job** with a name, an interval
(minutes), one or more devices, and a **kind**:

- **Backup** — fetch `get config` per device on the schedule, de-duplicated
  (identical scheduled backups aren't re-stored) with retention.
- **Config check** — compare each device's **running** config against its
  **flash-saved** config and its **last backup**, reporting whether they differ
  and listing the differing lines.

Enter a job to see its devices and their backups; from a backup you can view the
**diff** (order-independent and block-aware — policy/vrouter/vpn blocks are
compared whole) and **upload that diff back to the device**. Toggle a job on/off,
run it now, or delete it.

### NSM
`/nsm` — the devices that have completed the NSM handshake: each paired device
with its ID, RSA key size, OTP, and pairing time, plus a **live event feed**
(handshake steps, tunnel up, NthConn config/log, decoded NSP messages). Filter
by host/kind and pause/resume the auto-refresh.

---

## Command-line tools

### `nsm` — web UI + NSM listeners (everything)

```
  -web string     web UI listen address (default "127.0.0.1:8080")
  -db string      SQLite database path (default "fw_data.db")
  -nsm            also run the NSM/NACN protocol listeners (ports 7800, 11122) (default true)
  -nsm-host string   NSM/NACN listen address (default "0.0.0.0")
  -nsm-keylen uint   minimum negotiated NSM AES key length in bits (0, 128, 192, or 256) (default 128)
  -otp string     comma-separated candidate OTPs for hello verification (default "pepe00,netscreen-ssp-otp-default")
```

### `nsmd` — NSM server only (no web UI)

NACN phone-home listener + the NSP responder on the CSP port.

```
  -host string    listen address (default "0.0.0.0")
  -csp-port int   device NSM/CSP port (default 7800)
  -keylen uint    minimum negotiated AES key length in bits (0, 128, 192, or 256) (default 128)
  -otp string     comma-separated candidate OTPs for hello verification (default "pepe00,netscreen-ssp-otp-default")
  -keys string    JSON file for persisting paired device RSA public keys (empty disables) (default "nsm_device_keys.json")
```

### `fwtool` — one-shot SSH read of a device, printed as JSON

```sh
FW_PASSWORD=secret fwtool -host 192.168.1.1 -user netscreen <report>
```

`<report>` is one of: `interfaces`, `addresses`, `policies`, `services`,
`system`, `nsmgmt`.

```
  -host string    device address
  -user string    admin user (default "netscreen")
  -port int       SSH port (default 22)
  -exec string    run one raw CLI command and print its output
```

It also crawls the device's `?` command help into a JSON catalog:

```
  -walk               crawl the '?' help to every level and print the catalog as JSON
  -walk-roots string  comma-separated roots to crawl (default: whole top-level tree)
  -walk-depth int     maximum command depth in tokens to expand (default 6)
  -walk-max int       maximum number of '?' queries, a safety cap (default 4000)
  -help-probe string  type '<prefix> ?', kill the line, and prove the prompt is clean
```

Examples:

```sh
FW_PASSWORD=… fwtool -host 192.168.1.1 policies           # parsed policy table
FW_PASSWORD=… fwtool -host 192.168.1.1 -exec "get system" # one raw command
FW_PASSWORD=… fwtool -host 192.168.1.1 -walk > catalog.json
```

---

## Connecting a ScreenOS device to the NSM server

1. Start the server: `nsm -nsm -nsm-host 0.0.0.0` (or `nsmd`). It listens on
   **7800** (NSP/CSP) and **11122** (NACN phone-home) and auto-accepts the
   phone-home.
2. On the firewall, enable its NSM agent and point it at the server's IP, with a
   one-time password that matches one in the server's `-otp` list (default
   `pepe00`). Use `fwtool -host <device> nsmgmt` to read the device's current
   NSM settings.
3. The device runs the handshake (`PET → #1…#5`); on success it appears under
   the **NSM** tab and streams events. Its RSA public key is saved in the
   database, so later reconnects (Nth-connects) don't need the OTP again.

---

## Data & files

`fw_data.db` (SQLite) holds devices and their SSH passwords, config backups,
scheduled jobs, and paired-device keys. It — and its `-wal`/`-shm` sidecars —
are gitignored; passwords are never rendered in any page. The vendor default
server RSA key lives in `internal/nsp/rsa.go` (`DefaultServerKeyHex`); override
it for a real deployment.
