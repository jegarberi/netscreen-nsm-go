"""Web UI: device list with checkboxes and buttons that pull config, addresses,
objects and policies from the selected devices over their live NSP session.

Data path, OID first:
  policies   -> OID_POLICY_EXT_GET_ALL (group 10, index 4), a GET with args
                DEVSN + INT; reply columns from nsp_api.py. The INT is sent as 0
                (unknown meaning) and the reply is decoded raw.
  config, addresses, objects -> no OID exists in the server's tables (the config
                classes are not in the group table), so these go through the CLI
                directive OID_DEVICE_DIRECTIVE_CLI (args INT, INT, STRING; reply
                INT x6 + STRING). Its two INTs are unknown (sent as 0).
Nothing here is verified against a real SSG.
"""
import datetime, html, http.server, io, itertools, json, pathlib, re, struct, threading, time
import urllib.parse, uuid, zipfile

import config_gen

import nsp_api
import nsp_wire as W

LIVE = {}       # serial -> Session, for devices with a live NSP session
NSP_SEEN = {}   # serial -> peer ip, every device that completed the NSP handshake
NACN_REG = {}   # serial -> peer ip, devices that phoned home (nacn.py)
JOBS = {}       # job id -> {"n", "serial", "action", "ok", "text", "saved"}
_seq = itertools.count(1)

ACTIONS = {
    "config": ("Download configuration", "cli", "get config"),
    "addresses": ("Get addresses", "cli", "get address"),
    "objects": ("Get objects", "cli", "get service"),
    "policies": ("Get policies", "oid", "OID_POLICY_EXT_GET_ALL"),
    "backup": ("Back up configuration", "backup", "get config"),
}

# Backups: backups/<serial>/<UTC timestamp>.cfg, written by the server.
BACKUP_DIR = pathlib.Path(__file__).resolve().parent / "backups"


SCHEDULE_FILE = pathlib.Path(__file__).resolve().parent / "schedules.json"
SCHEDULES = {}   # id -> {"serials": [...], "every_min": n, "next": epoch seconds}
_sched_lock = threading.Lock()


def load_schedules() -> None:
    try:
        SCHEDULES.update(json.loads(SCHEDULE_FILE.read_text()))
    except (OSError, ValueError):
        pass


def _save_schedules() -> None:
    SCHEDULE_FILE.write_text(json.dumps(SCHEDULES, indent=1))


def add_schedule(serials, every_min: int, now: float = None) -> str:
    if every_min < 1:
        raise ValueError("interval must be at least 1 minute")
    sid = uuid.uuid4().hex[:8]
    with _sched_lock:
        SCHEDULES[sid] = {"serials": sorted(serials), "every_min": every_min,
                          "next": (now or time.time()) + every_min * 60, "pending": []}
        _save_schedules()
    return sid


def delete_schedule(sid: str) -> None:
    with _sched_lock:
        SCHEDULES.pop(sid, None)
        _save_schedules()


def run_due(now: float = None) -> list:
    """Mark schedules whose time has come: their devices become pending.
    Then back up every pending device that is connected. Returns the job ids started."""
    now = time.time() if now is None else now
    with _sched_lock:
        for sc in SCHEDULES.values():
            if sc["next"] <= now:
                sc["pending"] = sorted(set(sc.get("pending", [])) | set(sc["serials"]))
                sc["next"] = now + sc["every_min"] * 60
        _save_schedules()
    return flush_pending()


def flush_pending() -> list:
    """Back up pending devices that have a live session. A failed backup stays pending."""
    started = []
    with _sched_lock:
        todo = [(sid, s) for sid, sc in SCHEDULES.items() for s in sc.get("pending", [])
                if s in LIVE]
    for sid, serial in todo:
        job = run_job(serial, "backup")
        started.append(job)
        with _sched_lock:
            if sid in SCHEDULES and JOBS[job]["ok"]:
                SCHEDULES[sid]["pending"] = [p for p in SCHEDULES[sid]["pending"] if p != serial]
                _save_schedules()
    return started


def _scheduler_loop():
    while True:
        try:
            run_due()                   # due schedules, then pending devices
        except Exception as e:          # keep the scheduler alive
            print("[web] scheduler: %s" % e)
        time.sleep(30)


def zip_backups(serials=()) -> bytes:
    """Zip backups/<serial>/*.cfg for the given serials (all devices if empty)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        dirs = [BACKUP_DIR / s for s in serials] if serials else \
            ([d for d in BACKUP_DIR.iterdir() if d.is_dir()] if BACKUP_DIR.exists() else [])
        for d in sorted(dirs):
            for f in sorted(d.glob("*.cfg")):
                z.write(f, arcname="%s/%s" % (d.name, f.name))
    return buf.getvalue()


def save_backup(serial: str, text: str) -> pathlib.Path:
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    path = BACKUP_DIR / serial / ("%s.cfg" % stamp)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path

_CLI_OID = W.oid_of("OID_DEVICE_DIRECTIVE_CLI")
_CLI_REPLY = [W.T_INT] * 6 + [W.T_STRING]


def cli_args(cmd: str) -> bytes:
    return W.encode_row([(W.T_INT, 0), (W.T_INT, 0), (W.T_STRING, cmd.encode())])


def run_cli(serial: str, cmd: str, timeout: float = 30.0) -> str:
    sess = LIVE.get(serial)
    if sess is None:
        raise LookupError("device %s is not connected" % serial)
    out = []
    for value in sess.request(_CLI_OID, cli_args(cmd), timeout=timeout):
        for row in W.decode_rows(_CLI_REPLY, value):
            out.append(row[-1].decode("latin-1"))
    return "".join(out)


_CLI_ERROR = re.compile(r"error|unknown|invalid|not found|fail", re.I)
_SAVE_OID = W.oid_of("OID_DEV_SAVE_CONFIGURATION")


def run_config(serial: str, cmds, timeout: float = 15.0) -> str:
    """Apply CLI lines on one device, stop at the first error, then save the configuration.
    Returns the job id. Writes to a live device: only called after the user confirms."""
    job = uuid.uuid4().hex[:12]
    log, ok = [], True
    try:
        sess = LIVE.get(serial)
        if sess is None:
            raise LookupError("device %s is not connected" % serial)
        for c in cmds:
            out = run_cli(serial, c, timeout=timeout).strip()
            bad = bool(_CLI_ERROR.search(out))
            log.append(("ERR  " if bad else "ok   ") + c + ("  -> " + out if out else ""))
            if bad:
                ok = False
                break
        if ok:
            sess.request(_SAVE_OID, None, pdu=W.PDU_GET_REQ, timeout=timeout)
            log.append("configuration saved")
    except (LookupError, TimeoutError, OSError, ValueError) as e:
        ok = False
        log.append("stopped: %s" % e)
    JOBS[job] = {"n": next(_seq), "serial": serial, "action": "Create objects", "ok": ok,
                 "text": "\n".join(log), "saved": None}
    return job


def run_policies(serial: str, timeout: float = 30.0) -> str:
    sess = LIVE.get(serial)
    if sess is None:
        raise LookupError("device %s is not connected" % serial)
    oid = W.oid_of("OID_POLICY_EXT_GET_ALL")
    args = W.encode_row([(W.T_DEVSN, int(serial)), (W.T_INT, 0)])
    cols = nsp_api.API[oid]["setCols"]          # reply column types, from the server
    out = []
    for value in sess.request(oid, args, pdu=W.PDU_GET_REQ, timeout=timeout):
        for row in W.decode_rows(cols, value):
            out.append("\t".join(str(v.decode("latin-1") if isinstance(v, bytes) else v)
                                 for v in row))
    return "\n".join(out) + "\n"


def run_job(serial: str, action: str) -> str:
    label, kind, what = ACTIONS[action]
    job = uuid.uuid4().hex[:12]
    saved = None
    try:
        if kind == "oid":
            text = run_policies(serial)
        else:
            text = run_cli(serial, what)
        if kind == "backup":
            saved = save_backup(serial, text)
        ok = True
    except (LookupError, TimeoutError, OSError, ValueError) as e:
        text, ok = str(e), False
    JOBS[job] = {"n": next(_seq), "serial": serial, "action": label, "ok": ok, "text": text,
                 "saved": str(saved) if saved else None}
    return job


def _devices():
    serials = sorted(set(NSP_SEEN) | set(NACN_REG))
    return [(s, NSP_SEEN.get(s) or NACN_REG.get(s, ""), s in LIVE) for s in serials]


def _fmt_time(epoch: float) -> str:
    return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#14171c;--muted:#6b7280;--line:#e5e7eb;--accent:#2563eb;
--accent-ink:#fff;--ok:#16a34a;--bad:#dc2626;--off:#9ca3af;--shadow:0 1px 2px rgba(0,0,0,.05),0 4px 16px rgba(0,0,0,.04);
font-family:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Inter,Roboto,sans-serif}
@media (prefers-color-scheme:dark){:root{--bg:#0e1116;--card:#161b22;--ink:#e6e9ef;--muted:#8b93a1;
--line:#262d38;--accent:#3b82f6;--shadow:none}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font-size:14px;line-height:1.45}
header{display:flex;align-items:center;justify-content:space-between;padding:14px 22px;
border-bottom:1px solid var(--line);background:var(--card);position:sticky;top:0;z-index:5}
.brand{font-weight:650;letter-spacing:-.01em;font-size:15px}.brand small{color:var(--muted);font-weight:500;margin-left:6px}
.meta{color:var(--muted);font-size:13px}
main{max-width:980px;margin:18px auto 110px;padding:0 16px;display:grid;gap:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;box-shadow:var(--shadow);overflow:hidden}
.card>header{position:static;border:0;padding:12px 16px;background:none;display:flex;align-items:center;gap:10px}
.card h2{font-size:13px;margin:0;font-weight:600;flex:1}
.card .body{padding:0 16px 14px}
input[type=search],input[type=number]{font:inherit;color:var(--ink);background:var(--bg);border:1px solid var(--line);
border-radius:8px;padding:6px 10px;outline:none}
input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(37,99,235,.15)}
table{width:100%;border-collapse:collapse}
th,td{padding:9px 16px;text-align:left;border-top:1px solid var(--line)}
th{font-size:12px;color:var(--muted);font-weight:500;text-transform:uppercase;letter-spacing:.04em;border-top:0}
tbody tr:hover{background:color-mix(in srgb,var(--accent) 6%,transparent)}
tbody tr.sel{background:color-mix(in srgb,var(--accent) 10%,transparent)}
td.c,th.c{width:44px}input[type=checkbox]{width:16px;height:16px;accent-color:var(--accent);cursor:pointer}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}
.muted{color:var(--muted)}
.pill{display:inline-flex;align-items:center;gap:6px;font-size:12px;padding:2px 9px;border-radius:999px;
background:color-mix(in srgb,var(--off) 15%,transparent);color:var(--muted)}
.pill::before{content:"";width:7px;height:7px;border-radius:50%;background:var(--off)}
.pill.on{background:color-mix(in srgb,var(--ok) 14%,transparent);color:var(--ok)}
.pill.on::before{background:var(--ok)}
.empty{text-align:center;color:var(--muted);padding:28px 16px}
.btn{font:inherit;cursor:pointer;border:1px solid var(--line);background:var(--card);color:var(--ink);
border-radius:8px;padding:6px 12px;transition:background .15s,border-color .15s}
.btn:hover{border-color:var(--accent);color:var(--accent)}
.btn.primary{background:var(--accent);border-color:var(--accent);color:var(--accent-ink)}
.btn.primary:hover{color:var(--accent-ink);filter:brightness(1.08)}
.btn.danger:hover{border-color:var(--bad);color:var(--bad)}
.btn.ghost{border:0;background:none;color:var(--accent);padding:4px 6px}
.bar{position:fixed;left:50%;bottom:18px;transform:translate(-50%,140%);transition:transform .25s ease;
display:flex;align-items:center;gap:8px;flex-wrap:wrap;justify-content:center;max-width:calc(100vw - 32px);
background:var(--card);border:1px solid var(--line);border-radius:14px;padding:10px 12px;box-shadow:0 10px 30px rgba(0,0,0,.18)}
.bar.show{transform:translate(-50%,0)}
.bar .count{font-weight:600;padding:0 6px 0 2px}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.sched li,.res li{list-style:none;display:flex;align-items:center;gap:12px;padding:10px 0;border-top:1px solid var(--line)}
.sched ul,.res ul{margin:0;padding:0}.sched li:first-child,.res li:first-child{border-top:0}
.badge{font-size:12px;font-weight:600;padding:2px 8px;border-radius:6px;white-space:nowrap}
.badge.ok{background:color-mix(in srgb,var(--ok) 14%,transparent);color:var(--ok)}
.badge.bad{background:color-mix(in srgb,var(--bad) 14%,transparent);color:var(--bad)}
.grow{flex:1;min-width:0}.trunc{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
.hint{color:var(--muted);font-size:12px}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:12px}
@media (max-width:700px){.grid2{grid-template-columns:1fr}}
.field{display:flex;flex-direction:column;gap:4px;font-weight:550}
textarea{font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--ink);background:var(--bg);
border:1px solid var(--line);border-radius:8px;padding:8px 10px;resize:vertical;outline:none}
textarea:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(37,99,235,.15)}
pre.cmds{margin:8px 0 0;background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:10px;
overflow:auto;font:12.5px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}
.errs li{color:var(--bad)}.warns li{color:#b45309}.errs,.warns{margin:6px 0;padding-left:18px}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
"""


def _device_rows() -> str:
    rows = []
    for serial, ip, live in _devices():
        rows.append(
            "<tr data-serial='%s'><td class=c><input type=checkbox name=serial value='%s' "
            "aria-label='select %s'></td><td class=mono>%s</td><td class=mono>%s</td>"
            "<td><span class='pill %s'>%s</span></td></tr>"
            % (html.escape(serial), html.escape(serial), html.escape(serial),
               html.escape(serial), html.escape(ip) or "<span class=muted>-</span>",
               "on" if live else "", "connected" if live else "offline"))
    if not rows:
        return ("<tr><td colspan=4 class=empty>No devices yet. They appear here when an SSG "
                "connects to the NSP or NACN port.</td></tr>")
    return "".join(rows)


def _sched_html() -> str:
    if not SCHEDULES:
        return "<p class=muted>No schedules. Select devices above and choose an interval.</p>"
    items = []
    for sid, sc in sorted(SCHEDULES.items()):
        pending = (" &middot; waiting for %s" % html.escape(", ".join(sc["pending"]))
                   if sc.get("pending") else "")
        items.append(
            "<li><div class=grow><div class=trunc>%s</div><div class=hint>every %d min &middot; "
            "next %s%s</div></div><form method=post action=/schedule/delete>"
            "<input type=hidden name=id value=%s><button class='btn danger' type=submit>"
            "Remove</button></form></li>"
            % (html.escape(", ".join(sc["serials"]) or "-"), sc["every_min"],
               _fmt_time(sc["next"]), pending, sid))
    return "<ul class=sched>%s</ul>" % "".join(items)


def _preview_html(preview) -> str:
    cmds, errors, warnings = preview
    parts = ["<section class=card><header><h2>Preview</h2><span class=hint>%d commands</span>"
             "</header><div class=body>" % len(cmds)]
    if errors:
        parts.append("<ul class=errs>%s</ul>" % "".join("<li>%s</li>" % html.escape(e) for e in errors))
    if warnings:
        parts.append("<ul class=warns>%s</ul>" % "".join("<li>%s</li>" % html.escape(w) for w in warnings))
    if cmds:
        parts.append("<pre class=cmds>%s</pre>" % html.escape("\n".join(cmds)))
    parts.append("</div></section>")
    return "".join(parts)


def _config_card(prefill=("", "")) -> str:
    a, p = (html.escape(x) for x in prefill)
    return ("<section class=card><header><h2>Create objects in bulk</h2></header><div class=body>"
            "<div class=grid2>"
            "<label class=field>Addresses<span class=hint>zone, name, address  e.g. trust, web-srv, 10.1.1.10</span>"
            "<textarea name=addresses rows=7 spellcheck=false placeholder='trust, web-srv, 10.1.1.10'>%s</textarea></label>"
            "<label class=field>Policies<span class=hint>name, from, to, src, dst[, service[, action]]</span>"
            "<textarea name=policies rows=7 spellcheck=false placeholder='allow-web, untrust, trust, any, web-srv, HTTP'>%s</textarea></label>"
            "</div>"
            "<div class=row style='justify-content:flex-end;margin-top:10px'>"
            "<button class=btn type=submit formaction=/config/preview>Preview commands</button>"
            "<button class='btn primary' type=submit formaction=/config/apply "
            "data-confirm='Write these objects to the selected devices and save their configuration?'>"
            "Apply to selected</button></div>"
            "</div></section>") % (a, p)


def _results_html(results=()) -> str:
    ids = list(results) or sorted(JOBS, key=lambda j: JOBS[j].get("n", 0), reverse=True)[:10]
    if not ids:
        return "<p class=muted>Nothing run yet.</p>"
    items = []
    for j in ids:
        r = JOBS[j]
        badge = "<span class='badge %s'>%s</span>" % ("ok" if r["ok"] else "bad",
                                                    "ok" if r["ok"] else "failed")
        where = ("saved to <span class=mono>%s</span>" % html.escape(r["saved"])) if r["saved"] \
            else "<span class='trunc'>%s</span>" % html.escape(r["text"][:120])
        items.append(
            "<li>%s<div class=grow><div><b class=mono>%s</b> &middot; %s</div>"
            "<div class='hint trunc'>%s</div></div><a class='btn ghost' href='/job/%s.txt'>"
            "Download</a></li>" % (badge, html.escape(r["serial"]), html.escape(r["action"]),
                                   where, j))
    return "<ul class=res>%s</ul>" % "".join(items)


SCRIPT = """
const boxes=()=>[...document.querySelectorAll('input[name=serial]')];
const bar=document.getElementById('bar'), all=document.getElementById('all');
function sync(){
  const n=boxes().filter(b=>b.checked).length, total=boxes().length;
  document.getElementById('count').textContent=n+' selected';
  bar.classList.toggle('show', n>0);
  all.checked=total>0&&n===total; all.indeterminate=n>0&&n<total;
  boxes().forEach(b=>b.closest('tr').classList.toggle('sel', b.checked));
}
function setAll(on){ boxes().forEach(b=>{ if(!b.closest('tr').hidden) b.checked=on; }); sync(); }
boxes().forEach(b=>b.addEventListener('change', sync));
all.addEventListener('change', e=>setAll(e.target.checked));
document.getElementById('filter').addEventListener('input', e=>{
  const q=e.target.value.trim().toLowerCase();
  document.querySelectorAll('tbody tr[data-serial]').forEach(r=>{
    r.hidden = q && !r.dataset.serial.toLowerCase().includes(q);
  });
});
document.querySelectorAll('[data-confirm]').forEach(b=>b.addEventListener('click', e=>{
  if(!confirm(b.dataset.confirm)) e.preventDefault();
}));
sync();
"""


def render(results=(), preview=None, prefill=("", "")) -> str:
    devices = _devices()
    online = sum(1 for _, _, live in devices if live)
    page = (
        "<!doctype html><html lang=en><meta charset=utf-8>"
        "<meta name=viewport content='width=device-width,initial-scale=1'>"
        "<title>NSM &middot; devices</title><style>__CSS__</style>"
        "<header><div class=brand>NSM<small>device manager</small></div>"
        "<div class=meta>%d devices &middot; %d connected</div></header>"
        "<main>"
        "<form id=main method=post action=/run>"
        "<button type=submit disabled hidden></button>"
        "<section class=card><header><h2>Devices</h2>"
        "<input id=filter type=search placeholder='Filter by serial' aria-label='filter devices' "
        "style='width:200px'></header>"
        "<div class=body style='padding:0'><table><thead><tr>"
        "<th class=c><input type=checkbox id=all aria-label='select all'></th>"
        "<th>Serial</th><th>Address</th><th>Status</th></tr></thead>"
        "<tbody>%s</tbody></table></div></section>"
        "<div id=bar class=bar>"
        "<span class=count id=count>0 selected</span>"
        "<button class='btn' type=submit name=action value=config formaction=/run>Download config</button>"
        "<button class='btn' type=submit name=action value=addresses formaction=/run>Addresses</button>"
        "<button class='btn' type=submit name=action value=objects formaction=/run>Objects</button>"
        "<button class='btn' type=submit name=action value=policies formaction=/run>Policies</button>"
        "<button class='btn primary' type=submit name=action value=backup formaction=/run>Back up</button>"
        "<button class='btn' type=submit formaction=/backups.zip>Zip backups</button>"
        "</div>"
        + _config_card(prefill) +
        "</form>"
        + (_preview_html(preview) if preview else "") +
        "<section class=card><header><h2>Schedule backups</h2></header><div class=body>"
        "<div class=row><span class=muted>Every</span>"
        "<input form=main type=number name=every value=60 min=1 style='width:90px' aria-label='minutes'>"
        "<span class=muted>minutes, for the selected devices</span>"
        "<button class='btn primary' form=main type=submit formaction=/schedule>Schedule</button></div>"
        "</div></section>"
        "<section class=card><header><h2>Active schedules</h2></header><div class=body>%s</div></section>"
        "<section class=card><header><h2>Recent activity</h2></header><div class=body>%s</div></section>"
        "</main>"
        "<script>__SCRIPT__</script></html>"
    ) % (len(devices), online, _device_rows(), _sched_html(), _results_html(results))
    return page.replace("__CSS__", CSS).replace("__SCRIPT__", SCRIPT)


class Handler(http.server.BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="text/html; charset=utf-8", extra=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/":
            return self._send(200, render())
        if path.startswith("/job/") and path.endswith(".txt"):
            job = JOBS.get(path[5:-4])
            if job is None:
                return self._send(404, "no such job", "text/plain")
            return self._send(200, job["text"], "text/plain; charset=utf-8",
                              [("Content-Disposition", "attachment; filename=%s.txt" % job["serial"])])
        self._send(404, "not found", "text/plain")

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        n = int(self.headers.get("Content-Length", 0))
        form = urllib.parse.parse_qs(self.rfile.read(n).decode())
        if path == "/backups.zip":
            data = zip_backups(form.get("serial", []))
            return self._send(200, data, "application/zip",
                              [("Content-Disposition", "attachment; filename=backups.zip")])
        if path == "/schedule":
            try:
                add_schedule(form.get("serial", []), int(form.get("every", ["60"])[0]))
            except ValueError as e:
                return self._send(400, str(e), "text/plain")
            return self._send(200, render())
        if path == "/schedule/delete":
            delete_schedule(form.get("id", [""])[0])
            return self._send(200, render())
        if path in ("/config/preview", "/config/apply"):
            a = form.get("addresses", [""])[0]
            p = form.get("policies", [""])[0]
            cmds, errors, warnings = config_gen.build(a, p)
            preview = (cmds, errors, warnings)
            if path == "/config/preview" or errors or not cmds or not form.get("serial"):
                return self._send(200, render(preview=preview, prefill=(a, p)))
            jobs = [run_config(s, cmds) for s in form.get("serial", [])]
            return self._send(200, render(results=jobs, preview=preview, prefill=(a, p)))
        if path != "/run":
            return self._send(404, "not found", "text/plain")
        action = form.get("action", [""])[0]
        if action not in ACTIONS:
            return self._send(400, "unknown action", "text/plain")
        results = [run_job(s, action) for s in form.get("serial", [])]
        self._send(200, render(results))

    def log_message(self, fmt, *args):
        pass


def start(host="127.0.0.1", port=8080):
    load_schedules()
    srv = http.server.ThreadingHTTPServer((host, port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    threading.Thread(target=_scheduler_loop, daemon=True).start()
    return srv


def selftest():
    import nsp_handshake as H
    # Fake device: answers every request with one row (6 ints + text) and EOM.
    def make_device(serial):
        sess = None
        def send(msg):
            rid = struct.unpack_from(">I", msg, 20)[0]
            reply_row = W.encode_row([(W.T_INT, 0)] * 6 + [(W.T_STRING, b"set address trust a")])
            reply = W.build(W.PDU_GET_RES, rid,
                            [W.varbind(_CLI_OID, reply_row + W.EOM)])
            for f, _ in H.decode_frame(reply):
                sess.on_frame(f)
        sess = H.Session(send=send, devices={}, discover=True, log=lambda m: None)
        LIVE[serial] = sess
        return sess
    make_device("0123456789")
    job = run_job("0123456789", "addresses")
    assert JOBS[job]["ok"] and JOBS[job]["text"] == "set address trust a", JOBS[job]
    job = run_job("nope", "config")
    assert not JOBS[job]["ok"] and "not connected" in JOBS[job]["text"]
    NSP_SEEN["0123456789"] = "10.0.0.5"
    page = render([job])
    assert "value=backup" in render([run_job("0123456789", "addresses")])
    assert "name=serial value='0123456789'" in page and "select all" in page
    assert "value=config" in page and "value=policies" in page and "value=backup" in page
    # policies go through OID_POLICY_EXT_GET_ALL as a GET with DEVSN + INT args
    import nsp_handshake as H2
    import nsp_api
    oid = W.oid_of("OID_POLICY_EXT_GET_ALL")
    cols = nsp_api.API[oid]["setCols"]
    sample = {W.T_DEVSN: 123456789, W.T_INT: 7, W.T_DATETIME: 1700000000,
              W.T_STRING: b"allow-web"}
    seen = {}
    def send(msg):
        seen["pdu"] = msg[17]
        # varbind at 30: OID(4) | tag 03 | len32 | args (DEVSN 8B + INT 4B)
        seen["args"] = W.decode_rows([W.T_DEVSN, W.T_INT], msg[30 + 4 + 1 + 4:][:12])
        rid = struct.unpack_from(">I", msg, 20)[0]
        row = W.encode_row([(t, sample[t]) for t in cols])
        for f, _ in H2.decode_frame(W.build(W.PDU_GET_RES, rid,
                                            [W.varbind(oid, row + W.EOM)])):
            sess2.on_frame(f)
    sess2 = H2.Session(send=send, devices={}, discover=True, log=lambda m: None)
    LIVE["555"] = sess2
    job = run_job("555", "policies")
    assert JOBS[job]["ok"], JOBS[job]
    assert seen["pdu"] == W.PDU_GET_REQ, seen["pdu"]
    assert seen["args"] == [[555, 0]], seen["args"]
    assert JOBS[job]["text"].split("\t")[0] == "123456789", JOBS[job]["text"]
    assert "allow-web" in JOBS[job]["text"]
    # schedules and zip, redirected to a temp dir so real backups/ stays untouched
    import tempfile
    global BACKUP_DIR, SCHEDULE_FILE
    old = BACKUP_DIR, SCHEDULE_FILE
    BACKUP_DIR = pathlib.Path(tempfile.mkdtemp()) / "backups"
    SCHEDULE_FILE = BACKUP_DIR.parent / "schedules.json"
    try:
        job = run_job("0123456789", "backup")
        assert JOBS[job]["ok"] and JOBS[job]["saved"], JOBS[job]
        assert pathlib.Path(JOBS[job]["saved"]).read_text() == "set address trust a"
        sid = add_schedule(["0123456789"], 5, now=1000.0)
        assert SCHEDULES[sid]["next"] == 1000.0 + 300
        assert run_due(now=1100.0) == []                      # not due yet
        started = run_due(now=1300.0)                         # due: backs up the device
        assert len(started) == 1 and JOBS[started[0]]["ok"]
        assert SCHEDULES[sid]["next"] == 1300.0 + 300
        # device offline when due: it stays pending, then backs up when it connects
        delete_schedule(sid)                                  # only the device under test
        LIVE_SAVED = LIVE.pop("0123456789")
        sid2 = add_schedule(["0123456789"], 5, now=2000.0)
        assert run_due(now=2400.0) == [] and SCHEDULES[sid2]["pending"] == ["0123456789"]
        LIVE["0123456789"] = LIVE_SAVED                       # device connects
        assert len(flush_pending()) == 1 and SCHEDULES[sid2]["pending"] == []
        delete_schedule(sid2)
        z = zipfile.ZipFile(io.BytesIO(zip_backups()))
        names = z.namelist()
        assert len(names) == 1 and names[0].startswith("0123456789/"), names
        assert z.read(names[0]).decode() == "set address trust a"
        assert SCHEDULE_FILE.exists() and isinstance(json.loads(SCHEDULE_FILE.read_text()), dict)
        delete_schedule(sid); assert sid not in SCHEDULES
        try:
            add_schedule(["x"], 0); raise AssertionError("interval 0 accepted")
        except ValueError:
            pass
    finally:
        BACKUP_DIR, SCHEDULE_FILE = old
    # bulk objects: apply writes commands then saves; an error stops the device
    def fake(text):
        def send(msg):
            rid = struct.unpack_from(">I", msg, 20)[0]
            row = W.encode_row([(W.T_INT, 0)] * 6 + [(W.T_STRING, text.encode())])
            for f, _ in H.decode_frame(W.build(W.PDU_GET_RES, rid, [W.varbind(_CLI_OID, row + W.EOM)])):
                sess_f.on_frame(f)
        sess_f = H.Session(send=send, devices={}, discover=True, log=lambda m: None)
        return sess_f
    LIVE["700"] = fake("")
    j = run_config("700", ['set address "trust" "a" 10.0.0.1 255.255.255.255'])
    assert JOBS[j]["ok"] and "configuration saved" in JOBS[j]["text"], JOBS[j]
    LIVE["701"] = fake("Error: invalid keyword")
    j = run_config("701", ["set bogus", "set address \"trust\" \"b\" 10.0.0.2 255.255.255.255"])
    assert not JOBS[j]["ok"] and "ERR" in JOBS[j]["text"] and "saved" not in JOBS[j]["text"]
    assert JOBS[j]["text"].count("\n") == 0          # stopped at the first error
    del LIVE["700"], LIVE["701"]
    html_page = render(preview=config_gen.build("trust, x, 10.9.9.9", "p1, trust, untrust, x, any"),
                       prefill=("trust, x, 10.9.9.9", "p1, trust, untrust, x, any"))
    assert "Preview" in html_page and "set policy name" in html_page and "formaction=/config/apply" in html_page
    print("web selftest OK")


if __name__ == "__main__":
    selftest()
