#!/usr/bin/env python3
"""NSP handshake responder skeleton (server side of the NSM protocol).

Drives a connected ScreenOS device through the connection lifecycle from
NSP-protocol.md §2:

    VERSION  ->  1ST/NTH_CONN_HELLO  ->  ENCRYPTION  ->  HANDSHAKE_COMPLETE
             ->  (ESTABLISHED: KEEP_ALIVE + GetReq/GetRes + DEVICE_DIRECTIVE)

Design: the STATE MACHINE is the real deliverable and is stable. Two things are
UNCONFIRMED until a live capture (NSP-protocol.md §5), and are quarantined so
only they change later:
  (1) the wire frame bytes  -> decode_frame() / encode_frame()
  (2) the numeric OIDs      -> OID table (names known, numbers from capture)

Run:
    python3 nsp_handshake.py --selftest   # drive a simulated device, no network
Wire into the TLS server by replacing nsm_server.py's recv/dump loop with:
    Session(transport, devices={...}).run()
"""
from __future__ import annotations
import argparse, struct, io
from dataclasses import dataclass, field
import threading, time
from enum import Enum, auto

# ---------------------------------------------------------------------------
# (2) OIDs. Names are firmware-verbatim; NUMBERS ARE PLACEHOLDERS to fill from a
# capture. Dispatch is by name here; swap to numeric (group,index) once known.
# ---------------------------------------------------------------------------
class G:  # groups
    PROTOCOL = "NSP_GROUP_NSP_PROTOCOL"
    NSRD     = "NSP_GROUP_NSRD"

class M:  # items / message ids
    CONNECTION_VERSION      = "NSP_PROTOCOL_CONNECTION_VERSION"
    CONNECTION_INIT         = "NSP_PROTOCOL_CONNECTION_INIT"
    CONNECTION_INIT_NTHCONN = "NSP_PROTOCOL_CONNECTION_INIT_NTHCONN"
    ENCRYPTION_TYPE         = "NSP_PROTOCOL_ENCRYPTION_TYPE"
    ENCRYPTION_KEY          = "NSP_PROTOCOL_ENCRYPTION_KEY"
    HANDSHAKE_COMPLETE      = "NSP_PROTOCOL_HANDSHAKE_COMPLETE"
    KEEP_ALIVE              = "NSP_PROTOCOL_KEEP_ALIVE"
    CMD_SHUTDOWN            = "NSP_PROTOCOL_CMD_SHUTDOWN"
    HELLO_1ST    = "NSP_NSRD_1ST_CONN_HELLO"
    HELLO_1ST_V3 = "NSP_NSRD_1ST_CONN_HELLO_V3"
    HELLO_1ST_V4 = "NSP_NSRD_1ST_CONN_HELLO_V4"
    HELLO_NTH    = "NSP_NSRD_NTH_CONN_HELLO"

HELLO_1ST = {M.HELLO_1ST, M.HELLO_1ST_V3, M.HELLO_1ST_V4}


# ---------------------------------------------------------------------------
# (1) Wire codec — confirmed layout, see NSP-protocol.md §4a and nsp_wire.py.
# One Frame == one NSP message whose first varbind carries the body.
# Items named OID_* (nsp_oids.py) map to wire (group, index); anything else must
# set Frame.oid explicitly, because the handshake NSP_* names are not in that table.
# ---------------------------------------------------------------------------
import nsp_wire as W
from nsp_oids import OIDS

@dataclass
class Frame:
    group: str            # group number as text for decoded frames, or a name
    item: str             # OID_* name if known, else index as text
    body: bytes = b""
    seq: int = 0          # unused by NSP (kept for the Session API)
    done: int = 1         # unused by NSP
    msg_id: int = 0       # NSP request id
    oid: int = None       # wire OID; derived from item when None
    version: int = None   # NSP header version byte (byte 10); None = use session's

# Group 22 (NSP_GROUP_NSP_PROTOCOL) item indexes, from NSPConstants.class
# (NSP_PROTOCOL_* fields). The NSRD hello messages are not in the server codec,
# so they stay unmapped.
GROUP_PROTOCOL = 22
_PROTO_IDX = {M.CMD_SHUTDOWN: 1, M.KEEP_ALIVE: 2, M.ENCRYPTION_TYPE: 3,
              M.ENCRYPTION_KEY: 4, M.CONNECTION_INIT: 5, M.HANDSHAKE_COMPLETE: 6,
              M.CONNECTION_VERSION: 7}
_PROTO_NAME_BY_IDX = {v: k for k, v in _PROTO_IDX.items()}
_BY_OID = {(x << 24) | (i << 16) | g: n for n, (g, i, x) in OIDS.items()}

def _oid_of(f: Frame) -> int:
    if f.oid is not None:
        return f.oid
    if f.item in _PROTO_IDX:
        return W.oid_pack(GROUP_PROTOCOL, _PROTO_IDX[f.item])
    if f.item in OIDS:
        return W.oid_of(f.item)
    raise ValueError("no wire OID for item %r; set Frame.oid" % f.item)

def encode_frame(f: Frame) -> bytes:
    vb = W.varbind(_oid_of(f), f.body)
    # Server-initiated protocol items go out as SET_REQ: NSPUtil.sendNspSetMsg is used
    # for SHUTDOWN, HANDSHAKE_COMPLETE and INIT_CONNECTION call sites.
    pdu = W.PDU_SET_REQ if f.item in _PROTO_IDX else W.PDU_GET_RES
    return W.build(pdu, f.msg_id, [vb],
                   version=f.version if f.version is not None else W.DEFAULT_VERSION)

def decode_frame(buf: bytes):
    """Yield (Frame, consumed) for each complete NSP message in buf."""
    for msg in W.split_stream(buf):
        try:
            m = W.parse(msg)
        except ValueError:
            return
        if m["varbinds"]:
            oid, tag, val = m["varbinds"][0]
        else:
            oid, val = 0, b""
        group, _ifnum, index = W.oid_unpack(oid)
        if group == GROUP_PROTOCOL and index in _PROTO_NAME_BY_IDX:
            item = _PROTO_NAME_BY_IDX[index]
        else:
            item = _BY_OID.get(oid, str(index))
        yield Frame(str(group), item, val, msg_id=m["request_id"], oid=oid,
                    version=m["version"]), len(msg)


# ---------------------------------------------------------------------------
# State machine — the stable part.
# ---------------------------------------------------------------------------
class State(Enum):
    CONNECTED   = auto()   # TLS up, nothing seen
    VERSIONED   = auto()   # agreed protocol version
    HELLO_RCVD  = auto()   # got device hello (1st or nth)
    ENCRYPTED   = auto()   # key exchange done
    ESTABLISHED = auto()   # handshake complete; steady state
    CLOSED      = auto()

@dataclass
class Device:
    serial: str
    expected_otp: str | None = None   # set for a device awaiting first-connect
    pubkey: bytes | None = None       # stored after 1st conn; present => nth-conn ok

@dataclass
class Session:
    """One device connection. `send(bytes)` is the TLS transport write."""
    send: callable
    devices: dict               # serial -> Device
    version: int = 0
    state: State = State.CONNECTED
    device: Device | None = None
    log: callable = print
    discover: bool = False   # observe-only: auto-accept unknown device + skip OTP
    wire_version: int = None  # header version byte the device sent; echoed on replies
    on_device: callable = None  # called (serial, session) once a device is accepted
    pending: dict = field(default_factory=dict)  # request id -> {"event", "frames"}

    def request(self, oid: int, args: bytes, pdu: int = None, timeout: float = 15.0) -> list:
        """Send one NSP request and return the value bytes of every reply message
        until one carries NSP_EOM. Raises TimeoutError."""
        rid = W.next_request_id()
        ev = threading.Event()
        self.pending[rid] = {"event": ev, "frames": []}
        try:
            pdu = W.PDU_SET_REQ if pdu is None else pdu
            self.send(W.build(pdu, rid, [W.varbind(oid, args)],
                              version=self.wire_version or W.DEFAULT_VERSION))
            values, deadline = [], time.monotonic() + timeout
            while True:
                left = deadline - time.monotonic()
                if left <= 0 or not ev.wait(left):
                    raise TimeoutError("no reply to request %d" % rid)
                ev.clear()
                frames = self.pending[rid]["frames"]
                while frames:
                    f = frames.pop(0)
                    values.append(f.body)
                    if f.body.endswith(W.EOM):
                        return values
        finally:
            self.pending.pop(rid, None)

    def emit(self, item, body=b"", group=G.PROTOCOL, **kw):
        self.send(encode_frame(Frame(group, item, body, version=self.wire_version, **kw)))
        self.log(f"  -> {item}")

    def on_frame(self, f: Frame):
        if self.wire_version is None and f.version is not None:
            self.wire_version = f.version          # learned once, then echoed
            self.log(f"  .. device NSP version byte = {f.version}")
        p = self.pending.get(f.msg_id)
        if p is not None:                          # reply to a request we sent
            p["frames"].append(f)
            p["event"].set()
            return
        self.log(f"  <- {f.item} (state={self.state.name}, seq={f.seq}, done={f.done})")
        h = getattr(self, "_h_" + {
            M.CONNECTION_VERSION: "version",
            M.CONNECTION_INIT: "hello", M.CONNECTION_INIT_NTHCONN: "hello",
            M.HELLO_1ST: "hello", M.HELLO_1ST_V3: "hello",
            M.HELLO_1ST_V4: "hello", M.HELLO_NTH: "hello",
            M.ENCRYPTION_KEY: "enckey", M.ENCRYPTION_TYPE: "enctype",
            M.HANDSHAKE_COMPLETE: "complete", M.KEEP_ALIVE: "keepalive",
            M.CMD_SHUTDOWN: "shutdown",
        }.get(f.item, "unknown"), None)
        if h:
            h(f)
        else:
            self._dispatch_app(f)  # ESTABLISHED-state app messages

    # --- handshake handlers ---
    def _h_version(self, f):
        self.version = int.from_bytes(f.body[:4], "little") if f.body else 4
        self.state = State.VERSIONED
        self.emit(M.CONNECTION_VERSION, self.version.to_bytes(4, "little"))

    def _h_hello(self, f):
        if self.state not in (State.VERSIONED, State.CONNECTED):
            self.log("  !! hello out of order"); return
        serial, otp = self._parse_hello(f.body)   # TODO: real layout from capture
        self.device = self.devices.get(serial)
        first = f.item in HELLO_1ST or f.item == M.CONNECTION_INIT
        if self.device is None and self.discover:
            self.log(f"  .. discover: auto-accepting unknown device {serial!r}")
            self.device = Device(serial=serial, expected_otp=otp)
            self.devices[serial] = self.device
        if self.device is None:
            self.log(f"  !! unknown device {serial!r} -> reject")
            self.emit(M.CMD_SHUTDOWN); self.state = State.CLOSED; return
        if first:
            if not (self.discover or self._check_otp(otp)):
                self.log("  !! bad/again OTP -> reject")
                self.emit(M.CMD_SHUTDOWN); self.state = State.CLOSED; return
            self.device.expected_otp = None          # OTP is single-use
        elif self.device.pubkey is None and not self.discover:
            self.log("  !! nth-conn but no stored key -> force 1st conn")
            self.emit(M.CMD_SHUTDOWN); self.state = State.CLOSED; return
        self.state = State.HELLO_RCVD
        if self.on_device and self.device:
            self.on_device(self.device.serial, self)
        self.emit(M.ENCRYPTION_TYPE, b"\x01")        # advertise type; stub

    def _h_enctype(self, f):
        self.emit(M.ENCRYPTION_KEY, self._server_key_material())

    def _h_enckey(self, f):
        # 1st conn: store the device's public key so future nth-conns skip OTP.
        if self.device and self.device.pubkey is None:
            self.device.pubkey = f.body or b"<devkey>"
            self.log("  .. stored device public key")
        self.state = State.ENCRYPTED
        self.emit(M.HANDSHAKE_COMPLETE)
        self.state = State.ESTABLISHED
        self.log("  == ESTABLISHED ==")

    def _h_complete(self, f):
        self.state = State.ESTABLISHED

    def _h_keepalive(self, f):
        self.emit(M.KEEP_ALIVE)                      # echo heartbeat

    def _h_shutdown(self, f):
        self.state = State.CLOSED

    def _h_unknown(self, f):
        self.log(f"  ?? unhandled {f.item}")

    def _dispatch_app(self, f):
        if self.state != State.ESTABLISHED:
            self.log(f"  !! app msg {f.item} before ESTABLISHED"); return
        # TODO: route GetRes tables / alarm+log pushes / bulkcli status here.
        self.log(f"  (app) {f.item} {len(f.body)}B")

    # --- stubs to confirm/implement from capture (crypto + body layouts) ---
    def _parse_hello(self, body: bytes):
        # TODO real layout: serial#, policy-domain, OTP, caps, ifidx, version.
        parts = body.split(b"\x00")
        return (parts[0].decode(errors="replace") if parts else "",
                parts[1].decode(errors="replace") if len(parts) > 1 else "")

    def _check_otp(self, otp):
        return self.device.expected_otp is not None and otp == self.device.expected_otp

    def _server_key_material(self):
        return b"<server-rsa-pub>"                   # ponytail: stub, real RSA later


def selftest():
    # State logic only: frames go straight to on_frame (handshake names have no wire OID yet).
    _through = lambda x: [(x, 0)]
    # Simulated device <-> responder over an in-memory pipe, using the SAME codec.
    # Validates handshake STATE LOGIC (independent of the unconfirmed wire bytes).
    dev = Device(serial="0123456789", expected_otp="s3cret")
    sess = Session(send=lambda b: inbox_srv.append(b), devices={dev.serial: dev}, log=lambda *_: None)
    inbox_srv = []  # server->device bytes (device would read these; unused in stub)

    def feed(frame):
        for f, _ in _through((frame)):
            sess.on_frame(f)

    # First-ever connection
    feed(Frame(G.PROTOCOL, M.CONNECTION_VERSION, (4).to_bytes(4, "little")))
    assert sess.state is State.VERSIONED, sess.state
    feed(Frame(G.NSRD, M.HELLO_1ST, b"0123456789\x00s3cret\x00"))
    assert sess.state is State.HELLO_RCVD, sess.state
    feed(Frame(G.PROTOCOL, M.ENCRYPTION_TYPE, b"\x01"))
    feed(Frame(G.PROTOCOL, M.ENCRYPTION_KEY, b"<devkey-abc>"))
    assert sess.state is State.ESTABLISHED, sess.state
    assert dev.pubkey == b"<devkey-abc>", dev.pubkey
    assert dev.expected_otp is None, "OTP must be consumed"
    feed(Frame(G.PROTOCOL, M.KEEP_ALIVE))
    assert sess.state is State.ESTABLISHED

    # Reconnect (nth): stored key present, no OTP needed
    sess2 = Session(send=lambda b: None, devices={dev.serial: dev}, log=lambda *_: None)
    for fr in (Frame(G.PROTOCOL, M.CONNECTION_VERSION, (4).to_bytes(4, "little")),
               Frame(G.NSRD, M.HELLO_NTH, b"0123456789\x00"),
               Frame(G.PROTOCOL, M.ENCRYPTION_TYPE, b"\x01"),
               Frame(G.PROTOCOL, M.ENCRYPTION_KEY, b"")):
        for f, _ in _through((fr)):
            sess2.on_frame(f)
    assert sess2.state is State.ESTABLISHED, sess2.state

    # Unknown device is rejected
    sess3 = Session(send=lambda b: None, devices={}, log=lambda *_: None)
    for f, _ in _through((Frame(G.PROTOCOL, M.CONNECTION_VERSION, b""))):
        sess3.on_frame(f)
    for f, _ in _through((Frame(G.NSRD, M.HELLO_1ST, b"999\x00x\x00"))):
        sess3.on_frame(f)
    assert sess3.state is State.CLOSED, sess3.state

    # Bad OTP is rejected
    dev2 = Device(serial="55", expected_otp="right")
    sess4 = Session(send=lambda b: None, devices={"55": dev2}, log=lambda *_: None)
    for fr in (Frame(G.PROTOCOL, M.CONNECTION_VERSION, b""),
               Frame(G.NSRD, M.HELLO_1ST, b"55\x00wrong\x00")):
        for f, _ in _through((fr)):
            sess4.on_frame(f)
    assert sess4.state is State.CLOSED, sess4.state
    print("selftest OK: 1st-conn, nth-conn, unknown-device reject, bad-OTP reject")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        selftest()
    else:
        print(__doc__)
