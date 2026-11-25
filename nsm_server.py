#!/usr/bin/env python3
"""NSM discovery server — TLS listener that captures the raw NSP byte stream
from a ScreenOS device so the frame format can be pinned (see NSP-protocol.md).

This is step 1 of reimplementing NSM: terminate TLS, log every byte a real SSG
sends after the handshake, and take a best-effort guess at the frame header.
It does NOT yet speak NSP back — it listens, dumps, and self-checks the parser.

Point a test device at it:
    set ssl ...                       (leave cert-subj/ca-hash UNSET to bootstrap)
    set nsm server primary <this-host> port 7800
    set nsm init id <id> ; set nsm init otp <otp> ; set nsm enable

Run:
    ./start_nsm.sh                   # listen on the 5 NSP ports (15400-15404), TLS, log to ./captures/
    python3 nsm_server.py --ports 7800   # one port instead
    python3 nsm_server.py --selftest # parser self-check, no network

Ports: NSP_COMMUNICATION_PORT_{DEVICE,GLOBAL,GLOBAL_PRO,ADMIN_TOOL,RTMS} = 15400..15404
(NSPConstants.class in nslib.jar). Device phone-home uses DEVICE (15400).
"""
import argparse, datetime, os, pathlib, socket, ssl, struct, subprocess, sys, threading

NSP_PORTS = [15400, 15401, 15402, 15403, 15404]
import nsp_wire as W
from nsp_handshake import Session, Device, decode_frame
import web

HERE = pathlib.Path(__file__).resolve().parent
CAP_DIR = HERE / "captures"
CERT = HERE / "server.pem"


def ensure_cert():
    """Self-signed cert for bootstrap. ponytail: shell out to openssl instead of
    adding the `cryptography` dep for a one-off dev cert."""
    if CERT.exists():
        return
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(CERT), "-out", str(CERT), "-days", "3650",
         "-subj", "/CN=nsm-dev-server"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(f"[+] generated self-signed cert {CERT}")


def hexdump(b, width=16):
    out = []
    for i in range(0, len(b), width):
        chunk = b[i:i + width]
        hexs = " ".join(f"{x:02x}" for x in chunk)
        text = "".join(chr(x) if 32 <= x < 127 else "." for x in chunk)
        out.append(f"  {i:08x}  {hexs:<{width*3}} {text}")
    return "\n".join(out)


def guess_frames(buf):
    """Log every complete NSP message in buf, decoded with the confirmed layout."""
    for msg in W.split_stream(buf):
        try:
            m = W.parse(msg)
        except ValueError as e:
            print(f"    [bad NSP message] {e}")
            continue
        vbs = ", ".join(f"oid={o:#010x} tag={t} len={len(v)}" for o, t, v in m["varbinds"])
        print(f"    [NSP pdu={m['pdu']} rid={m['request_id']} len={m['length']} "
              f"err={m['error_status']}/{m['error_index']}] {vbs}")


def serve(host, port, devices=None, discover=True):
    ensure_cert()
    CAP_DIR.mkdir(exist_ok=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(CERT))
    # ponytail: permissive on purpose — old ScreenOS offers legacy TLS/ciphers.
    # Loosen so the handshake even completes; tighten once you know what it speaks.
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(5)
    print(f"[*] NSM discovery server on {host}:{port} (TLS). Ctrl-C to stop.")
    while True:
        raw, addr = srv.accept()
        ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        cap = CAP_DIR / f"{addr[0]}-{ts}.bin"
        print(f"\n[+] TCP from {addr[0]}:{addr[1]} -> {cap.name}")
        try:
            conn = ctx.wrap_socket(raw, server_side=True)
            print(f"    TLS OK: {conn.version()} {conn.cipher()}")
        except ssl.SSLError as e:
            print(f"    TLS FAILED: {e}  (device cert policy? cipher? check `get event`)")
            raw.close()
            continue
        # One session per connection. discover=True auto-accepts the device so the
        # handshake proceeds for observation; pass a real `devices` map to enforce.
        sess = Session(send=conn.sendall, devices=devices if devices is not None else {},
                       discover=discover, log=lambda m: print(f"   {m}"),
                       on_device=lambda serial, s, ip=addr[0]: (
                           web.LIVE.__setitem__(serial, s), web.NSP_SEEN.__setitem__(serial, ip)))
        with open(cap, "wb") as f, conn:
            buf = b""           # unparsed tail (partial frame)
            while True:
                try:
                    chunk = conn.recv(4096)
                except ssl.SSLError as e:
                    print(f"    recv error: {e}")
                    break
                if not chunk:
                    print("    device closed connection")
                    break
                f.write(chunk); f.flush()           # raw capture always, for RE
                print(f"    +{len(chunk)} bytes:")
                print(hexdump(chunk))
                buf += chunk
                guess_frames(buf)                   # header hypothesis, logged
                # Feed complete frames to the handshake responder. If the codec
                # hypothesis is wrong this yields nothing (raw capture still saved).
                consumed = 0
                for frame, n in decode_frame(buf):
                    sess.on_frame(frame)
                    consumed += n
                buf = buf[consumed:]
                if sess.state.name == "CLOSED":
                    print("    session closed by responder")
                    break
        for serial, s in list(web.LIVE.items()):   # drop the live session on disconnect
            if s is sess:
                del web.LIVE[serial]


def selftest():
    W.selftest()
    print("selftest OK (nsp_wire layout; handshake state logic via nsp_handshake)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--ports", default=",".join(map(str, NSP_PORTS)),
                    help="comma-separated listen ports (default: all NSP ports)")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        selftest()
    else:
        ensure_cert()  # once, before threads race to create it
        registry = {}  # shared across ports and connections: auto-added devices persist
        import nacn
        nacn.start(a.host, web.NACN_REG)  # phone-home registration on TCP 11122 (auto-accept)
        web.start("127.0.0.1", 8080)      # device list + config/address/policy downloads
        for p in (int(x) for x in a.ports.split(",")):
            threading.Thread(target=serve, args=(a.host, p),
                             kwargs={"devices": registry, "discover": True},
                             daemon=True).start()
        try:
            threading.Event().wait()  # block until Ctrl-C
        except KeyboardInterrupt:
            print("\n[*] bye")
