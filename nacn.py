"""NACN phone-home (device registration) codec + auto-accept listener.

Reverse-engineered from backend.jar com.netscreen.nacn:
  PhoneHomeManager.run      listens on TCP 11122
  PhoneHomeManagerThread    reads 8-byte header, then packetSize body bytes
  BasicTLVProtocol          getPacketHeader / getPacketLength / createTLV / getTLV
  PhoneHomeProtocol         decodeDeviceRegistrationInfo, encodeDeviceRegistrationStatus,
                            getDeviceRegStatus, getDeviceRegStatusMessage, encodeErrorPackage
  NacnManager.deviceRegistration   status codes and messages
All integers big-endian.

Request (device -> server):
  header  01 01 00 00 | u32 body_len
  body    u32 1 (version) | u32 body_len (inferred) |
          TLV 0x7001 password | TLV 0x7002 serial | TLV 0x7003 policy domain
  TLV     u32 type | u32 len | value
Reply (server -> device):
  header  01 01 00 00 | u32 body_len
  body    TLV 0x0002 { TLV 0x8004 status(u32) | TLV 0x7005 message }

Status (NacnManager): 1 NS_NACN_SUCCESS, 2 NS_NACN_UPDATE_SUCCESS, 3 AUTH_FAILURE,
4 DEVICE_NOT_FOUND, 6 BAD_IP_ADDRESS, -1 general error.
Unverified: whether body[4:8] is the body length; the device's reaction to the reply.
"""
import socket, struct, threading

PORT = 11122
HDR = b"\x01\x01\x00\x00"
T_VERSION, T_PASSWORD, T_SERIAL, T_DOMAIN = 1, 0x7001, 0x7002, 0x7003
T_REPLY, T_STATUS, T_MESSAGE = 0x0002, 0x8004, 0x7005
ST_SUCCESS, ST_UPDATE, ST_AUTH, ST_NOT_FOUND, ST_BAD_IP, ST_ERROR = 1, 2, 3, 4, 6, -1


def tlv(t, value: bytes) -> bytes:
    return struct.pack(">II", t, len(value)) + value


def header(body: bytes) -> bytes:
    return HDR + struct.pack(">I", len(body))


def parse_header(h: bytes) -> int:
    """Return body length from the 8-byte header; raise if not NACN."""
    if len(h) != 8 or h[0] != 1:
        raise ValueError("not a NACN header")
    return struct.unpack_from(">I", h, 4)[0]


def parse_request(body: bytes) -> dict:
    if struct.unpack_from(">I", body, 0)[0] != T_VERSION:
        raise ValueError("bad NACN version")
    fields, pos = {}, 8
    names = {T_PASSWORD: "password", T_SERIAL: "serial", T_DOMAIN: "domain"}
    for want in (T_PASSWORD, T_SERIAL, T_DOMAIN):
        t, n = struct.unpack_from(">II", body, pos)
        if t != want:
            raise ValueError("expected field %#x, got %#x" % (want, t))
        fields[names[t]] = body[pos + 8:pos + 8 + n].decode("latin-1")
        pos += 8 + n
    return fields


def build_reply(status: int, message: str) -> bytes:
    inner = tlv(T_STATUS, struct.pack(">i", status)) + tlv(T_MESSAGE, message.encode())
    body = tlv(T_REPLY, inner)
    return header(body) + body


def selftest():
    # Build a request per the layout above and parse it back.
    fields = tlv(T_PASSWORD, b"pw") + tlv(T_SERIAL, b"0123456789") + tlv(T_DOMAIN, b"dom1")
    body = struct.pack(">II", T_VERSION, 8 + len(fields)) + fields
    h = header(body)
    assert parse_header(h) == len(body)
    assert parse_request(body) == {"password": "pw", "serial": "0123456789", "domain": "dom1"}
    r = build_reply(ST_SUCCESS, "NACN: ok")
    assert parse_header(r[:8]) == len(r) - 8
    assert r[8:12] == b"\x00\x00\x00\x02" and r[16:20] == b"\x00\x00\x80\x04", r.hex()
    print("nacn selftest OK")


def serve(host, registry: dict, log=print):
    """Auto-accept every device: any password, any domain. registry: serial -> ip."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, PORT))
    srv.listen(5)
    log(f"[*] NACN phone-home listener on {host}:{PORT} (auto-accept)")
    while True:
        conn, addr = srv.accept()
        try:
            with conn:
                blen = parse_header(_readn(conn, 8))
                req = parse_request(_readn(conn, blen))
                status = ST_UPDATE if req["serial"] in registry else ST_SUCCESS
                registry[req["serial"]] = addr[0]
                log(f"[+] NACN {addr[0]} serial={req['serial']} domain={req['domain']} -> {status}")
                conn.sendall(build_reply(status, f"NACN: registered device {req['serial']}"))
        except (ValueError, struct.error, ConnectionError) as e:
            log(f"[!] NACN from {addr[0]}: {e}")


def _readn(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("short read")
        buf += chunk
    return buf


def start(host, registry, log=print):
    threading.Thread(target=serve, args=(host, registry, log), daemon=True).start()


if __name__ == "__main__":
    selftest()
