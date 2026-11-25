"""NSP wire codec. Byte layout taken from the server's own bytecode (nslib.jar):
  NSPProtocol.NSPCreateRequestHeader / SetNspEofAndLength / SetNspIntegerIdAndOid,
  NSPProtocol.getRequestPDU / NspGet{ProtocolType,Version,EncryptionType},
  NSPMessageParser.parseNspMessage / ParseNspPdu, LibUtil.fetchInt/putInt (big-endian).

Message (all integers big-endian):
  [0]      0x01
  [1..4]   u32 total message length (includes trailing terminator)
  [5..7]   TLV(02 01 proto)        proto = 2 (NSP)
  [8..10]  TLV(02 01 version)
  [11..13] TLV(02 01 encryption)   0 = none
  [14..16] TLV(02 01 reserved)     0
  [17]     pdu type: 112 GET_REQ, 113 GET_RES, 114 SET_REQ
  [18..23] TLV(02 04 request_id)
  [24..26] TLV(02 01 error_status)
  [27..29] TLV(02 01 error_index)
  [30..]   varbinds: u32 OID, then value TLV (02 len8 bytes | 03 len32 bytes | none)
  end      u32 0 (OID 0 terminates the varbind list)

NOT verified against a live device: the version value a real SSG sends, and
the body semantics of each GET/SET group (see nsp_oids.py for OID numbers).
"""
import struct

from nsp_oids import OIDS

PDU_GET_REQ, PDU_GET_RES, PDU_SET_REQ = 112, 113, 114
PROTO_NSP = 2
HDR_LEN, PDU_HDR_END = 17, 30          # NSP_HEADER_SIZE, NSP_HEADER_AND_PDU_SIZE
TAG_INT, TAG_STR = 2, 3
EOM = struct.pack(">I", 0xFF77FF77)   # NSP_EOM, ends a multi-message reply

_rid = 0                                # NSPProtocol.requestId counter: skips 0 on wrap


def oid_pack(group, index, ifnum=0):
    """NSPoid.getNSPoid(): ifIndex<<24 | ifNum<<16 | group (group is 16-bit)."""
    return ((index & 0xFF) << 24) | ((ifnum & 0xFF) << 16) | (group & 0xFFFF)


def oid_unpack(v):
    return v & 0xFFFF, (v >> 16) & 0xFF, (v >> 24) & 0xFF   # group, ifnum, index


def oid_of(name):
    g, n, i = OIDS[name]
    return oid_pack(g, i, n)


def next_request_id():
    global _rid
    rid, _rid = _rid, (_rid + 1) & 0xFFFFFFFF
    if _rid == 0:
        _rid = 1
    return rid


def tlv_int8(v):
    return bytes([TAG_INT, 1, v & 0xFF])


def varbind(oid, value=None):
    """value: None (OID only, as in a bare GET), bytes -> tag 3 octet string,
    int -> tag 2 with 4-byte payload (as SetNspIntegerIdAndOid writes it)."""
    out = struct.pack(">I", oid)
    if value is None:
        return out
    if isinstance(value, int):
        return out + bytes([TAG_INT, 4]) + struct.pack(">i", value)
    return out + bytes([TAG_STR]) + struct.pack(">I", len(value)) + value


DEFAULT_VERSION = 5   # used only when no device version is known yet (unverified)

def build(pdu, request_id, varbinds=(), version=DEFAULT_VERSION, encryption=0):
    body = bytearray([0x01, 0, 0, 0, 0])
    body += tlv_int8(PROTO_NSP) + tlv_int8(version) + tlv_int8(encryption) + tlv_int8(0)
    body += bytes([pdu])
    body += bytes([TAG_INT, 4]) + struct.pack(">I", request_id)
    body += tlv_int8(0) + tlv_int8(0)          # error_status, error_index
    assert len(body) == PDU_HDR_END
    for vb in varbinds:
        body += vb
    body += b"\0\0\0\0"                        # OID 0 terminator
    struct.pack_into(">I", body, 1, len(body))
    return bytes(body)


def parse(buf):
    """Mirror of parseNspMessage + ParseNspPdu. Returns a dict."""
    if len(buf) < PDU_HDR_END or buf[0] != 0x01:
        raise ValueError("not an NSP message")
    (ln,) = struct.unpack_from(">I", buf, 1)
    if not (PDU_HDR_END <= ln <= len(buf)):
        raise ValueError("bad length %d" % ln)
    msg = {"length": ln, "proto": buf[7], "version": buf[10],
           "encryption": buf[13], "pdu": buf[17],
           "request_id": struct.unpack_from(">I", buf, 20)[0],
           "error_status": buf[26], "error_index": buf[29], "varbinds": []}
    pos = PDU_HDR_END
    while pos + 4 <= ln:
        (oid,) = struct.unpack_from(">I", buf, pos)
        pos += 4
        if oid == 0:
            break
        tag = buf[pos]
        if tag == TAG_INT:
            n = buf[pos + 1]; val = buf[pos + 2:pos + 2 + n]; pos += 2 + n
        elif tag == TAG_STR:
            (n,) = struct.unpack_from(">I", buf, pos + 1)
            val = buf[pos + 5:pos + 5 + n]; pos += 5 + n
        else:  # ParseNspPdu: any other tag (incl. 0) = no value, pos not advanced
            msg["varbinds"].append((oid, 0, b""))
            continue
        msg["varbinds"].append((oid, tag, bytes(val)))
    return msg


def split_stream(data):
    """Yield whole messages from a byte stream (length is at offset 1)."""
    while len(data) >= 5:
        (ln,) = struct.unpack_from(">I", data, 1)
        if ln < PDU_HDR_END or ln > len(data):
            break
        yield data[:ln]
        data = data[ln:]


# Typed values inside a response row (NSPProtocol.AddScalarListItems, big-endian).
# Columns are concatenated in arrSetReqType order; no per-value tag.
T_BYTE, T_SHORT, T_INT, T_LONG, T_STRING, T_BYTES, T_DATETIME, T_DEVSN = range(8)

# NSPProtocol.AddScalarListItems: DATETIME is sent as unix_ts - TIMESTAMP_CONSTANT
# when ConnectionIntf.convertTimestamp() is true (set after device auth, SmeApiDc).
# DEVSN is sent as an 8-byte long: convertDevSerialNum is never set in the shipped jars.
TIMESTAMP_CONSTANT = 852076800   # 1997-01-01 UTC (NSPProtocol constant pool #84)

def encode_value(t, v, convert_ts=False):
    if t == T_BYTE: return bytes([v & 0xFF])
    if t == T_SHORT: return struct.pack(">h", v)
    if t == T_DATETIME: return struct.pack(">i", v - TIMESTAMP_CONSTANT if convert_ts else v)
    if t == T_INT: return struct.pack(">i", v)
    if t == T_LONG: return struct.pack(">q", v)
    if t == T_DEVSN and isinstance(v, int): return struct.pack(">q", v)
    if t in (T_STRING, T_BYTES): return struct.pack(">I", len(v)) + v
    raise ValueError("bad type %r" % t)

def decode_value(t, buf, pos, convert_ts=False):
    """Return (value, new_pos)."""
    if t == T_BYTE: return buf[pos], pos + 1
    if t == T_SHORT: return struct.unpack_from(">h", buf, pos)[0], pos + 2
    if t == T_DATETIME:
        v = struct.unpack_from(">i", buf, pos)[0]
        return (v + TIMESTAMP_CONSTANT if convert_ts else v), pos + 4
    if t == T_INT: return struct.unpack_from(">i", buf, pos)[0], pos + 4
    if t == T_LONG: return struct.unpack_from(">q", buf, pos)[0], pos + 8
    if t in (T_STRING, T_BYTES):
        (n,) = struct.unpack_from(">I", buf, pos)
        return bytes(buf[pos + 4:pos + 4 + n]), pos + 4 + n
    if t == T_DEVSN: return struct.unpack_from(">q", buf, pos)[0], pos + 8
    raise ValueError("bad type %r" % t)

def encode_row(cols):
    """cols: [(type, value), ...] -> bytes, columns concatenated (no tags)."""
    return b"".join(encode_value(t, v) for t, v in cols)

def decode_rows(types, buf):
    """Decode back-to-back rows that all have the same column types. Trailing
    NSP_EOM (0xFF77FF77) is ignored."""
    if buf.endswith(EOM):
        buf = buf[:-4]
    rows, pos = [], 0
    while pos < len(buf):
        row = []
        for t in types:
            v, pos = decode_value(t, buf, pos)
            row.append(v)
        rows.append(row)
    return rows

def selftest():
    # GET_REQ for OID_DEV_INFO (group 5, index 1), request id 0x2A, version 5
    oid = oid_of("OID_DEV_INFO")
    assert oid == 0x01000005, hex(oid)
    msg = build(PDU_GET_REQ, 0x2A, [varbind(oid)])
    exp = (b"\x01\x00\x00\x00\x26"                     # 0x26 = 38 bytes
           b"\x02\x01\x02" b"\x02\x01\x05" b"\x02\x01\x00" b"\x02\x01\x00"
           b"\x70"                                      # GET_REQ
           b"\x02\x04\x00\x00\x00\x2a"
           b"\x02\x01\x00" b"\x02\x01\x00"
           b"\x01\x00\x00\x05" b"\x00\x00\x00\x00")
    assert msg == exp, msg.hex()
    p = parse(msg)
    assert p["pdu"] == PDU_GET_REQ and p["request_id"] == 0x2A
    assert p["varbinds"] == [(oid, 0, b"")], p["varbinds"]
    # SET_REQ with int and string payloads round-trips
    s = build(PDU_SET_REQ, 7, [varbind(oid_of("OID_DEVICE_DIRECTIVE_CLI"), b"get config"),
                               varbind(oid_of("OID_DEV_SAVE_CONFIGURATION"), 3)])
    q = parse(s)
    assert q["pdu"] == PDU_SET_REQ and q["request_id"] == 7
    assert q["varbinds"][0] == (oid_of("OID_DEVICE_DIRECTIVE_CLI"), TAG_STR, b"get config")
    assert q["varbinds"][1][2] == struct.pack(">i", 3)
    assert list(split_stream(msg + s)) == [msg, s]
    # typed row values: encode then decode each type
    row = [(T_BYTE, 7), (T_SHORT, -2), (T_INT, 0x01020304), (T_LONG, 1 << 40),
           (T_STRING, b"abc")]
    blob = b"".join(encode_value(t, v) for t, v in row)
    pos, got = 0, []
    for t, _ in row:
        v, pos = decode_value(t, blob, pos); got.append(v)
    assert got == [v for _, v in row] and pos == len(blob), got
    ts = 1_800_000_000
    assert encode_value(T_DATETIME, ts, True) == struct.pack(">i", ts - TIMESTAMP_CONSTANT)
    assert decode_value(T_DATETIME, encode_value(T_DATETIME, ts, True), 0, True)[0] == ts
    two = encode_row([(T_INT, 1), (T_STRING, b"x")]) * 2
    assert decode_rows([T_INT, T_STRING], two + EOM) == [[1, b"x"], [1, b"x"]]
    print("nsp_wire selftest OK")


if __name__ == "__main__":
    selftest()
