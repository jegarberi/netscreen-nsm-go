// Package nsp implements the NetScreen NSP management-protocol wire codec.
//
// Byte layout is taken from the NSM server's own bytecode (nslib.jar,
// NSPProtocol / NSPMessageParser) and is confirmed against it; it has not been
// checked against a live device for every group's body semantics. All integers
// are big-endian.
//
// Message:
//
//	[0]      0x01
//	[1..4]   u32 total length (includes trailing terminator)
//	[5..7]   TLV(02 01 proto)        proto = 2 (NSP)
//	[8..10]  TLV(02 01 version)
//	[11..13] TLV(02 01 encryption)   0 = none
//	[14..16] TLV(02 01 reserved)     0
//	[17]     pdu type: 112 GET_REQ, 113 GET_RES, 114 SET_REQ
//	[18..23] TLV(02 04 request_id)
//	[24..26] TLV(02 01 error_status)
//	[27..29] TLV(02 01 error_index)
//	[30..]   varbinds: u32 OID, then value TLV (02 len8 bytes | 03 len32 bytes | none)
//	end      u32 0 (OID 0 terminates the varbind list)
package nsp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync/atomic"
)

// PDU types.
const (
	PDUGetReq = 112
	PDUGetRes = 113
	PDUSetReq = 114
)

const (
	protoNSP   = 2
	hdrEnd     = 30 // NSP_HEADER_AND_PDU_SIZE
	tagInt     = 2
	tagStr     = 3
	DefaultVer = 5 // used only before a device's version byte is known (unverified)
)

// EOM (NSP_EOM) terminates a multi-message reply.
var EOM = []byte{0xFF, 0x77, 0xFF, 0x77}

var requestID uint32

// NextRequestID returns the counter used on requests; it skips 0 on wrap, as the
// server's NSPProtocol.requestId does.
func NextRequestID() uint32 {
	v := atomic.AddUint32(&requestID, 1)
	if v == 0 {
		v = atomic.AddUint32(&requestID, 1)
	}
	return v - 1
}

// OIDPack mirrors NSPoid.getNSPoid: index<<24 | ifnum<<16 | group (group is 16-bit).
func OIDPack(group, index, ifnum int) uint32 {
	return uint32(index&0xFF)<<24 | uint32(ifnum&0xFF)<<16 | uint32(group&0xFFFF)
}

// OIDUnpack returns group, ifnum, index.
func OIDUnpack(v uint32) (group, ifnum, index int) {
	return int(v & 0xFFFF), int((v >> 16) & 0xFF), int((v >> 24) & 0xFF)
}

// OIDOf looks up a named OID from the generated table.
func OIDOf(name string) (uint32, error) {
	e, ok := OIDs[name]
	if !ok {
		return 0, fmt.Errorf("unknown OID %q", name)
	}
	return OIDPack(e.Group, e.Index, e.IfNum), nil
}

// MustOID is OIDOf for names known at build time; it panics on a typo.
func MustOID(name string) uint32 {
	v, err := OIDOf(name)
	if err != nil {
		panic(err)
	}
	return v
}

// Varbind is one OID with an optional value. Kind is 0 (none), tagInt or tagStr.
type Varbind struct {
	OID   uint32
	Kind  int
	Value []byte
}

// VBNone builds an OID-only varbind, as used in a bare GET.
func VBNone(oid uint32) Varbind { return Varbind{OID: oid, Kind: 0} }

// VBBytes builds an octet-string varbind (tag 3).
func VBBytes(oid uint32, b []byte) Varbind { return Varbind{OID: oid, Kind: tagStr, Value: b} }

// VBInt builds a 4-byte integer varbind (tag 2), as SetNspIntegerIdAndOid writes it.
func VBInt(oid uint32, v int32) Varbind {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, uint32(v))
	return Varbind{OID: oid, Kind: tagInt, Value: b}
}

func (vb Varbind) encode() []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, vb.OID)
	switch vb.Kind {
	case 0:
		return out
	case tagInt:
		return append(out, append([]byte{tagInt, byte(len(vb.Value))}, vb.Value...)...)
	default: // tagStr
		n := make([]byte, 4)
		binary.BigEndian.PutUint32(n, uint32(len(vb.Value)))
		return append(out, append(append([]byte{tagStr}, n...), vb.Value...)...)
	}
}

// Build assembles one NSP message.
func Build(pdu int, requestID uint32, vbs []Varbind, version, encryption int) []byte {
	body := []byte{0x01, 0, 0, 0, 0}
	body = append(body, tagInt, 1, protoNSP, tagInt, 1, byte(version),
		tagInt, 1, byte(encryption), tagInt, 1, 0)
	body = append(body, byte(pdu))
	rid := make([]byte, 4)
	binary.BigEndian.PutUint32(rid, requestID)
	body = append(body, tagInt, 4)
	body = append(body, rid...)
	body = append(body, tagInt, 1, 0, tagInt, 1, 0) // error_status, error_index
	for _, vb := range vbs {
		body = append(body, vb.encode()...)
	}
	body = append(body, 0, 0, 0, 0) // OID 0 terminator
	binary.BigEndian.PutUint32(body[1:5], uint32(len(body)))
	return body
}

// Message is a parsed NSP message.
type Message struct {
	Length                int
	Proto, Version        int
	Encryption, PDU       int
	RequestID             uint32
	ErrorStatus, ErrorIdx int
	Varbinds              []Varbind
}

// Parse decodes one NSP message, mirroring parseNspMessage + ParseNspPdu.
func Parse(buf []byte) (*Message, error) {
	if len(buf) < hdrEnd || buf[0] != 0x01 {
		return nil, errors.New("not an NSP message")
	}
	ln := int(binary.BigEndian.Uint32(buf[1:5]))
	if ln < hdrEnd || ln > len(buf) {
		return nil, fmt.Errorf("bad length %d", ln)
	}
	m := &Message{
		Length: ln, Proto: int(buf[7]), Version: int(buf[10]),
		Encryption: int(buf[13]), PDU: int(buf[17]),
		RequestID:   binary.BigEndian.Uint32(buf[20:24]),
		ErrorStatus: int(buf[26]), ErrorIdx: int(buf[29]),
	}
	pos := hdrEnd
	for pos+4 <= ln {
		oid := binary.BigEndian.Uint32(buf[pos : pos+4])
		pos += 4
		if oid == 0 {
			break
		}
		if pos >= ln {
			return nil, fmt.Errorf("truncated varbind at %d", pos)
		}
		tag := buf[pos]
		switch tag {
		case tagInt:
			if pos+2 > ln || pos+2+int(buf[pos+1]) > ln {
				return nil, fmt.Errorf("truncated int varbind at %d", pos)
			}
			n := int(buf[pos+1])
			m.Varbinds = append(m.Varbinds, Varbind{OID: oid, Kind: tagInt, Value: dup(buf[pos+2 : pos+2+n])})
			pos += 2 + n
		case tagStr:
			if pos+5 > ln {
				return nil, fmt.Errorf("truncated string varbind at %d", pos)
			}
			n := int(binary.BigEndian.Uint32(buf[pos+1 : pos+5]))
			if n > ln-pos-5 {
				return nil, fmt.Errorf("string varbind at %d: length %d %w", pos, n, ErrOverrun)
			}
			m.Varbinds = append(m.Varbinds, Varbind{OID: oid, Kind: tagStr, Value: dup(buf[pos+5 : pos+5+n])})
			pos += 5 + n
		default: // ParseNspPdu: any other tag = no value, pos not advanced
			m.Varbinds = append(m.Varbinds, Varbind{OID: oid, Kind: 0})
		}
	}
	return m, nil
}

// ErrOverrun is Parse's error for a string varbind longer than its message: a
// reply the device split across several NSP frames.
var ErrOverrun = errors.New("overruns message")

// JoinSplit appends a continuation frame to a split reply and sets the length
// field to the joined size so Parse reads the whole value. A continuation that
// repeats the header (same request ID) has it dropped.
// ponytail: continuation layout not yet seen on the wire; both layouts are guesses.
func JoinSplit(first, next []byte) []byte {
	if len(next) >= hdrEnd && next[0] == 0x01 && string(next[20:24]) == string(first[20:24]) {
		next = next[hdrEnd:]
	}
	out := append(append([]byte{}, first...), next...)
	binary.BigEndian.PutUint32(out[1:5], uint32(len(out)))
	return out
}

// SplitStream yields whole messages from a byte stream (length is at offset 1).
// It returns the messages and the number of bytes consumed.
func SplitStream(data []byte) (msgs [][]byte, consumed int) {
	for len(data)-consumed >= 5 {
		ln := int(binary.BigEndian.Uint32(data[consumed+1 : consumed+5]))
		if ln < hdrEnd || consumed+ln > len(data) {
			break
		}
		msgs = append(msgs, data[consumed:consumed+ln])
		consumed += ln
	}
	return msgs, consumed
}

func dup(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}
