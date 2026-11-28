package nsp

import (
	"encoding/binary"
	"strings"
	"sync/atomic"
	"time"
)

// Well-known NSP OIDs used during ScreenOS Nth-Conn / 1st-Conn registration.
var (
	OIDNSRD1stConnHello   = OIDPack(35, 1, 0)
	OIDNSRDNthConnHello   = OIDPack(35, 2, 0)
	OIDNSRD1stConnHelloV3 = OIDPack(35, 3, 0)
	OIDNSRD1stConnHelloV4 = OIDPack(35, 4, 0)
	OIDNSRD1stConnHelloV5 = OIDPack(35, 5, 0)
	OIDMCGUIDVsysInfo     = OIDPack(29, 8, 0) // OID_MCGUID_DB_VSYS_INFO (sendRootVsys)
	OIDDevInfo            = OIDPack(5, 1, 0)   // OID_DEV_INFO
	OIDDevIf              = OIDPack(5, 7, 0)   // OID_DEV_IF
	OIDDevVsys            = OIDPack(5, 8, 0)   // OID_DEV_VSYS
	OIDNsmgmtDirty        = OIDPack(33, 11, 0) // OID_DEVICE_DIRECTIVE_NSMGMT_DIRTY
)

// DefaultDomainID is the NSM domain ID assigned to devices in OID_MCGUID_DB_VSYS_INFO.
var DefaultDomainID uint32 = 1

var serverReqID uint32

func nextServerRequestID() uint32 {
	v := atomic.AddUint32(&serverReqID, 1)
	if v == 0 {
		v = atomic.AddUint32(&serverReqID, 1)
	}
	return v
}

// NSRDHello holds the parsed fields of a ScreenOS Group 35 (NSP_GROUP_NSRD)
// first-connect ("1B") or Nth-connect ("2B") hello message.
type NSRDHello struct {
	OID        uint32
	IsFirst    bool
	HelloVer   byte
	Serial     string
	OSVersion  string
	NSPVersion int
}

// ParseNSRDHello inspects an incoming NSP Message and extracts a Group 35
// OID_NSRD_1ST_CONN_HELLO[_V3/_V4/_V5] or OID_NSRD_NTH_CONN_HELLO payload.
//
// Wire layout verified against .devSvrManager's nsNthConnConnect (0x080fa320)
// and ScreenOS 5.4's sme_send_2b (0x5fd750):
//   - col 0: TByte  helloVersion (e.g. 2)
//   - col 1: TDevSN u32BE(len) || ASCII serial (e.g. "0129022007000032")
//   - col 2 (for Nth-conn index=2 and 1st-conn V5 index=5): TString osVersion (e.g. "5.4.0r3a.0")
func ParseNSRDHello(m *Message) (*NSRDHello, bool) {
	if m == nil || m.PDU != PDUSetReq || len(m.Varbinds) == 0 {
		return nil, false
	}
	vb := m.Varbinds[0]
	if vb.Kind != tagStr {
		return nil, false
	}
	g, ifn, idx := OIDUnpack(vb.OID)
	if g != 35 || ifn != 0 || idx < 1 || idx > 5 {
		return nil, false
	}
	buf := vb.Value
	if len(buf) < 1+4 {
		return nil, false
	}
	helloVer := buf[0]
	pos := 1
	snLen := int(binary.BigEndian.Uint32(buf[pos : pos+4]))
	pos += 4
	if snLen <= 0 || snLen > 128 || pos+snLen > len(buf) {
		return nil, false
	}
	serial := strings.TrimRight(string(buf[pos:pos+snLen]), "\x00")
	pos += snLen

	osVer := ""
	if (idx == 2 || idx == 5) && pos+4 <= len(buf) {
		vLen := int(binary.BigEndian.Uint32(buf[pos : pos+4]))
		pos += 4
		if vLen >= 0 && vLen <= 256 && pos+vLen <= len(buf) {
			osVer = strings.TrimRight(string(buf[pos:pos+vLen]), "\x00")
		}
	}

	nspVer := m.Version
	if nspVer <= 0 {
		nspVer = 3
	}
	return &NSRDHello{
		OID:        vb.OID,
		IsFirst:    idx != 2,
		HelloVer:   helloVer,
		Serial:     serial,
		OSVersion:  osVer,
		NSPVersion: nspVer,
	}, true
}

func encodeNSPString(s string) []byte {
	b := make([]byte, 4+len(s))
	binary.BigEndian.PutUint32(b[0:4], uint32(len(s)))
	copy(b[4:], s)
	return b
}

// BuildRootVsysSetReq builds the SET_REQ for OID_MCGUID_DB_VSYS_INFO (29, 0, 8)
// matching .devSvrManager's sendRootVsys (0x08108130) + NspCreateResponseGeneric
// (0x08160810) + AddScalarListItems (0x0815faf0).
//
// Receiving this message triggers ScreenOS's set_vsys_info handler (0x5fca00),
// which populates `<Domain ID/Device ID>: <domainID>/<deviceID> (<vsys>)` and
// marks the upper-layer NSM session registered so subsequent logs and NSP
// messages carry the assigned domain/device IDs.
//
// nspVersion MUST echo the device's NSP header version (e.g. 3 for ScreenOS 5.4,
// which rejects version != 3 in its NSP parser).
func BuildRootVsysSetReq(serial, vsys string, deviceID, domainID uint32, nspVersion int, requestID uint32) []byte {
	if vsys == "" {
		vsys = "root"
	}
	if domainID == 0 {
		domainID = DefaultDomainID
	}
	if deviceID == 0 {
		deviceID = 1
	}
	if nspVersion <= 0 {
		nspVersion = 3
	}
	if requestID == 0 {
		requestID = nextServerRequestID()
	}
	// OID_MCGUID_DB_VSYS_INFO has SetCols = [TDevSN, TString, TInt, TInt], SetKind = 1 (list-of-lists).
	// In .devSvrManager AddScalarListItems, both TDevSN (7) and TString (4) share case 0x0815fbc1:
	// u32BE(len) || ASCII bytes, followed by BE32(deviceID), BE32(domainID), and EOM (ff 77 ff 77).
	var val []byte
	val = append(val, encodeNSPString(serial)...)
	val = append(val, encodeNSPString(vsys)...)
	var ids [8]byte
	binary.BigEndian.PutUint32(ids[0:4], deviceID)
	binary.BigEndian.PutUint32(ids[4:8], domainID)
	val = append(val, ids[:]...)
	val = append(val, EOM...)
	return Build(PDUSetReq, requestID, []Varbind{VBBytes(OIDMCGUIDVsysInfo, val)}, nspVersion, 0)
}

// BuildDevInfoGetReq builds a GET_REQ for OID_DEV_INFO (5, 0, 1) carrying the
// device's ASCII serial (matching SmeApiDc.queryAllDevInfo and .devSvrManager's
// NspCreateGetRequestGeneric for scalar GetArgs=[TDevSN]).
func BuildDevInfoGetReq(serial string, nspVersion int, requestID uint32) []byte {
	if nspVersion <= 0 {
		nspVersion = 3
	}
	if requestID == 0 {
		requestID = nextServerRequestID()
	}
	return Build(PDUGetReq, requestID, []Varbind{VBBytes(OIDDevInfo, encodeNSPString(serial))}, nspVersion, 0)
}

// BuildNsmgmtDirtyAck builds a GET_RES (113) acknowledging a firewall's
// OID_DEVICE_DIRECTIVE_NSMGMT_DIRTY (33, 0, 11) GET_REQ.
//
// Schema (0x0b000021): SetCols = [TInt, TInt], SetKind = 0 (scalar).
// ScreenOS 5.4's reply handler (0x5fdc20) matches RequestID against its
// outstanding dirty-bit queue and stops retransmitting once acknowledged.
func BuildNsmgmtDirtyAck(requestID uint32, deviceID, domainID uint32, nspVersion int) []byte {
	if nspVersion <= 0 {
		nspVersion = 3
	}
	var val [8]byte
	binary.BigEndian.PutUint32(val[0:4], deviceID)
	binary.BigEndian.PutUint32(val[4:8], domainID)
	return Build(PDUGetRes, requestID, []Varbind{VBBytes(OIDNsmgmtDirty, val[:])}, nspVersion, 0)
}

// HandleDefaultNSP implements the default server-side NSP responder invoked by
// ServeCSPWithConfig when ServeConfig.OnNSP is nil.
//
// Handled messages:
//   - Group 35 NSRD 1st-Conn or Nth-Conn Hello ("1B" / "2B"): assigns/looks up
//     (DomainID, DeviceID), records serial & ScreenOS version, and replies with:
//     1. SET_REQ OID_MCGUID_DB_VSYS_INFO (sendRootVsys) to complete registration.
//     2. GET_REQ OID_DEV_INFO to query the firewall's live inventory.
//   - OID_DEVICE_DIRECTIVE_NSMGMT_DIRTY (33, 0, 11) GET_REQ: marks the device as
//     having out-of-band local config changes and sends a matching GET_RES ACK
//     so ScreenOS clears its dirty-bit retransmission queue.
func HandleDefaultNSP(store *DeviceKeyStore, ip string, id [DeviceIDLen]byte, msg *Message) [][]byte {
	if hello, ok := ParseNSRDHello(msg); ok {
		domainID := DefaultDomainID
		var deviceID uint32 = 1
		if store != nil {
			domainID, deviceID = store.RegisterHello(id, ip, hello.Serial, hello.OSVersion, time.Now())
		}
		return [][]byte{
			BuildRootVsysSetReq(hello.Serial, "root", deviceID, domainID, hello.NSPVersion, 0),
			BuildDevInfoGetReq(hello.Serial, hello.NSPVersion, 0),
		}
	}
	if msg != nil && msg.PDU == PDUGetReq && len(msg.Varbinds) > 0 && msg.Varbinds[0].OID == OIDNsmgmtDirty {
		var devID, domID uint32 = 1, DefaultDomainID
		if vb := msg.Varbinds[0]; vb.Kind == tagStr && len(vb.Value) >= 8 {
			devID = binary.BigEndian.Uint32(vb.Value[0:4])
			domID = binary.BigEndian.Uint32(vb.Value[4:8])
		}
		if store != nil {
			store.MarkConfigDirty(id, ip, time.Now())
		}
		return [][]byte{
			BuildNsmgmtDirtyAck(msg.RequestID, devID, domID, msg.Version),
		}
	}
	return nil
}
