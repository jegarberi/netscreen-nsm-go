package nsp

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

var (
	oidReverseOnce sync.Once
	oidReverseMap  map[uint32]string
)

// extraOIDNames holds device-to-server OIDs defined in .devSvrManager's
// nsNspDictNSRD.c (Group 35) and ScreenOS Group 33 that are not in nsp_oids.py.
var extraOIDNames = map[uint32]string{
	OIDPack(35, 1, 0):  "OID_NSRD_1ST_CONN_HELLO",
	OIDPack(35, 2, 0):  "OID_NSRD_NTH_CONN_HELLO",
	OIDPack(35, 3, 0):  "OID_NSRD_1ST_CONN_HELLO_V3",
	OIDPack(35, 4, 0):  "OID_NSRD_1ST_CONN_HELLO_V4",
	OIDPack(35, 5, 0):  "OID_NSRD_1ST_CONN_HELLO_V5",
	OIDPack(33, 10, 0): "OID_DEVICE_DIRECTIVE_BULKCLI_STATUS",
	OIDPack(33, 11, 0): "OID_DEVICE_DIRECTIVE_NSMGMT_DIRTY",
}

// extraAPISchemas holds column schemas from .devSvrManager's create_nsrd_group_mapping.
var extraAPISchemas = map[uint32]APISchema{
	OIDPack(35, 1, 0): {SetCols: []int{TByte, TDevSN, TByte, TInt, TInt, TInt, TString, TString, TString}, SetKind: 0},
	OIDPack(35, 2, 0): {SetCols: []int{TByte, TDevSN, TString}, SetKind: 0},
	OIDPack(35, 5, 0): {SetCols: []int{TByte, TDevSN, TString, TString}, SetKind: 0},
}

// OIDName returns the canonical OID_* name for a packed wire OID, or a
// formatted fallback "OID(g=...,if=...,idx=...)" if unknown.
func OIDName(oid uint32) string {
	oidReverseOnce.Do(func() {
		oidReverseMap = make(map[uint32]string, len(OIDs)+len(extraOIDNames))
		for name, e := range OIDs {
			packed := OIDPack(e.Group, e.Index, e.IfNum)
			if prev, exists := oidReverseMap[packed]; !exists || name < prev {
				oidReverseMap[packed] = name
			}
		}
		for packed, name := range extraOIDNames {
			if _, exists := oidReverseMap[packed]; !exists {
				oidReverseMap[packed] = name
			}
		}
	})
	if name, ok := oidReverseMap[oid]; ok {
		return name
	}
	g, ifn, idx := OIDUnpack(oid)
	return fmt.Sprintf("OID(g=%d,if=%d,idx=%d)", g, ifn, idx)
}

// PDUName returns the human-readable name for an NSP PDU byte.
func PDUName(pdu int) string {
	switch pdu {
	case PDUGetReq:
		return "GET_REQ"
	case PDUGetRes:
		return "GET_RES"
	case PDUSetReq:
		return "SET_REQ"
	default:
		return fmt.Sprintf("PDU(%d)", pdu)
	}
}

// DecodeNthCfg decodes an nsNthConnPlug CFG_MSG_TAG (0x01) payload.
func DecodeNthCfg(plain []byte) string {
	if len(plain) == 4 && plain[0] == NthTagCfg && plain[1] == 0 && plain[2] == 0 && plain[3] == 0 {
		return "endian-ack"
	}
	if len(plain) >= 8 && plain[0] == NthTagCfg {
		flag := binary.BigEndian.Uint32(plain[4:8])
		switch flag {
		case 1:
			return "endian-cfg big-endian (1)"
		case 2:
			return "endian-cfg little-endian (2)"
		default:
			return fmt.Sprintf("endian-cfg flag=%d (%x)", flag, plain)
		}
	}
	return fmt.Sprintf("cfg len=%d (%x)", len(plain), plain)
}

// DecodedVarbind is a human-readable view of one NSP varbind.
type DecodedVarbind struct {
	OID     uint32
	OIDName string
	Kind    int
	Summary string
	Fields  []string
	RawHex  string
}

// DecodedNSP is a human-readable view of an NSP message.
type DecodedNSP struct {
	PDU         int
	PDUName     string
	Proto       int
	Version     int
	Encryption  int
	RequestID   uint32
	ErrorStatus int
	ErrorIdx    int
	Varbinds    []DecodedVarbind
}

// DecodeNSPMessage decodes an NSP Message into human-readable OID names and
// typed column/scalar values.
func DecodeNSPMessage(m *Message) *DecodedNSP {
	if m == nil {
		return nil
	}
	d := &DecodedNSP{
		PDU:         m.PDU,
		PDUName:     PDUName(m.PDU),
		Proto:       m.Proto,
		Version:     m.Version,
		Encryption:  m.Encryption,
		RequestID:   m.RequestID,
		ErrorStatus: m.ErrorStatus,
		ErrorIdx:    m.ErrorIdx,
	}
	for _, vb := range m.Varbinds {
		d.Varbinds = append(d.Varbinds, decodeVarbind(m.PDU, vb))
	}
	return d
}

// Summary returns a compact single-line description suitable for logs and UI tables.
func (d *DecodedNSP) Summary() string {
	if d == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s rid=%d", d.PDUName, d.RequestID)
	if d.ErrorStatus != 0 {
		fmt.Fprintf(&b, " err=%d(idx=%d)", d.ErrorStatus, d.ErrorIdx)
	}
	for i, vb := range d.Varbinds {
		if i > 2 {
			fmt.Fprintf(&b, " (+%d more)", len(d.Varbinds)-i)
			break
		}
		b.WriteByte(' ')
		b.WriteString(vb.OIDName)
		if vb.Summary != "" {
			b.WriteByte('=')
			b.WriteString(vb.Summary)
		}
	}
	return b.String()
}

// Details returns a multi-line structured breakdown of the NSP message and raw payload hex.
func (d *DecodedNSP) Details(raw []byte) string {
	if d == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "PDU: %s (%d)  proto=%d  ver=%d  enc=%d  rid=%d  err=%d/%d\n",
		d.PDUName, d.PDU, d.Proto, d.Version, d.Encryption, d.RequestID, d.ErrorStatus, d.ErrorIdx)
	for i, vb := range d.Varbinds {
		g, ifn, idx := OIDUnpack(vb.OID)
		fmt.Fprintf(&b, "VB[%d]: %s (0x%08x: g=%d if=%d idx=%d)\n", i, vb.OIDName, vb.OID, g, ifn, idx)
		if len(vb.Fields) > 0 {
			for _, f := range vb.Fields {
				fmt.Fprintf(&b, "  %s\n", f)
			}
		} else if vb.Summary != "" {
			fmt.Fprintf(&b, "  value: %s\n", vb.Summary)
		}
		if vb.RawHex != "" {
			fmt.Fprintf(&b, "  raw: %s\n", vb.RawHex)
		}
	}
	if len(raw) > 0 {
		fmt.Fprintf(&b, "frame(%dB): %s", len(raw), truncateHex(raw, 256))
	}
	return strings.TrimRight(b.String(), "\n")
}

func decodeVarbind(pdu int, vb Varbind) DecodedVarbind {
	dv := DecodedVarbind{
		OID:     vb.OID,
		OIDName: OIDName(vb.OID),
		Kind:    vb.Kind,
	}
	if len(vb.Value) > 0 {
		dv.RawHex = truncateHex(vb.Value, 128)
	}
	switch vb.Kind {
	case 0:
		dv.Summary = "(none)"
	case tagInt:
		v := decodeBEInt(vb.Value)
		dv.Summary = fmt.Sprintf("%d", v)
		dv.Fields = []string{fmt.Sprintf("int(%dB): %d (0x%x)", len(vb.Value), v, vb.Value)}
	case tagStr:
		if rows, usedCols, ok := decodeVarbindRows(pdu, vb.OID, vb.Value); ok {
			var parts []string
			for rIdx, row := range rows {
				var cols []string
				for cIdx, val := range row {
					t := usedCols[cIdx]
					cols = append(cols, formatTypedCol(t, val))
				}
				line := "[" + strings.Join(cols, ", ") + "]"
				if len(rows) == 1 {
					dv.Fields = append(dv.Fields, "row: "+line)
				} else {
					dv.Fields = append(dv.Fields, fmt.Sprintf("row[%d]: %s", rIdx, line))
				}
				if rIdx < 2 {
					parts = append(parts, line)
				}
			}
			if len(rows) > 2 {
				parts = append(parts, fmt.Sprintf("(+%d rows)", len(rows)-2))
			}
			dv.Summary = strings.Join(parts, "; ")
		} else if s, ok := printableString(vb.Value); ok {
			dv.Summary = fmt.Sprintf("%q", truncateStr(s, 80))
			dv.Fields = []string{fmt.Sprintf("string(%dB): %q", len(vb.Value), s)}
		} else {
			dv.Summary = fmt.Sprintf("bytes(%dB:%s)", len(vb.Value), truncateHex(vb.Value, 24))
		}
	}
	return dv
}

func decodeVarbindRows(pdu int, oid uint32, buf []byte) ([][]any, []int, bool) {
	if len(buf) == 0 {
		return nil, nil, false
	}
	schema, ok := APISchemas[oid]
	if !ok {
		schema, ok = extraAPISchemas[oid]
	}
	if !ok {
		return nil, nil, false
	}
	type cand struct {
		cols []int
		kind int // 0 = scalar (single row), 1 = list-of-list (1+ rows)
	}
	// Try the direction-appropriate schema first, then the reverse direction
	// (e.g., devices send OID_INIT_CONNECTION in a SET_REQ using GetArgs columns).
	candidates := []cand{{schema.SetCols, schema.SetKind}, {schema.GetArgs, schema.GetKind}}
	if pdu == PDUGetReq {
		candidates = []cand{{schema.GetArgs, schema.GetKind}, {schema.SetCols, schema.SetKind}}
	}
	for _, c := range candidates {
		if len(c.cols) == 0 {
			continue
		}
		rows, err := safeDecodeRows(c.cols, buf, c.kind == 0)
		if err == nil && len(rows) > 0 {
			return rows, c.cols, true
		}
	}
	return nil, nil, false
}

func safeDecodeRows(types []int, buf []byte, scalar bool) ([][]any, error) {
	if len(buf) >= 4 && string(buf[len(buf)-4:]) == string(EOM) {
		buf = buf[:len(buf)-4]
	}
	if len(buf) == 0 {
		return nil, errors.New("empty row buffer")
	}
	var rows [][]any
	pos := 0
	for pos < len(buf) {
		row := make([]any, 0, len(types))
		for _, t := range types {
			v, np, err := safeDecodeValue(t, buf, pos)
			if err != nil {
				return nil, err
			}
			row = append(row, v)
			pos = np
		}
		rows = append(rows, row)
		if scalar {
			break
		}
		if len(rows) > 4096 {
			break
		}
	}
	if pos != len(buf) {
		return nil, errors.New("trailing bytes in row")
	}
	return rows, nil
}

func safeDecodeValue(t int, buf []byte, pos int) (any, int, error) {
	rem := len(buf) - pos
	switch t {
	case TByte:
		if rem < 1 {
			return nil, pos, errors.New("short byte")
		}
		return int(buf[pos]), pos + 1, nil
	case TShort:
		if rem < 2 {
			return nil, pos, errors.New("short int16")
		}
		return int(int16(binary.BigEndian.Uint16(buf[pos : pos+2]))), pos + 2, nil
	case TInt, TDateTime:
		if rem < 4 {
			return nil, pos, errors.New("short int32")
		}
		return int(int32(binary.BigEndian.Uint32(buf[pos : pos+4]))), pos + 4, nil
	case TLong:
		if rem < 8 {
			return nil, pos, errors.New("short int64")
		}
		return int64(binary.BigEndian.Uint64(buf[pos : pos+8])), pos + 8, nil
	case TDevSN:
		// ScreenOS NSRD (Group 35) encodes TDevSN as u32BE(len) + ASCII serial,
		// while GUI/NSP binary rows encode an 8-byte big-endian int64.
		if rem >= 5 {
			n := int(binary.BigEndian.Uint32(buf[pos : pos+4]))
			if n >= 4 && n <= 64 && 4+n <= rem {
				if s, ok := printableString(buf[pos+4 : pos+4+n]); ok {
					return s, pos + 4 + n, nil
				}
			}
		}
		if rem < 8 {
			return nil, pos, errors.New("short devsn")
		}
		return int64(binary.BigEndian.Uint64(buf[pos : pos+8])), pos + 8, nil
	case TString, TBytes:
		if rem < 4 {
			return nil, pos, errors.New("short len")
		}
		n := int(binary.BigEndian.Uint32(buf[pos : pos+4]))
		if n < 0 || 4+n > rem {
			return nil, pos, errors.New("bad string length")
		}
		return dup(buf[pos+4 : pos+4+n]), pos + 4 + n, nil
	default:
		return nil, pos, fmt.Errorf("bad col type %d", t)
	}
}

func formatTypedCol(t int, v any) string {
	switch t {
	case TByte:
		return fmt.Sprintf("%d", v.(int))
	case TShort:
		return fmt.Sprintf("%d", v.(int))
	case TInt:
		return fmt.Sprintf("%d", v.(int))
	case TLong:
		return fmt.Sprintf("%d", v.(int64))
	case TDevSN:
		switch x := v.(type) {
		case string:
			return fmt.Sprintf("serial=%q", x)
		case int64:
			return fmt.Sprintf("sn=%016x", uint64(x))
		default:
			return fmt.Sprintf("sn=%v", v)
		}
	case TDateTime:
		ts := int64(v.(int))
		// ScreenOS NSP DATETIME is seconds since 1997-01-01 (unix - 852076800).
		if ts > 0 && ts < 1300000000 {
			ts += timestampConstant
		}
		return time.Unix(ts, 0).UTC().Format("2006-01-02 15:04:05Z")
	case TString:
		b := v.([]byte)
		s := strings.TrimRight(string(b), "\x00")
		if len(s) == 0 {
			return `""`
		}
		if ps, ok := printableString([]byte(s)); ok {
			return fmt.Sprintf("%q", truncateStr(ps, 64))
		}
		return "0x" + truncateHex(b, 32)
	case TBytes:
		b := v.([]byte)
		if ps, ok := printableString(b); ok {
			return fmt.Sprintf("%q", truncateStr(ps, 64))
		}
		return "0x" + truncateHex(b, 32)
	default:
		return fmt.Sprintf("%v", v)
	}
}

func decodeBEInt(b []byte) int64 {
	var v uint64
	for _, x := range b {
		v = (v << 8) | uint64(x)
	}
	return int64(v)
}

// --- NetScreen binary log (nsLog) decoder for NthTagThreatFlow (0x03) / NthTagTF (0x09) ---

const nsLogCoreSize = 44

// DecodedLog holds the decoded fields of a single NetScreen nsLog record
// (verified against .devSvrManager's nsLogDecode at 0x08165100 and nsLog.h DWARF).
type DecodedLog struct {
	TimeGenerated time.Time
	CategoryEnum  uint8
	Category      string
	SubcatEnum    uint32
	Subcategory   string
	SeverityEnum  uint8
	Severity      string
	ActionEnum    uint8
	Action        string
	RulebaseEnum  uint8
	Rulebase      string
	ProtocolEnum  uint8
	Protocol      string

	SrcAddr  net.IP
	DstAddr  net.IP
	SrcPort  uint16
	DstPort  uint16
	PolicyID uint32
	RuleNum  uint16
	Repeat   uint16
	IsAlert  bool

	HasNAT     bool
	NatSrcAddr net.IP
	NatDstAddr net.IP
	NatSrcPort uint16
	NatDstPort uint16

	HasAcct      bool
	ElapsedSecs  uint32
	BytesIn      uint32
	BytesOut     uint32
	BytesTotal   uint32
	PacketsIn    uint32
	PacketsOut   uint32
	PacketsTotal uint32

	VarDataEnum uint16
	VarDataName string

	User    string
	App     string
	URI     string
	SrcZone string
	DstZone string
	SrcIntf string
	DstIntf string
	Misc    string

	HasPacketData bool
	PacketBytes   uint32
	PacketCount   uint16
	Raw           []byte
}

// DecodeLogBatch unpacks a tag=0x03/0x09 payload matching devDaemonLogMsgHandler
// (u32BE(count) + count * (u32BE(recLen) + nsLog)), with fallbacks for single
// length-prefixed or raw unframed nsLog records.
func DecodeLogBatch(payload []byte) ([]*DecodedLog, error) {
	if len(payload) < 4 {
		return nil, fmt.Errorf("short log payload (%d bytes)", len(payload))
	}

	// Primary format: devDaemonLogMsgHandler (u32BE count + u32BE len + record ...).
	if logs, ok := tryDecodeCountedBatch(payload); ok {
		return logs, nil
	}
	// Fallback 1: single u32BE length-prefixed record.
	if len(payload) >= 4+nsLogCoreSize {
		recLen := int(binary.BigEndian.Uint32(payload[0:4]))
		if recLen >= nsLogCoreSize && 4+recLen == len(payload) {
			if rec, err := DecodeNsLog(payload[4 : 4+recLen]); err == nil {
				return []*DecodedLog{rec}, nil
			}
		}
	}
	// Fallback 2: raw unframed nsLog record.
	if len(payload) >= nsLogCoreSize {
		if rec, err := DecodeNsLog(payload); err == nil {
			return []*DecodedLog{rec}, nil
		}
	}
	return nil, fmt.Errorf("unrecognized log batch format (%d bytes)", len(payload))
}

func tryDecodeCountedBatch(payload []byte) ([]*DecodedLog, bool) {
	count := binary.BigEndian.Uint32(payload[0:4])
	if count == 0 || count > 256 {
		return nil, false
	}
	pos := 4
	var out []*DecodedLog
	for i := uint32(0); i < count; i++ {
		if pos+4 > len(payload) {
			return nil, false
		}
		recLen := int(binary.BigEndian.Uint32(payload[pos : pos+4]))
		pos += 4
		if recLen < nsLogCoreSize || pos+recLen > len(payload) {
			return nil, false
		}
		rec, err := DecodeNsLog(payload[pos : pos+recLen])
		if err != nil {
			return nil, false
		}
		out = append(out, rec)
		pos += recLen
	}
	if pos != len(payload) {
		return nil, false
	}
	return out, true
}

// DecodeNsLog decodes one little-endian nsLog binary record (as sent after
// nsNthConnSendEndianConfig selects little-endian byte order = 2).
func DecodeNsLog(rec []byte) (*DecodedLog, error) {
	if len(rec) < nsLogCoreSize {
		return nil, fmt.Errorf("short nsLog record (%d < %d)", len(rec), nsLogCoreSize)
	}
	le := binary.LittleEndian
	ts := le.Uint32(rec[0:4])
	catWord := le.Uint32(rec[8:12])
	subcat := catWord & 0x0fffffff
	cat := uint8(catWord >> 28)

	flags41 := rec[41]
	flags42 := rec[42]
	flags43 := rec[43]

	hasPacket := flags41&0x10 != 0
	hasNat := flags41&0x20 != 0
	hasAcct := flags41&0x40 != 0
	isAlert := flags42&0x01 != 0
	sev := (flags42 >> 1) & 0x07
	act := (flags42 >> 4) & 0x0f
	rb := flags43 & 0x0f

	proto := rec[38]
	policyID := (uint32(rec[39]) << 16) | uint32(le.Uint16(rec[30:32]))
	varDataEnum := le.Uint16(rec[34:36])

	dl := &DecodedLog{
		TimeGenerated: time.Unix(int64(ts), 0).UTC(),
		CategoryEnum:  cat,
		Category:      lookupEnum(logCategoryNames, int(cat), fmt.Sprintf("Cat(%d)", cat)),
		SubcatEnum:    subcat,
		Subcategory:   lookupSubcat(cat, subcat),
		SeverityEnum:  sev,
		Severity:      lookupEnum(logSeverityNames, int(sev), fmt.Sprintf("Sev(%d)", sev)),
		ActionEnum:    act,
		Action:        lookupEnum(logActionNames, int(act), fmt.Sprintf("Act(%d)", act)),
		RulebaseEnum:  rb,
		Rulebase:      lookupEnum(logRulebaseNames, int(rb), fmt.Sprintf("Rulebase(%d)", rb)),
		ProtocolEnum:  proto,
		Protocol:      lookupProtocol(proto),
		SrcAddr:       uint32HostIPv4(le.Uint32(rec[12:16])),
		DstAddr:       uint32HostIPv4(le.Uint32(rec[16:20])),
		SrcPort:       le.Uint16(rec[20:22]),
		DstPort:       le.Uint16(rec[22:24]),
		PolicyID:      policyID,
		RuleNum:       le.Uint16(rec[32:34]),
		Repeat:        le.Uint16(rec[36:38]),
		IsAlert:       isAlert,
		HasNAT:        hasNat,
		HasAcct:       hasAcct,
		VarDataEnum:   varDataEnum,
		VarDataName:   lookupEnum(logVarDataNames, int(varDataEnum), fmt.Sprintf("Var(%d)", varDataEnum)),
		HasPacketData: hasPacket,
		Raw:           dup(rec),
	}

	pos := nsLogCoreSize
	if hasNat {
		if pos+12 > len(rec) {
			return nil, errors.New("truncated nsLogNatData")
		}
		dl.NatSrcAddr = uint32HostIPv4(le.Uint32(rec[pos : pos+4]))
		dl.NatDstAddr = uint32HostIPv4(le.Uint32(rec[pos+4 : pos+8]))
		dl.NatSrcPort = le.Uint16(rec[pos+8 : pos+10])
		dl.NatDstPort = le.Uint16(rec[pos+10 : pos+12])
		pos += 12
	}
	if hasAcct {
		if pos+28 > len(rec) {
			return nil, errors.New("truncated nsLogAcctingData")
		}
		dl.ElapsedSecs = le.Uint32(rec[pos : pos+4])
		dl.BytesIn = le.Uint32(rec[pos+4 : pos+8])
		dl.BytesOut = le.Uint32(rec[pos+8 : pos+12])
		dl.BytesTotal = le.Uint32(rec[pos+12 : pos+16])
		dl.PacketsIn = le.Uint32(rec[pos+16 : pos+20])
		dl.PacketsOut = le.Uint32(rec[pos+20 : pos+24])
		dl.PacketsTotal = le.Uint32(rec[pos+24 : pos+28])
		pos += 28
	}
	if varDataEnum != 0 {
		if int(varDataEnum) >= len(logVarDataSizes) || logVarDataSizes[varDataEnum] < 0 {
			return dl, nil
		}
		vsz := logVarDataSizes[varDataEnum]
		if pos+vsz > len(rec) {
			return dl, nil
		}
		pos += vsz
	}

	// Read up to 8 sequential 1-byte-length-prefixed strings (matching nsLogDecode's
	// GetStr at 0x08163ed0: uint8 len including NUL, followed by len bytes).
	strFields := []*string{
		&dl.User, &dl.App, &dl.URI, &dl.SrcZone,
		&dl.DstZone, &dl.SrcIntf, &dl.DstIntf, &dl.Misc,
	}
	for _, dst := range strFields {
		if pos >= len(rec) {
			break
		}
		s, nextPos, ok := readLogStr(rec, pos)
		if !ok {
			break
		}
		*dst = s
		pos = nextPos
	}

	if hasPacket && pos+8 <= len(rec) {
		// Packet data starts 4-byte aligned in nsLogDecode.
		if rem := pos % 4; rem != 0 {
			pos += 4 - rem
		}
		if pos+8 <= len(rec) {
			dl.PacketBytes = le.Uint32(rec[pos : pos+4])
			dl.PacketCount = le.Uint16(rec[pos+4 : pos+6])
		}
	}
	return dl, nil
}

// Summary formats a concise one-line firewall log summary.
func (l *DecodedLog) Summary() string {
	if l == nil {
		return ""
	}
	var parts []string
	cat := l.Category
	if l.Subcategory != "" && l.Subcategory != cat {
		cat += "/" + l.Subcategory
	}
	parts = append(parts, "["+cat+"]")
	if l.Severity != "" && l.Severity != "Not Set" {
		parts = append(parts, l.Severity)
	}
	if l.Action != "" && l.Action != "Not set" {
		parts = append(parts, l.Action)
	}
	if l.Protocol != "" && l.ProtocolEnum != 0 && l.ProtocolEnum != 255 {
		parts = append(parts, l.Protocol)
	}
	if !isZeroIP(l.SrcAddr) || !isZeroIP(l.DstAddr) {
		parts = append(parts, fmt.Sprintf("%s -> %s", fmtHostPort(l.SrcAddr, l.SrcPort), fmtHostPort(l.DstAddr, l.DstPort)))
	}
	if l.PolicyID != 0 {
		parts = append(parts, fmt.Sprintf("policy=%d", l.PolicyID))
	}
	if l.HasAcct && (l.BytesTotal > 0 || l.BytesIn > 0 || l.BytesOut > 0) {
		parts = append(parts, fmt.Sprintf("bytes=%d/%d(%ds)", l.BytesOut, l.BytesIn, l.ElapsedSecs))
	}
	if l.User != "" {
		parts = append(parts, fmt.Sprintf("user=%q", l.User))
	}
	if l.Misc != "" {
		parts = append(parts, truncateStr(l.Misc, 100))
	}
	if len(parts) == 1 && !l.TimeGenerated.IsZero() && l.TimeGenerated.Unix() > 0 {
		parts = append(parts, l.TimeGenerated.Format("2006-01-02 15:04:05Z"))
	}
	if l.Repeat > 1 {
		parts = append(parts, fmt.Sprintf("x%d", l.Repeat))
	}
	return strings.Join(parts, " ")
}

// Details formats all decoded fields of the log record for expanded UI inspection.
func (l *DecodedLog) Details() string {
	if l == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "time: %s  category: %s (%d) / %s (%d)\n",
		l.TimeGenerated.Format("2006-01-02 15:04:05Z"),
		l.Category, l.CategoryEnum, l.Subcategory, l.SubcatEnum)
	fmt.Fprintf(&b, "severity: %s (%d)  action: %s (%d)  rulebase: %s (%d)  alert=%v  repeat=%d\n",
		l.Severity, l.SeverityEnum, l.Action, l.ActionEnum, l.Rulebase, l.RulebaseEnum, l.IsAlert, l.Repeat)
	if !isZeroIP(l.SrcAddr) || !isZeroIP(l.DstAddr) || (l.ProtocolEnum != 0 && l.ProtocolEnum != 255) {
		fmt.Fprintf(&b, "flow: %s %s -> %s  policy=%d  rule=%d\n",
			l.Protocol, fmtHostPort(l.SrcAddr, l.SrcPort), fmtHostPort(l.DstAddr, l.DstPort),
			l.PolicyID, l.RuleNum)
	}
	if l.HasNAT {
		fmt.Fprintf(&b, "nat: %s -> %s\n",
			fmtHostPort(l.NatSrcAddr, l.NatSrcPort), fmtHostPort(l.NatDstAddr, l.NatDstPort))
	}
	if l.HasAcct {
		fmt.Fprintf(&b, "acct: elapsed=%ds bytes(in=%d out=%d total=%d) pkts(in=%d out=%d total=%d)\n",
			l.ElapsedSecs, l.BytesIn, l.BytesOut, l.BytesTotal, l.PacketsIn, l.PacketsOut, l.PacketsTotal)
	}
	if l.VarDataEnum != 0 {
		fmt.Fprintf(&b, "vardata: %s (%d)\n", l.VarDataName, l.VarDataEnum)
	}
	if l.SrcZone != "" || l.DstZone != "" || l.SrcIntf != "" || l.DstIntf != "" {
		fmt.Fprintf(&b, "zones/if: src=%s/%s  dst=%s/%s\n", l.SrcZone, l.SrcIntf, l.DstZone, l.DstIntf)
	}
	if l.User != "" || l.App != "" || l.URI != "" {
		fmt.Fprintf(&b, "user=%q  app=%q  uri=%q\n", l.User, l.App, l.URI)
	}
	if l.Misc != "" {
		fmt.Fprintf(&b, "misc: %s\n", l.Misc)
	}
	if l.HasPacketData {
		fmt.Fprintf(&b, "packetData: %d bytes (%d packets)\n", l.PacketBytes, l.PacketCount)
	}
	if len(l.Raw) > 0 {
		fmt.Fprintf(&b, "raw(%dB): %s", len(l.Raw), truncateHex(l.Raw, 256))
	}
	return strings.TrimRight(b.String(), "\n")
}

func uint32HostIPv4(v uint32) net.IP {
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

func isZeroIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	ip4 := ip.To4()
	return ip4 != nil && ip4[0] == 0 && ip4[1] == 0 && ip4[2] == 0 && ip4[3] == 0
}

func fmtHostPort(ip net.IP, port uint16) string {
	if port == 0 {
		return ip.String()
	}
	return fmt.Sprintf("%s:%d", ip.String(), port)
}

func lookupEnum(table []string, idx int, fallback string) string {
	if idx >= 0 && idx < len(table) && table[idx] != "" {
		return table[idx]
	}
	return fallback
}

func lookupSubcat(cat uint8, subcat uint32) string {
	idx := int(subcat)
	switch cat {
	case 0:
		return lookupEnum(logSubcatSelf, idx, fmt.Sprintf("Sub(%d)", subcat))
	case 1:
		return lookupEnum(logSubcatConfig, idx, fmt.Sprintf("Sub(%d)", subcat))
	case 2:
		return lookupEnum(logSubcatTraffic, idx, fmt.Sprintf("Sub(%d)", subcat))
	case 3:
		return lookupEnum(logSubcatAlarm, idx, fmt.Sprintf("Sub(%d)", subcat))
	case 4:
		return lookupEnum(logSubcatInfo, idx, fmt.Sprintf("Sub(%d)", subcat))
	case 8:
		return lookupEnum(logSubcatScreen, idx, fmt.Sprintf("Sub(%d)", subcat))
	case 10:
		return lookupEnum(logSubcatProfiler, idx, fmt.Sprintf("Sub(%d)", subcat))
	default:
		return fmt.Sprintf("Sub(%d)", subcat)
	}
}

func lookupProtocol(proto uint8) string {
	if proto == 255 {
		return ""
	}
	return lookupEnum(logProtocolNames, int(proto), fmt.Sprintf("proto(%d)", proto))
}

func readLogStr(buf []byte, pos int) (string, int, bool) {
	if pos >= len(buf) {
		return "", pos, false
	}
	n := int(buf[pos])
	if pos+1+n > len(buf) {
		return "", pos, false
	}
	s := strings.TrimRight(string(buf[pos+1:pos+1+n]), "\x00")
	return s, pos + 1 + n, true
}

func printableString(b []byte) (string, bool) {
	if len(b) == 0 {
		return "", false
	}
	trimmed := b
	for len(trimmed) > 0 && trimmed[len(trimmed)-1] == 0 {
		trimmed = trimmed[:len(trimmed)-1]
	}
	if len(trimmed) == 0 {
		return "", false
	}
	for _, c := range trimmed {
		if c == '\t' || c == '\n' || c == '\r' {
			continue
		}
		if c < 0x20 || c > 0x7e {
			return "", false
		}
	}
	return string(trimmed), true
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

func truncateHex(b []byte, maxBytes int) string {
	if len(b) <= maxBytes {
		return hex.EncodeToString(b)
	}
	return hex.EncodeToString(b[:maxBytes]) + fmt.Sprintf("…(+%dB)", len(b)-maxBytes)
}
