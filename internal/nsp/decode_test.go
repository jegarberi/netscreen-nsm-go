package nsp

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestOIDNameAndPDUName(t *testing.T) {
	oid := MustOID("OID_INIT_CONNECTION")
	if got := OIDName(oid); got != "OID_INIT_CONNECTION" {
		t.Fatalf("OIDName(OID_INIT_CONNECTION) = %q", got)
	}
	if got := OIDName(OIDPack(999, 7, 3)); !strings.Contains(got, "g=999") {
		t.Fatalf("unknown OIDName = %q", got)
	}
	if PDUName(PDUGetReq) != "GET_REQ" || PDUName(PDUGetRes) != "GET_RES" || PDUName(PDUSetReq) != "SET_REQ" {
		t.Fatalf("unexpected PDUName results")
	}
	if got := DecodeNthCfg([]byte{NthTagCfg, 0, 0, 0}); got != "endian-ack" {
		t.Fatalf("DecodeNthCfg(ack) = %q", got)
	}
	if got := DecodeNthCfg(BuildNthEndianConfig()); !strings.Contains(got, "little-endian") {
		t.Fatalf("DecodeNthCfg(cfg) = %q", got)
	}
}

func TestDecodeNSPMessageInitConnection(t *testing.T) {
	// OID_INIT_CONNECTION getArgs = [DEVSN, INT, INT, INT, INT]
	row, err := EncodeRow([]Column{
		{TDevSN, int64(0x0129022007000032)},
		{TInt, 1},
		{TInt, 2},
		{TInt, 3},
		{TInt, 4},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := Build(PDUSetReq, 4, []Varbind{
		VBBytes(MustOID("OID_INIT_CONNECTION"), row),
	}, DefaultVer, 0)
	msg, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	dec := DecodeNSPMessage(msg)
	sum := dec.Summary()
	for _, want := range []string{"SET_REQ", "rid=4", "OID_INIT_CONNECTION", "sn=0129022007000032", "1, 2, 3, 4"} {
		if !strings.Contains(sum, want) {
			t.Errorf("Summary() = %q, missing %q", sum, want)
		}
	}
	det := dec.Details(raw)
	if !strings.Contains(det, "OID_INIT_CONNECTION") || !strings.Contains(det, "frame(") {
		t.Errorf("Details() = %q", det)
	}
}

func TestDecodeNsLogAndBatch(t *testing.T) {
	// Build a realistic little-endian nsLog record with NAT + Accting + 8 NUL strings.
	rec := make([]byte, nsLogCoreSize)
	le := binary.LittleEndian
	ts := time.Date(2026, 11, 28, 11, 20, 51, 0, time.UTC).Unix()
	le.PutUint32(rec[0:4], uint32(ts))
	// Category = 2 (Traffic), Subcat = 0 (Accept)
	le.PutUint32(rec[8:12], (uint32(2)<<28)|0)
	// Src 192.168.1.33:54321 -> Dst 192.168.1.1:22 (host-order uint32)
	le.PutUint32(rec[12:16], 0xc0a80121)
	le.PutUint32(rec[16:20], 0xc0a80101)
	le.PutUint16(rec[20:22], 54321)
	le.PutUint16(rec[22:24], 22)
	le.PutUint16(rec[30:32], 7) // policy ID
	le.PutUint16(rec[36:38], 1) // repeat
	rec[38] = 6                 // TCP
	rec[41] = 0x20 | 0x40       // hasNatData | hasAcctingData
	// isAlert=0, sev=2 (Info -> 2<<1=4), act=0 (Accepted -> 0<<4=0)
	rec[42] = 2 << 1
	// rulebase=2 (FW/VPN)
	rec[43] = 2

	// Append 12B nsLogNatData
	nat := make([]byte, 12)
	le.PutUint32(nat[0:4], 0x0a000001)
	le.PutUint32(nat[4:8], 0xc0a80101)
	le.PutUint16(nat[8:10], 40000)
	le.PutUint16(nat[10:12], 22)
	rec = append(rec, nat...)

	// Append 28B nsLogAcctingData
	acct := make([]byte, 28)
	le.PutUint32(acct[0:4], 12)    // elapsed
	le.PutUint32(acct[4:8], 1024)  // bytesIn
	le.PutUint32(acct[8:12], 2048) // bytesOut
	le.PutUint32(acct[12:16], 3072)
	le.PutUint32(acct[16:20], 10)
	le.PutUint32(acct[20:24], 15)
	le.PutUint32(acct[24:28], 25)
	rec = append(rec, acct...)

	// Append 8 length-prefixed strings matching nsLogDecode GetStr: uint8(len+1) + bytes + NUL.
	for _, s := range []string{"netscreen", "ssh", "", "Trust", "Untrust", "trust0", "untrust0", "Admin login succeeded"} {
		rec = append(rec, byte(len(s)+1))
		rec = append(rec, []byte(s)...)
		rec = append(rec, 0)
	}

	// Wrap in devDaemonLogMsgHandler batch: u32BE(count=1) + u32BE(len) + rec
	batch := make([]byte, 8+len(rec))
	binary.BigEndian.PutUint32(batch[0:4], 1)
	binary.BigEndian.PutUint32(batch[4:8], uint32(len(rec)))
	copy(batch[8:], rec)

	logs, err := DecodeLogBatch(batch)
	if err != nil {
		t.Fatalf("DecodeLogBatch: %v", err)
	}
	if len(logs) != 1 {
		t.Fatalf("len(logs) = %d, want 1", len(logs))
	}
	dl := logs[0]
	if dl.Category != "Traffic" || dl.Subcategory != "Accept" || dl.Severity != "Info" || dl.Action != "Accepted" {
		t.Fatalf("enums = %s/%s %s %s", dl.Category, dl.Subcategory, dl.Severity, dl.Action)
	}
	if dl.Protocol != "TCP" || dl.SrcAddr.String() != "192.168.1.33" || dl.DstAddr.String() != "192.168.1.1" {
		t.Fatalf("flow = %s %s -> %s", dl.Protocol, dl.SrcAddr, dl.DstAddr)
	}
	if dl.SrcZone != "Trust" || dl.DstZone != "Untrust" || dl.Misc != "Admin login succeeded" {
		t.Fatalf("strings = %q/%q/%q", dl.SrcZone, dl.DstZone, dl.Misc)
	}
	sum := dl.Summary()
	for _, want := range []string{"[Traffic/Accept]", "Info", "Accepted", "TCP", "192.168.1.33:54321 -> 192.168.1.1:22", "policy=7", "Admin login succeeded"} {
		if !strings.Contains(sum, want) {
			t.Errorf("Summary() = %q, missing %q", sum, want)
		}
	}
	det := dl.Details()
	for _, want := range []string{"nat: 10.0.0.1:40000 -> 192.168.1.1:22", "bytes(in=1024 out=2048 total=3072)", "zones/if: src=Trust/trust0  dst=Untrust/untrust0"} {
		if !strings.Contains(det, want) {
			t.Errorf("Details() = %q, missing %q", det, want)
		}
	}
}

func TestEventLogFilteringByHostKindAndQuery(t *testing.T) {
	el := &eventLog{max: 100}
	el.Add("192.168.1.1", "heartbeat", "NthHB -> NthHBResp")
	el.AddDecoded("192.168.1.1", "nsp-msg", "SET_REQ rid=1 OID_INIT_CONNECTION", "sn=0129022007000032")
	el.AddDecoded("192.168.1.2", "nth-log", "[Traffic/Accept] TCP 10.0.0.5 -> 10.0.0.1:443", "policy=9")
	el.Add("192.168.1.2", "message-3-failed", "unknown id=deadbeef")

	hosts := el.Hosts()
	if len(hosts) != 2 || hosts[0] != "192.168.1.1" || hosts[1] != "192.168.1.2" {
		t.Fatalf("Hosts() = %v", hosts)
	}
	if got := el.RecentFiltered("192.168.1.1", "", "", 50); len(got) != 2 {
		t.Fatalf("host filter 192.168.1.1 count = %d, want 2", len(got))
	}
	if got := el.RecentFiltered("192.168.1.1", "decoded", "", 50); len(got) != 1 || got[0].Kind != "nsp-msg" {
		t.Fatalf("host+decoded filter = %+v", got)
	}
	if got := el.RecentFiltered("", "logs", "policy=9", 50); len(got) != 1 || got[0].IP != "192.168.1.2" {
		t.Fatalf("logs+query filter = %+v", got)
	}
	if got := el.RecentFiltered("192.168.1.1", "no-hb", "", 50); len(got) != 1 || got[0].Kind != "nsp-msg" {
		t.Fatalf("no-hb filter = %+v", got)
	}
}

// TestDecodeLiveNS5GTFrames verifies decoding against real frames captured
// directly from our NS5GT (5.4.0r3a, serial 0129022007000032) over the AES-128 tunnel.
func TestDecodeLiveNS5GTFrames(t *testing.T) {
	// Live NSP SET_REQ rid=6 OID_NSRD_NTH_CONN_HELLO (78 bytes).
	liveNSPHex := "010000004e020102020103020100020100720204000000060201000201000200002303000000230200000010303132393032323030373030303033320000000a352e342e307233612e3000000000"
	rawNSP, err := hex.DecodeString(liveNSPHex)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := Parse(rawNSP)
	if err != nil {
		t.Fatalf("Parse live NSP: %v", err)
	}
	dec := DecodeNSPMessage(msg)
	sum := dec.Summary()
	for _, want := range []string{"SET_REQ", "rid=6", "OID_NSRD_NTH_CONN_HELLO", `serial="0129022007000032"`, `"5.4.0r3a.0"`} {
		if !strings.Contains(sum, want) {
			t.Errorf("live NSP Summary() = %q, missing %q", sum, want)
		}
	}

	// Live 60-byte Self log from NS5GT (8 empty GetStr fields = 8 * 01 00).
	liveLogHex := "d3f67a6800000000000000000000000000000000000000000000000000000000000000000100ff000000800001000100010001000100010001000100"
	rawLog, err := hex.DecodeString(liveLogHex)
	if err != nil {
		t.Fatal(err)
	}
	dl, err := DecodeNsLog(rawLog)
	if err != nil {
		t.Fatalf("DecodeNsLog live: %v", err)
	}
	if dl.Category != "Self" || dl.Subcategory != "Self log" || dl.User != "" || dl.Misc != "" || dl.Protocol != "" {
		t.Fatalf("live log decoded unexpectedly: %+v", dl)
	}
	if got := dl.Summary(); got != "[Self/Self log] 2025-07-19 01:37:23Z" {
		t.Fatalf("live log Summary() = %q", got)
	}
}

func TestNSRDHelloParseAndBuildReplies(t *testing.T) {
	liveNSPHex := "010000004e020102020103020100020100720204000000060201000201000200002303000000230200000010303132393032323030373030303033320000000a352e342e307233612e3000000000"
	rawNSP, err := hex.DecodeString(liveNSPHex)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := Parse(rawNSP)
	if err != nil {
		t.Fatalf("Parse live NSP: %v", err)
	}
	hello, ok := ParseNSRDHello(msg)
	if !ok {
		t.Fatalf("ParseNSRDHello failed")
	}
	if hello.IsFirst || hello.HelloVer != 2 || hello.Serial != "0129022007000032" || hello.OSVersion != "5.4.0r3a.0" || hello.NSPVersion != 3 {
		t.Fatalf("unexpected NSRDHello: %+v", hello)
	}

	// Verify BuildRootVsysSetReq matches .devSvrManager sendRootVsys wire format.
	vsysPDU := BuildRootVsysSetReq(hello.Serial, "root", 1, 1, hello.NSPVersion, 1)
	vm, err := Parse(vsysPDU)
	if err != nil {
		t.Fatalf("Parse root vsys reply: %v", err)
	}
	if vm.PDU != PDUSetReq || vm.Version != 3 || vm.RequestID != 1 || len(vm.Varbinds) != 1 {
		t.Fatalf("unexpected root vsys header: %+v", vm)
	}
	vb := vm.Varbinds[0]
	if vb.OID != OIDMCGUIDVsysInfo || vb.Kind != tagStr {
		t.Fatalf("unexpected varbind OID=0x%08x kind=%d", vb.OID, vb.Kind)
	}
	wantValHex := "0000001030313239303232303037303030303332" + // TDevSN ASCII len=16
		"00000004726f6f74" + // "root"
		"00000001" + // deviceID=1
		"00000001" + // domainID=1
		"ff77ff77" // NSP_EOM
	if gotHex := hex.EncodeToString(vb.Value); gotHex != wantValHex {
		t.Fatalf("root vsys value mismatch:\n got: %s\nwant: %s", gotHex, wantValHex)
	}
	if sum := DecodeNSPMessage(vm).Summary(); !strings.Contains(sum, `OID_MCGUID_DB_VSYS_INFO=[serial="0129022007000032", "root", 1, 1]`) {
		t.Fatalf("decoded root vsys summary = %q", sum)
	}

	// Verify BuildDevInfoGetReq wire format.
	infoPDU := BuildDevInfoGetReq(hello.Serial, hello.NSPVersion, 2)
	im, err := Parse(infoPDU)
	if err != nil {
		t.Fatalf("Parse dev info req: %v", err)
	}
	if im.PDU != PDUGetReq || im.Version != 3 || im.RequestID != 2 || len(im.Varbinds) != 1 || im.Varbinds[0].OID != OIDDevInfo {
		t.Fatalf("unexpected dev info req: %+v", im)
	}
	if sum := DecodeNSPMessage(im).Summary(); !strings.Contains(sum, `GET_REQ rid=2 OID_DEV_INFO=[serial="0129022007000032"]`) {
		t.Fatalf("decoded dev info summary = %q", sum)
	}

	// Verify nsp-reply is matched by both "decoded" and "nsp" event filters.
	el := &eventLog{max: 10}
	el.AddDecoded("192.168.1.1", "nsp-reply", "SET_REQ rid=1 OID_MCGUID_DB_VSYS_INFO", "details")
	if got := el.RecentFiltered("192.168.1.1", "nsp", "", 10); len(got) != 1 {
		t.Fatalf("nsp filter missed nsp-reply: %+v", got)
	}
	if got := el.RecentFiltered("192.168.1.1", "decoded", "", 10); len(got) != 1 {
		t.Fatalf("decoded filter missed nsp-reply: %+v", got)
	}

	// Verify NetScreen 1997-epoch TDateTime (2025-07-19 = unix 1752891888 -> 900815088),
	// empty TString, and Group 33 dirty-bit OID name.
	if got := formatTypedCol(TDateTime, 900815088); got != "2025-07-19 02:24:48Z" {
		t.Fatalf("formatTypedCol(TDateTime) = %q, want 2025-07-19 02:24:48Z", got)
	}
	if got := formatTypedCol(TString, []byte{}); got != `""` {
		t.Fatalf("formatTypedCol(empty TString) = %q, want \"\"", got)
	}
	if got := OIDName(OIDPack(33, 11, 0)); got != "OID_DEVICE_DIRECTIVE_NSMGMT_DIRTY" {
		t.Fatalf("OIDName(33,11,0) = %q", got)
	}
}
