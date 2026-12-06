package nsp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestBuildMatchesReference(t *testing.T) {
	// GET_REQ for OID_DEV_INFO (group 5, index 1), request id 0x2A, version 5.
	oid := MustOID("OID_DEV_INFO")
	if oid != 0x01000005 {
		t.Fatalf("oid = %#x", oid)
	}
	msg := Build(PDUGetReq, 0x2A, []Varbind{VBNone(oid)}, DefaultVer, 0)
	want := []byte{
		0x01, 0x00, 0x00, 0x00, 0x26,
		0x02, 0x01, 0x02, 0x02, 0x01, 0x05, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00,
		0x70,
		0x02, 0x04, 0x00, 0x00, 0x00, 0x2a,
		0x02, 0x01, 0x00, 0x02, 0x01, 0x00,
		0x01, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00,
	}
	if !bytes.Equal(msg, want) {
		t.Fatalf("got  %x\nwant %x", msg, want)
	}
}

func TestParseRoundTrip(t *testing.T) {
	oid := MustOID("OID_DEV_INFO")
	msg := Build(PDUGetReq, 0x2A, []Varbind{VBNone(oid)}, DefaultVer, 0)
	m, err := Parse(msg)
	if err != nil {
		t.Fatal(err)
	}
	if m.PDU != PDUGetReq || m.RequestID != 0x2A {
		t.Fatalf("pdu=%d rid=%d", m.PDU, m.RequestID)
	}
	if len(m.Varbinds) != 1 || m.Varbinds[0].OID != oid || m.Varbinds[0].Kind != 0 {
		t.Fatalf("varbinds=%+v", m.Varbinds)
	}
}

func TestSetReqWithValues(t *testing.T) {
	cli := MustOID("OID_DEVICE_DIRECTIVE_CLI")
	save := MustOID("OID_DEV_SAVE_CONFIGURATION")
	s := Build(PDUSetReq, 7, []Varbind{VBBytes(cli, []byte("get config")), VBInt(save, 3)}, DefaultVer, 0)
	q, err := Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	if q.PDU != PDUSetReq || q.RequestID != 7 {
		t.Fatalf("pdu=%d rid=%d", q.PDU, q.RequestID)
	}
	if q.Varbinds[0].Kind != tagStr || string(q.Varbinds[0].Value) != "get config" {
		t.Fatalf("vb0=%+v", q.Varbinds[0])
	}
	if q.Varbinds[1].Value[3] != 3 {
		t.Fatalf("vb1=%x", q.Varbinds[1].Value)
	}
	// Two messages back to back split cleanly.
	msg := Build(PDUGetReq, 0x2A, []Varbind{VBNone(MustOID("OID_DEV_INFO"))}, DefaultVer, 0)
	both := append(append([]byte{}, msg...), s...)
	parts, n := SplitStream(both)
	if len(parts) != 2 || n != len(both) {
		t.Fatalf("split: %d parts, %d consumed", len(parts), n)
	}
}

func TestTypedRowValues(t *testing.T) {
	cols := []Column{{TByte, 7}, {TShort, -2}, {TInt, 0x01020304}, {TLong, 1 << 40}, {TString, "abc"}}
	types := []int{TByte, TShort, TInt, TLong, TString}
	blob, err := EncodeRow(cols)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := DecodeRows(types, append(blob, EOM...))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows=%d", len(rows))
	}
	if rows[0][0].(int) != 7 || rows[0][1].(int) != -2 || rows[0][2].(int) != 0x01020304 {
		t.Fatalf("row=%v", rows[0])
	}
	if rows[0][3].(int64) != 1<<40 || string(rows[0][4].([]byte)) != "abc" {
		t.Fatalf("row=%v", rows[0])
	}
	// Two identical rows decode as two.
	two := append(append([]byte{}, blob...), blob...)
	rows2, _ := DecodeRows(types, two)
	if len(rows2) != 2 {
		t.Fatalf("rows2=%d", len(rows2))
	}
}

func TestDateTimeConvert(t *testing.T) {
	ts := 1_800_000_000
	b, _ := EncodeValue(TDateTime, ts, true)
	v, _, _ := DecodeValue(TDateTime, b, 0, true)
	if v.(int) != ts {
		t.Fatalf("got %d want %d", v, ts)
	}
}

func TestParseTruncatedVarbindNoPanic(t *testing.T) {
	msg := Build(PDUGetRes, 1, []Varbind{VBBytes(0x10001, []byte("hello"))}, 5, 0)
	binary.BigEndian.PutUint32(msg[hdrEnd+5:hdrEnd+9], 1000) // string length past the end
	if _, err := Parse(msg); err == nil {
		t.Fatal("want error for overrunning string length")
	}
	msg = Build(PDUGetRes, 1, []Varbind{VBInt(0x10001, 7)}, 5, 0)
	msg[hdrEnd+5] = 200 // int length past the end
	if _, err := Parse(msg); err == nil {
		t.Fatal("want error for overrunning int length")
	}
}

func TestJoinSplitReassemblesValue(t *testing.T) {
	val := bytes.Repeat([]byte("x"), 500)
	full := Build(PDUGetRes, 7, []Varbind{VBBytes(OIDDevIf, val)}, 5, 0)
	first := append([]byte{}, full[:200]...)
	binary.BigEndian.PutUint32(first[1:5], 200) // device's chunk length
	if _, err := Parse(first); !errors.Is(err, ErrOverrun) {
		t.Fatalf("first chunk: want ErrOverrun, got %v", err)
	}
	for name, next := range map[string][]byte{
		"raw":    full[200:],
		"header": append(append([]byte{}, full[:hdrEnd]...), full[200:]...),
	} {
		m, err := Parse(JoinSplit(first, next))
		if err != nil || !bytes.Equal(m.Varbinds[0].Value, val) {
			t.Errorf("%s continuation: err=%v", name, err)
		}
	}
}
