package csp

import (
	"bytes"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	body := []byte{0x81, 0x00, 0x01, 0x02} // the device's heartbeat
	if err := WriteFrame(&buf, body); err != nil {
		t.Fatal(err)
	}
	// On the wire: u32 length 4, then the body.
	if !bytes.Equal(buf.Bytes(), []byte{0, 0, 0, 4, 0x81, 0x00, 0x01, 0x02}) {
		t.Fatalf("framed: %x", buf.Bytes())
	}
	got, err := ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("got %x", got)
	}
}

func TestOpcodeMasksFlag(t *testing.T) {
	// The device's heartbeat 0x81 is HB (0x01) with the flag bit set.
	if Opcode([]byte{0x81, 0, 1, 2}) != OpHB {
		t.Fatal("heartbeat opcode")
	}
	if Opcode([]byte{0x83, 0, 4, 3}) != OpInitiate {
		t.Fatal("initiate opcode")
	}
	if Opcode(nil) != -1 {
		t.Fatal("empty frame")
	}
}

func TestHBResp(t *testing.T) {
	if !bytes.Equal(HBResp(), []byte{0x02, 0, 0, 0}) {
		t.Fatalf("hbresp %x", HBResp())
	}
}
