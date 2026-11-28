package nacn

import (
	"net"
	"testing"
	"time"
)

func TestRequestRoundTrip(t *testing.T) {
	msg := BuildRequest("pw", "0123456789", "dom1")
	blen, err := ParseHeader(msg[:8])
	if err != nil {
		t.Fatal(err)
	}
	if blen != len(msg)-8 {
		t.Fatalf("body len %d, message %d", blen, len(msg))
	}
	req, err := ParseRequest(msg[8:])
	if err != nil {
		t.Fatal(err)
	}
	if req.Password != "pw" || req.Serial != "0123456789" || req.Domain != "dom1" {
		t.Fatalf("req=%+v", req)
	}
}

func TestReplyLayout(t *testing.T) {
	r := BuildReply(StatusSuccess, "NACN: ok")
	blen, _ := ParseHeader(r[:8])
	if blen != len(r)-8 {
		t.Fatalf("body len %d", blen)
	}
	// Reply TLV 0x0002 then inner TLV 0x8004.
	if string(r[8:12]) != "\x00\x00\x00\x02" || string(r[16:20]) != "\x00\x00\x80\x04" {
		t.Fatalf("layout: %x", r)
	}
}

func TestServeAutoAccept(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	reg := NewRegistry()
	go Serve(ln, reg, nil)

	// First registration of a serial -> StatusSuccess; a repeat -> StatusUpdate.
	for i, wantStatus := range []int{StatusSuccess, StatusUpdate} {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write(BuildRequest("x", "SN1", "dom")); err != nil {
			t.Fatal(err)
		}
		h := make([]byte, 8)
		if _, err := readFull(c, h); err != nil {
			t.Fatalf("iter %d: %v", i, err)
		}
		blen, _ := ParseHeader(h)
		body := make([]byte, blen)
		readFull(c, body)
		// status is the first inner TLV value, at body[8+8 : 8+8+4] under the reply TLV
		got := int(int32(uint32(body[16])<<24 | uint32(body[17])<<16 | uint32(body[18])<<8 | uint32(body[19])))
		if got != wantStatus {
			t.Fatalf("iter %d: status %d, want %d", i, got, wantStatus)
		}
		c.Close()
	}
	if reg.Snapshot()["SN1"] == "" {
		t.Fatal("registry did not record the serial")
	}
}

func readFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}
