package nsp

import (
	"encoding/hex"
	"net"
	"testing"
	"time"

	"juniper/internal/csp"
)

// A forced poll on a live tunnel sends OID_DEV_IF then the stats GET_REQ.
func TestPollNowOverTunnel(t *testing.T) {
	rawSrv, _ := hex.DecodeString(serverPrivHex)
	srvKey, err := ParseNetScreenPrivateKey(rawSrv)
	if err != nil {
		t.Fatal(err)
	}
	devKey, err := GenerateNetScreenKey(256)
	if err != nil {
		t.Fatal(err)
	}
	var devID [DeviceIDLen]byte
	devID[0] = 7
	store := NewDeviceKeyStore()
	store.Put(&DeviceKeyRecord{ID: devID, IP: "pipe", OTP: "pepe00", DevicePub: &devKey.RSAPublicKey, ServerPriv: srvKey, PairedAt: time.Now()})

	cConn, sConn := net.Pipe()
	defer cConn.Close()
	go ServeCSPWithConfig(sConn, ServeConfig{OTPs: []string{"pepe00"}, ServerKey: srvKey, SymKeyBits: 128, Store: store, ReadTimeout: 5 * time.Second})
	_, sess := runClientHandshake(t, cConn, devID, devKey, &srvKey.RSAPublicKey, "pepe00", false, 128)
	read := func() *Message {
		t.Helper()
		_ = cConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		f, err := csp.ReadFrame(cConn)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		p, err := sess.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		if p[0] != NthTagNSP {
			return nil
		}
		m, err := Parse(p[ServerNthNSPHeaderLen:])
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	read() // endian config
	hello, _ := hex.DecodeString("010000004e020102020103020100020100720204000000080201000201000200002303000000230200000010303132393032323030373030303033320000000a352e342e307233612e3000000000")
	if err := csp.WriteFrame(cConn, sess.Seal(WrapNthNSP(hello))); err != nil {
		t.Fatal(err)
	}
	read() // vsys SET_REQ
	read() // DEV_INFO GET_REQ

	// net.Pipe has no address, so the session's ip is "pipe".
	for deadline := time.Now().Add(2 * time.Second); !PollInterfacesNow("pipe"); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no poller registered after hello")
		}
	}
	var rids []uint32
	for _, want := range []uint32{OIDDevIf, OIDInterfaceStatsLong} {
		m := read()
		if m == nil || m.PDU != PDUGetReq || m.Varbinds[0].OID != want {
			t.Fatalf("want GET_REQ %s, got %+v", OIDName(want), m)
		}
		rids = append(rids, m.RequestID)
	}
	if st, ok := InterfacePollStatus("pipe"); !ok || st.Stats != "no reply yet" {
		t.Fatalf("status before replies: %+v", st)
	}

	// The firewall answers the names but sends counters we can't decode.
	row, _ := EncodeRow([]Column{{TString, "0129022007000032"}, {TString, "ethernet0/0"}, {TInt, 1},
		{TInt, 0}, {TInt, 0}, {TInt, 0}, {TString, "Trust"}, {TInt, 0}, {TInt, 0}, {TInt, 0}, {TInt, 0}})
	for i, val := range [][]byte{append(row, EOM...), {1, 2, 3}} {
		oid := []uint32{OIDDevIf, OIDInterfaceStatsLong}[i]
		if err := csp.WriteFrame(cConn, sess.Seal(WrapNthNSP(Build(PDUGetRes, rids[i], []Varbind{VBBytes(oid, val)}, 3, 0)))); err != nil {
			t.Fatal(err)
		}
	}
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
		st, _ := InterfacePollStatus("pipe")
		if st.Names == "1 interface(s)" && st.Stats == "reply of 3 bytes could not be decoded (raw bytes on the NSM page)" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("status after replies: %+v", st)
		}
	}
}
