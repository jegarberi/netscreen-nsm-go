package nsp

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"juniper/internal/csp"
)

func TestKeyExpandGroundTruth(t *testing.T) {
	// Captured by calling the binary's own nsKeyExpand under gdb.
	got := hex.EncodeToString(KeyExpand([]byte("pepe00"), 20))
	if got != "96d5a0284742fbcaf00bfaa39ce287a6d4138e49" {
		t.Fatalf("pepe00 key = %s", got)
	}
	got = hex.EncodeToString(KeyExpand([]byte("netscreen-ssp-otp-default"), 20))
	if got != "03b015b9cb1f0e9cdb92f2cfceff5235edb91b64" {
		t.Fatalf("default key = %s", got)
	}
}

// capturedHello is a real NS5GT first-connect exchange (serial 0129022007000032,
// OTP pepe00): 4-byte PET frame (00000004 81000102) followed by message #1
// (0000022e 0001 ...).
const capturedHello = "00000004810001020000022e0001012345678901234567890123456789012345678901b800250020c9a3cf6b3bfa90e557186cd32ca0a83b97b2ffadd2dea942d856cbff0e26f4d9000125600179074e8ffffa908ffffa7800945c400071eef80179074e0174097c8ffffac0000000100000010004b98f6000edfa688ffffab0000003a404b98f600000008001542bec019d88c0000000808ffffad08ffffac0003810d800384540019b04698ffffaf08ffffad40072011c0038100c00720088000000030000000000ddbe288ffffb308ffffaf4007198a40072009400ddbe288ffffb0000000000019b0448000000200000020001740b9000ddbe280000000005400030000000038ffffbec8ffffbc88ffffb340071b6d80071973c05400030014553b08ffffbec00f800000610b9680000000000efe8f0017080e0017080e08ffffb948ffffb68003925340038dc7400000000017080e08ffffba48ffffb800039aa180039a75c0000000004b9be9800000003000000020000000104b9beb08ffffbcc8ffffba80039b4140039a8c88ffffbcc01707e7c016f50888ffffbd88ffffbc40038d7240038d64c05bc556404b8194c000000800000008000000008000000088ffffbfc8ffffbec003810d800384540016f50888ffffc148ffffc000038aa240038100c04b9beb004b8194c8ffffc348ffffc180061049c0038a9c804b8194c05bc55648ffffcbc000000008ffffc4c8ffffc3800613540006103d80000000805bc1b32eaac267ce57a6f3a4d453cdfca3371003c0c"

func TestVerifyCapturedHello(t *testing.T) {
	raw, _ := hex.DecodeString(capturedHello)
	r := bytes.NewReader(raw)

	petFrame, err := csp.ReadFrame(r)
	if err != nil {
		t.Fatalf("read PET: %v", err)
	}
	if len(petFrame) != 4 || binary.BigEndian.Uint32(petFrame) != PETCryptoMTM {
		t.Fatalf("PET = %x, want %08x", petFrame, PETCryptoMTM)
	}

	body, err := csp.ReadFrame(r)
	if err != nil {
		t.Fatalf("read hello: %v", err)
	}
	h, ok := ParseHello(body)
	if !ok {
		t.Fatal("parse")
	}
	if h.Code != int(MsgExAsymKey) {
		t.Fatalf("code=%d", h.Code)
	}
	wantID := "012345678901234567890123456789012345678901"
	if hex.EncodeToString(h.ID[:]) != wantID {
		t.Fatalf("id = %x, want %s", h.ID, wantID)
	}
	if !h.Verify("pepe00") {
		t.Fatal("hello did not verify with its OTP")
	}
	if h.Verify("wrong-otp") {
		t.Fatal("hello verified with the wrong OTP")
	}
	devPub, err := ParseNetScreenPublicKey(h.PubKey)
	if err != nil {
		t.Fatalf("parse device pubkey: %v", err)
	}
	if devPub.N.BitLen() != 256 || devPub.E.Int64() != 0x25 {
		t.Fatalf("device pubkey bits=%d e=%v", devPub.N.BitLen(), devPub.E)
	}
}

// serverPrivHex is ourRsaPrivateKey from devSvr.cfg (p,q,n,e,d, 2-byte-len fields).
const serverPrivHex = "0010E323C9F92010201D7DB795932409DA450010F5007A951EBA8D3FBE5885A97030C8610020D961AD0EC9086D02C7B4A6784BF94D7B094F5460A1BCB479A164A2CC77319C2500012300200C6BFB42AC66E1A8632EE4F0EE66046D53444A0C05A76E1EE13807BF1448A08B"

func TestNetScreenRSAKeyAndPrimitives(t *testing.T) {
	raw, _ := hex.DecodeString(serverPrivHex)
	priv, err := ParseNetScreenPrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	// p*q == n
	pq := new(big.Int).Mul(priv.P, priv.Q)
	if pq.Cmp(priv.N) != 0 {
		t.Fatal("p*q != n")
	}
	if priv.ChunkSize() != 31 {
		t.Fatalf("256-bit ChunkSize = %d, want 31", priv.ChunkSize())
	}

	// Raw textbook RSA round-trip.
	msg := []byte{0x12, 0x34, 0x56, 0x78, 0x9a}
	c, err := priv.EncryptRaw(msg)
	if err != nil {
		t.Fatal(err)
	}
	got := priv.DecryptRaw(c)
	if !bytes.Equal(got, msg) {
		t.Fatalf("raw round-trip: got %x want %x", got, msg)
	}

	// nsRsaEncryptText / nsRsaDecryptText with leading zero bytes preserved.
	withZeros := []byte{0x00, 0x00, 0x00, 0x80, 0xaa, 0xbb, 0xcc, 0xdd}
	enc1, err := priv.EncryptText(withZeros)
	if err != nil {
		t.Fatal(err)
	}
	dec1, err := priv.DecryptText(enc1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dec1, withZeros) {
		t.Fatalf("EncryptText/DecryptText mismatch: got %x want %x", dec1, withZeros)
	}

	// nsRsaEncryptText2 / nsRsaDecryptText2 on 52-byte symmetric payload:
	// 256-bit key -> 2 chunks (31 + 21 bytes), starting with leading zeros (keylen=128).
	plain52 := make([]byte, SymPayloadLen)
	binary.BigEndian.PutUint32(plain52[0:4], 128)
	for i := 4; i < len(plain52); i++ {
		plain52[i] = byte(i * 7)
	}
	enc2, err := priv.EncryptText2(plain52)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint32(enc2[0:4]) != 2 {
		t.Fatalf("256-bit 52B chunk count = %d, want 2", binary.BigEndian.Uint32(enc2[0:4]))
	}
	dec2, err := priv.DecryptText2(enc2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dec2, plain52) {
		t.Fatalf("EncryptText2/DecryptText2 256-bit mismatch")
	}

	// 1024-bit key -> ChunkSize=127, 52B fits in 1 chunk: 00000001 <len> 00000034 <ct>.
	k1024, err := GenerateNetScreenKey(1024)
	if err != nil {
		t.Fatal(err)
	}
	if k1024.ChunkSize() != 127 {
		t.Fatalf("1024-bit ChunkSize = %d, want 127", k1024.ChunkSize())
	}
	enc1024, err := k1024.EncryptText2(plain52)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint32(enc1024[0:4]) != 1 || binary.BigEndian.Uint32(enc1024[8:12]) != 0x34 {
		t.Fatalf("1024-bit header = %x, want numChunks=1 plainLen=0x34", enc1024[:12])
	}
	dec1024, err := k1024.DecryptText2(enc1024)
	if err != nil || !bytes.Equal(dec1024, plain52) {
		t.Fatalf("1024-bit EncryptText2/DecryptText2 failed: err=%v", err)
	}

	// nsRsaSignText / nsRsaVerifyText (256-bit & 1024-bit).
	sig, err := priv.SignText(enc2)
	if err != nil {
		t.Fatal(err)
	}
	if !priv.VerifyText(sig, enc2) {
		t.Fatal("VerifyText failed on valid 256-bit signature")
	}
	tampered := append([]byte(nil), enc2...)
	tampered[len(tampered)-1] ^= 0x01
	if priv.VerifyText(sig, tampered) {
		t.Fatal("VerifyText accepted tampered data")
	}
	if k1024.VerifyText(sig, enc2) {
		t.Fatal("VerifyText accepted signature from wrong key")
	}

	// Message #2 round-trip.
	rawHello, _ := hex.DecodeString(capturedHello)
	hello := rawHello[12 : 12+0x22e]
	reply := BuildHelloReply(hello, &priv.RSAPublicKey, "pepe00")
	if len(reply) != ExAsymKeyAckLen {
		t.Fatalf("reply len = %#x, want %#x", len(reply), ExAsymKeyAckLen)
	}
	status, parsedPub, err := ParseHelloReply(reply, "pepe00")
	if err != nil || status != StatusOK {
		t.Fatalf("ParseHelloReply: status=%d err=%v", status, err)
	}
	if parsedPub.N.Cmp(priv.N) != 0 || parsedPub.E.Cmp(priv.E) != 0 {
		t.Fatal("reply pubkey mismatch")
	}
	// Verify HMAC directly as well.
	mac := hmac.New(sha1.New, HelloKey("pepe00"))
	mac.Write(reply[4:0x206])
	if !hmac.Equal(mac.Sum(nil), reply[0x206:0x21a]) {
		t.Fatal("reply HMAC mismatch")
	}
}

// TestDevSvrManagerGoldenVectors asserts byte-for-byte identity between our Go
// RSA/AES implementations and the actual i386 .devSvrManager functions
// (nsRsaEncryptText2, nsRsaSignText, nsRsaVerifyText, nsAesKeyCtxConstruct +
// chained nsAesEncrypt) captured under gdb.
func TestDevSvrManagerGoldenVectors(t *testing.T) {
	raw, _ := hex.DecodeString(serverPrivHex)
	priv, err := ParseNetScreenPrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}

	plain52 := make([]byte, SymPayloadLen)
	binary.BigEndian.PutUint32(plain52[0:4], 128)
	for i := 4; i < len(plain52); i++ {
		plain52[i] = byte(i * 7)
	}

	const wantEnc2 = "00000002000000240000001f15efc422d670a7fd60f72b2e2f246739dc7dad2ffe1dd5598a93b3cc1e2bbfd4000000240000001535e852b3b01212bbdf9f3d9b5783c43918ee6eab90a7cc99844e3d61806cad0c"
	enc2, err := priv.EncryptText2(plain52)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(enc2) != wantEnc2 {
		t.Fatalf("EncryptText2 mismatch:\n got  %x\n want %s", enc2, wantEnc2)
	}
	dec2, err := priv.DecryptText2(enc2)
	if err != nil || !bytes.Equal(dec2, plain52) {
		t.Fatalf("DecryptText2 failed: err=%v got=%x", err, dec2)
	}

	// Note: SIG_LEN=31 bytes (minimal BE integer matching nsBigIntGetToMem).
	const wantSig = "6c1971dffb3875070d0e6347b296236a5c6679231e505f647d95421056850a"
	sig, err := priv.SignText(enc2)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(sig) != wantSig {
		t.Fatalf("SignText mismatch:\n got  %x\n want %s", sig, wantSig)
	}
	if !priv.VerifyText(sig, enc2) {
		t.Fatal("VerifyText failed on .devSvrManager golden signature")
	}

	// Chained AES-128-CBC across two separate packets via CryptoSession.Seal:
	// iv = combined[0:16] = 0x20..0x2f, aesKey = combined[16:32] = 0x10..0x1f.
	var zeroRand, combinedRand [RandBitsLen]byte
	for i := 0; i < 16; i++ {
		combinedRand[i] = byte(0x20 + i)
		combinedRand[16+i] = byte(0x10 + i)
	}
	sess, err := NewCryptoSession(128, zeroRand, combinedRand)
	if err != nil {
		t.Fatal(err)
	}
	f1 := sess.Seal(BuildNthEndianConfig()) // 8 bytes -> padded to 16 bytes: 01 00 00 00 00 00 00 02 00..00
	f2 := sess.Seal(BuildNthHB())           // 4 bytes -> padded to 16 bytes: 02 00 00 00 00..00
	gotAES := append(append([]byte(nil), f1[8:24]...), f2[8:24]...)
	const wantAES = "b6ca299841f1d82d5fbe5d9921a853b5ba34e9d122ae9a1b2457f34042992fb3"
	if hex.EncodeToString(gotAES) != wantAES {
		t.Fatalf("chained AES-128-CBC mismatch:\n got  %x\n want %s", gotAES, wantAES)
	}
}

func TestSymKeyNegotiationAndCryptoSession(t *testing.T) {
	cases := []struct {
		srv, cli, want uint32
		ok             bool
	}{
		{128, 0, 128, true},
		{128, 128, 128, true},
		{128, 192, 192, true},
		{128, 256, 256, true},
		{0xffff, 0, 0, true},
		{0xffff, 128, 128, true},
		{128, 64, 0, false},
		{512, 128, 0, false},
	}
	for _, tc := range cases {
		got, err := NegotiateSymKeyBits(tc.srv, tc.cli)
		if tc.ok && (err != nil || got != tc.want) {
			t.Fatalf("Negotiate(%d,%d) = (%d,%v), want (%d,nil)", tc.srv, tc.cli, got, err, tc.want)
		}
		if !tc.ok && err == nil {
			t.Fatalf("Negotiate(%d,%d) unexpectedly succeeded (%d)", tc.srv, tc.cli, got)
		}
	}

	var clientRand, serverRand [RandBitsLen]byte
	for i := range clientRand {
		clientRand[i] = byte(0x10 + i)
		serverRand[i] = byte(0xa0 + i*3)
	}

	for _, bits := range []uint32{0, 128, 192, 256} {
		srvSess, err := NewCryptoSession(bits, clientRand, serverRand)
		if err != nil {
			t.Fatalf("AES-%d server session: %v", bits, err)
		}
		cliSess, err := NewCryptoSession(bits, clientRand, serverRand)
		if err != nil {
			t.Fatalf("AES-%d client session: %v", bits, err)
		}

		// Test multiple chained packets of varying lengths (including 0, 4, 8, 16, 17, 100).
		payloads := [][]byte{
			BuildNthEndianConfig(),
			BuildNthHB(),
			BuildNthHB(), // identical plaintext must encrypt differently when bits > 0!
			[]byte("a"),
			bytes.Repeat([]byte{0x42}, 16),
			bytes.Repeat([]byte{0x7f}, 17),
			bytes.Repeat([]byte{0x99}, 100),
			{},
		}
		var prevHBFrame []byte
		for idx, p := range payloads {
			frame := srvSess.Seal(p)
			if bits > 0 && idx == 1 {
				prevHBFrame = frame
			}
			if bits > 0 && idx == 2 && bytes.Equal(frame, prevHBFrame) {
				t.Fatalf("AES-%d CBC IV did not chain across packets", bits)
			}

			// Tampering with ciphertext must fail HMAC BEFORE advancing decrypt IV.
			bad := append([]byte(nil), frame...)
			bad[len(bad)-1] ^= 0x80
			if _, err := cliSess.Open(bad); err == nil {
				t.Fatalf("AES-%d accepted tampered HMAC at packet %d", bits, idx)
			}

			got, err := cliSess.Open(frame)
			if err != nil {
				t.Fatalf("AES-%d Open packet %d failed: %v", bits, idx, err)
			}
			if !bytes.Equal(got, p) {
				t.Fatalf("AES-%d packet %d mismatch: got %x want %x", bits, idx, got, p)
			}
		}
	}
}

// runClientHandshake simulates a ScreenOS device performing PET + (#1/#2 optional) + #3/#4.
func runClientHandshake(t *testing.T, conn net.Conn, id [DeviceIDLen]byte, devKey *RSAPrivateKey, serverPub *RSAPublicKey, otp string, firstConn bool, reqBits uint32) (*RSAPublicKey, *CryptoSession) {
	t.Helper()
	var pet [4]byte
	binary.BigEndian.PutUint32(pet[:], PETCryptoMTM)
	if err := csp.WriteFrame(conn, pet[:]); err != nil {
		t.Fatalf("write PET: %v", err)
	}

	if firstConn {
		hello := BuildHello(id, &devKey.RSAPublicKey, otp)
		if err := csp.WriteFrame(conn, hello); err != nil {
			t.Fatalf("write #1: %v", err)
		}
		reply2, err := csp.ReadFrame(conn)
		if err != nil {
			t.Fatalf("read #2: %v", err)
		}
		if len(reply2) != ExAsymKeyAckLen {
			t.Fatalf("first server frame len=%d (%x), want #2 (%d bytes) — server must NOT reply to PET!", len(reply2), reply2, ExAsymKeyAckLen)
		}
		_, pub, err := ParseHelloReply(reply2, otp)
		if err != nil {
			t.Fatalf("ParseHelloReply: %v", err)
		}
		serverPub = pub
	}

	var cliRand [RandBitsLen]byte
	for i := range cliRand {
		cliRand[i] = byte(0x33 ^ i)
	}
	msg3, err := BuildSymKeyMsg(id, serverPub, devKey, reqBits, cliRand)
	if err != nil {
		t.Fatalf("BuildSymKeyMsg: %v", err)
	}
	if err := csp.WriteFrame(conn, msg3); err != nil {
		t.Fatalf("write #3: %v", err)
	}

	reply4, err := csp.ReadFrame(conn)
	if err != nil {
		t.Fatalf("read #4: %v", err)
	}
	negBits, srvRand, err := ParseSymKeyAck(reply4, serverPub, devKey)
	if err != nil {
		t.Fatalf("ParseSymKeyAck: %v", err)
	}
	sess, err := NewCryptoSession(negBits, cliRand, srvRand)
	if err != nil {
		t.Fatalf("NewCryptoSession: %v", err)
	}
	return serverPub, sess
}

func TestFullMTMHandshakeSameConn(t *testing.T) {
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
	copy(devID[:], []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0x01, 0x23, 0x45, 0x67, 0x89, 0x01, 0x23, 0x45, 0x67, 0x89, 0x01, 0x23, 0x45, 0x67, 0x89, 0x01})

	store := NewDeviceKeyStore()
	cConn, sConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ServeCSPWithConfig(sConn, ServeConfig{
			OTPs:        []string{"pepe00"},
			ServerKey:   srvKey,
			SymKeyBits:  128,
			Store:       store,
			ReadTimeout: 5 * time.Second,
			OnNSP: func(ip string, id [DeviceIDLen]byte, msg *Message) []byte {
				if id != devID {
					t.Errorf("OnNSP devID mismatch")
				}
				return Build(PDUGetRes, msg.RequestID, msg.Varbinds, msg.Version, 0)
			},
		})
	}()

	_, sess := runClientHandshake(t, cConn, devID, devKey, nil, "pepe00", true, 128)
	if sess.SymKeyBits != 128 {
		t.Fatalf("negotiated bits = %d, want 128", sess.SymKeyBits)
	}

	// 1. Server immediately sends encrypted endian config (01 00 00 00 00 00 00 02).
	cfgFrame, err := csp.ReadFrame(cConn)
	if err != nil {
		t.Fatalf("read endian cfg: %v", err)
	}
	cfgPlain, err := sess.Open(cfgFrame)
	if err != nil {
		t.Fatalf("open endian cfg: %v", err)
	}
	if !bytes.Equal(cfgPlain, BuildNthEndianConfig()) {
		t.Fatalf("endian cfg = %x, want %x", cfgPlain, BuildNthEndianConfig())
	}

	// 2. Two consecutive encrypted heartbeats verify bidirectional CBC IV chaining.
	var firstRespCipher []byte
	for i := 0; i < 2; i++ {
		if err := csp.WriteFrame(cConn, sess.Seal(BuildNthHB())); err != nil {
			t.Fatalf("write HB %d: %v", i, err)
		}
		respFrame, err := csp.ReadFrame(cConn)
		if err != nil {
			t.Fatalf("read HBResp %d: %v", i, err)
		}
		if i == 0 {
			firstRespCipher = respFrame
		} else if bytes.Equal(respFrame, firstRespCipher) {
			t.Fatal("server encrypted HBResp did not chain CBC IV")
		}
		plain, err := sess.Open(respFrame)
		if err != nil {
			t.Fatalf("open HBResp %d: %v", i, err)
		}
		if !bytes.Equal(plain, BuildNthHBResp()) {
			t.Fatalf("HBResp %d = %x, want %x", i, plain, BuildNthHBResp())
		}
	}

	// 3. Send an encrypted NSP PDU wrapped with NthTagNSP (0x04) and receive reply.
	reqPDU := Build(PDUGetReq, 42, []Varbind{VBNone(MustOID("OID_DEV_INFO"))}, DefaultVer, 0)
	if err := csp.WriteFrame(cConn, sess.Seal(WrapNthNSP(reqPDU))); err != nil {
		t.Fatalf("write NSP: %v", err)
	}
	nspRespFrame, err := csp.ReadFrame(cConn)
	if err != nil {
		t.Fatalf("read NSP reply: %v", err)
	}
	nspRespPlain, err := sess.Open(nspRespFrame)
	if err != nil {
		t.Fatalf("open NSP reply: %v", err)
	}
	if len(nspRespPlain) <= ServerNthNSPHeaderLen || nspRespPlain[0] != NthTagNSP {
		t.Fatalf("NSP reply tag = %x, want NthTagNSP + 20B header", nspRespPlain)
	}
	parsed, err := Parse(nspRespPlain[ServerNthNSPHeaderLen:])
	if err != nil {
		t.Fatalf("parse NSP reply: %v", err)
	}
	if parsed.PDU != PDUGetRes || parsed.RequestID != 42 {
		t.Fatalf("NSP reply pdu=%d rid=%d, want %d/42", parsed.PDU, parsed.RequestID, PDUGetRes)
	}

	_ = cConn.Close()
	<-done
}

func TestFullMTMHandshakeReconnectNthConnect(t *testing.T) {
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
	for i := range devID {
		devID[i] = byte(0x50 + i)
	}
	store := NewDeviceKeyStore()

	// Conn 1: PET -> #1 -> #2 -> close before #3.
	c1, s1 := net.Pipe()
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		ServeCSPWithConfig(s1, ServeConfig{
			OTPs:        []string{"pepe00"},
			ServerKey:   srvKey,
			SymKeyBits:  128,
			Store:       store,
			ReadTimeout: 5 * time.Second,
		})
	}()
	var pet [4]byte
	binary.BigEndian.PutUint32(pet[:], PETCryptoMTM)
	_ = csp.WriteFrame(c1, pet[:])
	_ = csp.WriteFrame(c1, BuildHello(devID, &devKey.RSAPublicKey, "pepe00"))
	reply2, err := csp.ReadFrame(c1)
	if err != nil {
		t.Fatalf("conn1 read #2: %v", err)
	}
	_, srvPub, err := ParseHelloReply(reply2, "pepe00")
	if err != nil {
		t.Fatalf("conn1 parse #2: %v", err)
	}
	_ = c1.Close()
	<-done1

	// Conn 2 (Nth-connect): PET -> #3 directly (skipping #1/#2), requesting AES-256!
	c2, s2 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		ServeCSPWithConfig(s2, ServeConfig{
			OTPs:        []string{"pepe00"},
			ServerKey:   srvKey,
			SymKeyBits:  128,
			Store:       store,
			ReadTimeout: 5 * time.Second,
		})
	}()
	_, sess := runClientHandshake(t, c2, devID, devKey, srvPub, "pepe00", false, 256)
	if sess.SymKeyBits != 256 {
		t.Fatalf("Nth-connect negotiated bits = %d, want 256", sess.SymKeyBits)
	}
	cfgFrame, err := csp.ReadFrame(c2)
	if err != nil {
		t.Fatalf("conn2 read endian cfg: %v", err)
	}
	cfgPlain, err := sess.Open(cfgFrame)
	if err != nil || !bytes.Equal(cfgPlain, BuildNthEndianConfig()) {
		t.Fatalf("conn2 endian cfg = %x, err=%v", cfgPlain, err)
	}
	_ = csp.WriteFrame(c2, sess.Seal(BuildNthHB()))
	hbRespFrame, err := csp.ReadFrame(c2)
	if err != nil {
		t.Fatalf("conn2 read HBResp: %v", err)
	}
	hbRespPlain, err := sess.Open(hbRespFrame)
	if err != nil || !bytes.Equal(hbRespPlain, BuildNthHBResp()) {
		t.Fatalf("conn2 HBResp = %x, err=%v", hbRespPlain, err)
	}
	_ = c2.Close()
	<-done2
}

func TestMTMHandshakeRejectWrongOTP(t *testing.T) {
	rawSrv, _ := hex.DecodeString(serverPrivHex)
	srvKey, _ := ParseNetScreenPrivateKey(rawSrv)
	devKey, _ := GenerateNetScreenKey(256)
	var devID [DeviceIDLen]byte

	cConn, sConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ServeCSPWithConfig(sConn, ServeConfig{
			OTPs:        []string{"pepe00"},
			ServerKey:   srvKey,
			SymKeyBits:  128,
			Store:       NewDeviceKeyStore(),
			ReadTimeout: 5 * time.Second,
		})
	}()
	var pet [4]byte
	binary.BigEndian.PutUint32(pet[:], PETCryptoMTM)
	_ = csp.WriteFrame(cConn, pet[:])
	_ = csp.WriteFrame(cConn, BuildHello(devID, &devKey.RSAPublicKey, "wrong-otp"))

	reply, err := csp.ReadFrame(cConn)
	if err != nil {
		t.Fatalf("read reject: %v", err)
	}
	if len(reply) != ExAsymKeyAckLen {
		t.Fatalf("reject len = %d, want %d", len(reply), ExAsymKeyAckLen)
	}
	if binary.BigEndian.Uint16(reply[0:2]) != MsgExAsymKeyAck || binary.BigEndian.Uint16(reply[2:4]) != StatusFail {
		t.Fatalf("reject header = %x, want 00020003", reply[0:4])
	}
	_ = cConn.Close()
	<-done
}

func TestPlainPET0x81000101(t *testing.T) {
	cConn, sConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ServeCSPWithConfig(sConn, ServeConfig{
			OTPs:        []string{"pepe00"},
			ReadTimeout: 5 * time.Second,
		})
	}()
	var pet [4]byte
	binary.BigEndian.PutUint32(pet[:], PETPlain)
	_ = csp.WriteFrame(cConn, pet[:])

	cfg, err := csp.ReadFrame(cConn)
	if err != nil || !bytes.Equal(cfg, BuildNthEndianConfig()) {
		t.Fatalf("plain endian cfg = %x, err=%v", cfg, err)
	}
	_ = csp.WriteFrame(cConn, BuildNthHB())
	resp, err := csp.ReadFrame(cConn)
	if err != nil || !bytes.Equal(resp, BuildNthHBResp()) {
		t.Fatalf("plain HBResp = %x, err=%v", resp, err)
	}
	_ = cConn.Close()
	<-done
}

func TestDeviceKeyStorePersistenceAcrossRestart(t *testing.T) {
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
	copy(devID[:], []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0x01, 0x23, 0x45, 0x67, 0x89, 0x01, 0x23, 0x45, 0x67, 0x89, 0x01, 0x23, 0x45, 0x67, 0x89, 0x01})

	keysPath := filepath.Join(t.TempDir(), "nsm_device_keys.json")
	store1 := NewDeviceKeyStore()
	if err := store1.SetPath(keysPath); err != nil {
		t.Fatalf("SetPath(new): %v", err)
	}

	// Process 1: pair via #1 -> #2, then shut down.
	c1, s1 := net.Pipe()
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		ServeCSPWithConfig(s1, ServeConfig{
			OTPs:        []string{"pepe00"},
			ServerKey:   srvKey,
			SymKeyBits:  128,
			Store:       store1,
			ReadTimeout: 5 * time.Second,
		})
	}()
	var pet [4]byte
	binary.BigEndian.PutUint32(pet[:], PETCryptoMTM)
	_ = csp.WriteFrame(c1, pet[:])
	_ = csp.WriteFrame(c1, BuildHello(devID, &devKey.RSAPublicKey, "pepe00"))
	reply2, err := csp.ReadFrame(c1)
	if err != nil {
		t.Fatalf("read #2: %v", err)
	}
	_, srvPub, err := ParseHelloReply(reply2, "pepe00")
	if err != nil {
		t.Fatalf("ParseHelloReply: %v", err)
	}
	_ = c1.Close()
	<-done1

	// Process 2 (simulated restart): brand-new store reloaded from disk.
	store2 := NewDeviceKeyStore()
	if err := store2.SetPath(keysPath); err != nil {
		t.Fatalf("SetPath(reload): %v", err)
	}
	if store2.Count() != 1 {
		t.Fatalf("reloaded store count = %d, want 1", store2.Count())
	}

	c2, s2 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		ServeCSPWithConfig(s2, ServeConfig{
			OTPs:        []string{"pepe00"},
			ServerKey:   srvKey,
			SymKeyBits:  128,
			Store:       store2,
			ReadTimeout: 5 * time.Second,
		})
	}()
	_, sess := runClientHandshake(t, c2, devID, devKey, srvPub, "pepe00", false, 128)
	cfgFrame, err := csp.ReadFrame(c2)
	if err != nil {
		t.Fatalf("restarted conn read cfg: %v", err)
	}
	cfgPlain, err := sess.Open(cfgFrame)
	if err != nil || !bytes.Equal(cfgPlain, BuildNthEndianConfig()) {
		t.Fatalf("restarted conn cfg = %x err=%v", cfgPlain, err)
	}
	_ = c2.Close()
	<-done2
}

func TestMessage3SignatureFallbackOnIDChange(t *testing.T) {
	rawSrv, _ := hex.DecodeString(serverPrivHex)
	srvKey, err := ParseNetScreenPrivateKey(rawSrv)
	if err != nil {
		t.Fatal(err)
	}
	devKey, err := GenerateNetScreenKey(256)
	if err != nil {
		t.Fatal(err)
	}
	var id1, id3 [DeviceIDLen]byte
	for i := range id1 {
		id1[i] = byte(0x10 + i)
		id3[i] = byte(0x90 + i)
	}
	store := NewDeviceKeyStore()
	store.Put(&DeviceKeyRecord{
		ID:        id1,
		IP:        "pipe",
		DevicePub: &devKey.RSAPublicKey,
	})

	cConn, sConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ServeCSPWithConfig(sConn, ServeConfig{
			OTPs:        []string{"pepe00"},
			ServerKey:   srvKey,
			SymKeyBits:  128,
			Store:       store,
			ReadTimeout: 5 * time.Second,
		})
	}()
	// Client sends #3 with id3 != id1, signed with devKey.
	_, sess := runClientHandshake(t, cConn, id3, devKey, &srvKey.RSAPublicKey, "pepe00", false, 128)
	cfgFrame, err := csp.ReadFrame(cConn)
	if err != nil {
		t.Fatalf("read cfg: %v", err)
	}
	if cfgPlain, err := sess.Open(cfgFrame); err != nil || !bytes.Equal(cfgPlain, BuildNthEndianConfig()) {
		t.Fatalf("cfg = %x err=%v", cfgPlain, err)
	}
	_ = cConn.Close()
	<-done
	if _, ok := store.Get(id3); !ok {
		t.Fatal("expected adopted id3 to be stored after signature verification")
	}
}

func TestMessage3UnknownDeviceDiagnostic(t *testing.T) {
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
	devID[0] = 0xab
	devID[1] = 0xcd

	var logs []string
	cConn, sConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ServeCSPWithConfig(sConn, ServeConfig{
			OTPs:        []string{"pepe00"},
			ServerKey:   srvKey,
			SymKeyBits:  128,
			Store:       NewDeviceKeyStore(),
			ReadTimeout: 5 * time.Second,
			Logf: func(format string, args ...any) {
				logs = append(logs, format)
			},
		})
	}()

	var pet [4]byte
	binary.BigEndian.PutUint32(pet[:], PETCryptoMTM)
	_ = csp.WriteFrame(cConn, pet[:])
	var cliRand [RandBitsLen]byte
	msg3, err := BuildSymKeyMsg(devID, &srvKey.RSAPublicKey, devKey, 128, cliRand)
	if err != nil {
		t.Fatal(err)
	}
	_ = csp.WriteFrame(cConn, msg3)
	// Server must reject and close without sending #4.
	if _, err := csp.ReadFrame(cConn); err == nil {
		t.Fatal("expected server to close on unknown device ID without sending #4")
	}
	_ = cConn.Close()
	<-done

	recent := Events.Recent(5)
	found := false
	for _, ev := range recent {
		if ev.Kind == "message-3-failed" && strings.Contains(ev.Detail, "paired to our key, AES-128") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected diagnostic message-3-failed event, got recent=%+v logs=%v", recent, logs)
	}
}

func TestDeviceKeyStoreListAndOnPut(t *testing.T) {
	store := NewDeviceKeyStore()
	var hooked []DeviceKeyRecord
	store.SetOnPut(func(rec DeviceKeyRecord) {
		hooked = append(hooked, rec)
	})
	k1, err := GenerateNetScreenKey(256)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := GenerateNetScreenKey(256)
	if err != nil {
		t.Fatal(err)
	}
	var id1, id2 [DeviceIDLen]byte
	id1[0], id2[0] = 0x01, 0x02
	t1 := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Minute)

	store.Put(&DeviceKeyRecord{ID: id1, IP: "192.168.1.1", OTP: "pepe00", DevicePub: &k1.RSAPublicKey, PairedAt: t1})
	store.Put(&DeviceKeyRecord{ID: id2, IP: "192.168.1.2", OTP: "otp2", DevicePub: &k2.RSAPublicKey, PairedAt: t2})

	if len(hooked) != 2 {
		t.Fatalf("onPut called %d times, want 2", len(hooked))
	}
	list := store.List()
	if len(list) != 2 || list[0].ID != id2 || list[1].ID != id1 {
		t.Fatalf("List() = %+v, want [id2, id1]", list)
	}
}

func TestNthConnHelloDefaultRegistrationLoopback(t *testing.T) {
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
	copy(devID[:], []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0x01, 0x23, 0x45, 0x67, 0x89, 0x01, 0x23, 0x45, 0x67, 0x89, 0x01, 0x23, 0x45, 0x67, 0x89, 0x01})

	store := NewDeviceKeyStore()
	store.Put(&DeviceKeyRecord{
		ID:         devID,
		IP:         "192.168.1.1",
		OTP:        "pepe00",
		DevicePub:  &devKey.RSAPublicKey,
		ServerPriv: srvKey,
		PairedAt:   time.Now(),
	})

	liveNSPHex := "010000004e020102020103020100020100720204000000080201000201000200002303000000230200000010303132393032323030373030303033320000000a352e342e307233612e3000000000"
	liveHelloPDU, err := hex.DecodeString(liveNSPHex)
	if err != nil {
		t.Fatal(err)
	}

	cConn, sConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ServeCSPWithConfig(sConn, ServeConfig{
			OTPs:        []string{"pepe00"},
			ServerKey:   srvKey,
			SymKeyBits:  128,
			Store:       store,
			ReadTimeout: 5 * time.Second,
		})
	}()

	_, sess := runClientHandshake(t, cConn, devID, devKey, &srvKey.RSAPublicKey, "pepe00", false, 128)
	// Read endian config sent immediately after tunnel up.
	cfgFrame, err := csp.ReadFrame(cConn)
	if err != nil {
		t.Fatalf("read endian cfg: %v", err)
	}
	if cfgPlain, err := sess.Open(cfgFrame); err != nil || !bytes.Equal(cfgPlain, BuildNthEndianConfig()) {
		t.Fatalf("endian cfg mismatch: %x err=%v", cfgPlain, err)
	}

	// Send real NS5GT OID_NSRD_NTH_CONN_HELLO ("2B") inside NthTagNSP.
	if err := csp.WriteFrame(cConn, sess.Seal(WrapNthNSP(liveHelloPDU))); err != nil {
		t.Fatalf("send 2B hello: %v", err)
	}

	// Reply 1 must be SET_REQ OID_MCGUID_DB_VSYS_INFO with version=3, domain=1, device=1.
	f1, err := csp.ReadFrame(cConn)
	if err != nil {
		t.Fatalf("read reply 1: %v", err)
	}
	p1, err := sess.Open(f1)
	if err != nil || len(p1) <= ServerNthNSPHeaderLen || p1[0] != NthTagNSP {
		t.Fatalf("reply 1 open err=%v plain=%x", err, p1)
	}
	m1, err := Parse(p1[ServerNthNSPHeaderLen:])
	if err != nil {
		t.Fatalf("parse reply 1 NSP: %v", err)
	}
	if m1.PDU != PDUSetReq || m1.Version != 3 || len(m1.Varbinds) != 1 || m1.Varbinds[0].OID != OIDMCGUIDVsysInfo {
		t.Fatalf("unexpected reply 1: %+v", m1)
	}
	if sum := DecodeNSPMessage(m1).Summary(); !strings.Contains(sum, `OID_MCGUID_DB_VSYS_INFO=[serial="0129022007000032", "root", 1, 1]`) {
		t.Fatalf("reply 1 summary = %q", sum)
	}

	// Reply 2 must be GET_REQ OID_DEV_INFO with version=3 and serial.
	f2, err := csp.ReadFrame(cConn)
	if err != nil {
		t.Fatalf("read reply 2: %v", err)
	}
	p2, err := sess.Open(f2)
	if err != nil || len(p2) <= ServerNthNSPHeaderLen || p2[0] != NthTagNSP {
		t.Fatalf("reply 2 open err=%v plain=%x", err, p2)
	}
	m2, err := Parse(p2[ServerNthNSPHeaderLen:])
	if err != nil {
		t.Fatalf("parse reply 2 NSP: %v", err)
	}
	if m2.PDU != PDUGetReq || m2.Version != 3 || len(m2.Varbinds) != 1 || m2.Varbinds[0].OID != OIDDevInfo {
		t.Fatalf("unexpected reply 2: %+v", m2)
	}

	// Verify store recorded serial, OS version, and stable domain/device IDs.
	rec, ok := store.Get(devID)
	if !ok || rec.DomainID != 1 || rec.DeviceID != 1 || rec.Serial != "0129022007000032" || rec.OSVersion != "5.4.0r3a.0" {
		t.Fatalf("stored registration = %+v (ok=%v)", rec, ok)
	}

	// Re-registering the same device must keep (1, 1), not increment DeviceID.
	dom2, dev2 := store.RegisterHello(devID, "192.168.1.1", "0129022007000032", "5.4.0r3a.0", time.Now())
	if dom2 != 1 || dev2 != 1 {
		t.Fatalf("repeat RegisterHello = (%d, %d), want (1, 1)", dom2, dev2)
	}

	// Send real NS5GT OID_DEVICE_DIRECTIVE_NSMGMT_DIRTY GET_REQ (rid=30, [1, 1, 1])
	// and verify automatic GET_RES ACK (rid=30, ver=3, [1, 1]) + ConfigDirty flag.
	liveDirtyHex := "010000003b0201020201030201000201007002040000001e0201000201000b0000210300000010000000010000000100000001ff77ff7700000000"
	liveDirtyPDU, err := hex.DecodeString(liveDirtyHex)
	if err != nil {
		t.Fatal(err)
	}
	if err := csp.WriteFrame(cConn, sess.Seal(WrapNthNSP(liveDirtyPDU))); err != nil {
		t.Fatalf("send dirty-bit req: %v", err)
	}
	f3, err := csp.ReadFrame(cConn)
	if err != nil {
		t.Fatalf("read dirty-bit ack: %v", err)
	}
	p3, err := sess.Open(f3)
	if err != nil || len(p3) <= ServerNthNSPHeaderLen || p3[0] != NthTagNSP {
		t.Fatalf("dirty-bit ack open err=%v plain=%x", err, p3)
	}
	m3, err := Parse(p3[ServerNthNSPHeaderLen:])
	if err != nil {
		t.Fatalf("parse dirty-bit ack: %v", err)
	}
	if m3.PDU != PDUGetRes || m3.RequestID != 30 || m3.Version != 3 || len(m3.Varbinds) != 1 || m3.Varbinds[0].OID != OIDNsmgmtDirty {
		t.Fatalf("unexpected dirty-bit ack: %+v", m3)
	}
	if sum := DecodeNSPMessage(m3).Summary(); !strings.Contains(sum, "GET_RES rid=30 OID_DEVICE_DIRECTIVE_NSMGMT_DIRTY=[1, 1]") {
		t.Fatalf("dirty-bit ack summary = %q", sum)
	}
	rec, ok = store.Get(devID)
	if !ok || !rec.ConfigDirty || rec.DirtyAt.IsZero() {
		t.Fatalf("expected ConfigDirty=true after dirty-bit req, got %+v", rec)
	}

	_ = cConn.Close()
	<-done
}

func TestDeviceKeyStoreDeleteAndPersist(t *testing.T) {
	store := NewDeviceKeyStore()
	path := t.TempDir() + "/keys.json"
	if err := store.SetPath(path); err != nil {
		t.Fatal(err)
	}
	devKey, err := GenerateNetScreenKey(256)
	if err != nil {
		t.Fatal(err)
	}
	var id1, id2 [DeviceIDLen]byte
	id1[0] = 0x11
	id2[0] = 0x22
	store.Put(&DeviceKeyRecord{ID: id1, IP: "10.0.0.1", DevicePub: &devKey.RSAPublicKey, PairedAt: time.Now()})
	store.Put(&DeviceKeyRecord{ID: id2, IP: "10.0.0.2", DevicePub: &devKey.RSAPublicKey, PairedAt: time.Now()})

	if !store.DeleteHex(hex.EncodeToString(id1[:])) {
		t.Fatal("expected DeleteHex(id1) = true")
	}
	if store.DeleteHex(hex.EncodeToString(id1[:])) {
		t.Fatal("expected second DeleteHex(id1) = false")
	}
	if store.DeleteHex("not-valid-hex") {
		t.Fatal("expected DeleteHex(invalid) = false")
	}
	if store.Count() != 1 {
		t.Fatalf("count = %d, want 1", store.Count())
	}

	// Reload from disk and verify deletion persisted.
	reloaded := NewDeviceKeyStore()
	if err := reloaded.LoadFile(path); err != nil {
		t.Fatal(err)
	}
	if reloaded.Count() != 1 {
		t.Fatalf("reloaded count = %d, want 1", reloaded.Count())
	}
	if _, ok := reloaded.Get(id1); ok {
		t.Fatal("deleted id1 reappeared after reload")
	}
	if _, ok := reloaded.Get(id2); !ok {
		t.Fatal("kept id2 missing after reload")
	}
}
