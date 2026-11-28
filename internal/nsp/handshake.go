package nsp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
)

// Protocol Edition Tags (PET) sent as the first 4-byte length-prefixed frame on
// TCP connect by tcpPlugSendProtocolEditionTag (.devSvrManager 0x0816efc0).
// The server dispatches the protocol stack from this tag in connMgrDataHandler
// / incomingDeviceConnection and sends NO reply to the PET frame itself.
const (
	PETCryptoMTM uint32 = 0x81000102 // ScreenOS device: tcpPlug -> nsCryptoMTMPlug -> nsNthConnPlug -> CSP
	PETPlain     uint32 = 0x81000101 // ScreenOS device: tcpPlug -> nsNthConnPlug -> CSP (no encryption)
	PETTLS       uint32 = 0x00544c53 // "TLS": IDP device -> nsNthConnPlug (protocolType=1)
)

// nsCryptoMTMPlug message types, status codes, and fixed wire sizes
// (verified from nsCryptoMTMPlugServerRecv_S0/S1 and LowerPlugData/TopPlugData).
const (
	MsgExAsymKey    uint16 = 1 // Client -> Server, first connect (0x22e = 558 bytes)
	MsgExAsymKeyAck uint16 = 2 // Server -> Client, first connect ack (0x21a = 538 bytes)
	MsgExSymKey     uint16 = 3 // Client -> Server, symmetric key exchange (0x41c = 1052 bytes)
	MsgExSymKeyAck  uint16 = 4 // Server -> Client, symmetric key ack (0x408 = 1032 bytes)
	MsgExData       uint16 = 5 // Bidirectional steady-state encrypted data (>= 0x1c = 28 bytes)

	StatusOK   uint16 = 1
	StatusFail uint16 = 3

	ExAsymKeyLen    = 0x22e // 558 bytes
	ExAsymKeyAckLen = 0x21a // 538 bytes
	ExSymKeyLen     = 0x41c // 1052 bytes
	ExSymKeyAckLen  = 0x408 // 1032 bytes
	ExDataMinLen    = 0x1c  // 28 bytes (header 8 + 0 ciphertext + HMAC 20)

	DeviceIDLen   = 21
	RandBitsLen   = 48
	SymPayloadLen = 4 + RandBitsLen // 52 bytes: BE32(symKeyBits) || randBits[48]
)

// nsNthConnPlug 4-byte message tags used inside the encrypted tunnel
// (EX_DATA_MSG #5) for ScreenOS devices (protocolType=0, verified from
// nsNthConnPlugLowerPlugData jump table 0x082361f8 and nsNthConnPlugTopPlugData).
const (
	NthTagCfg        byte = 0x01 // Endian/config message (server sends 01 00 00 00 00 00 00 02 on tunnel up)
	NthTagHB         byte = 0x02 // Heartbeat request (02 00 00 00)
	NthTagThreatFlow byte = 0x03 // IMSAGENT_THREAT_FLOW_MSG_TAG (log/threat flow)
	NthTagNSP        byte = 0x04 // IMSAGENT_NSP_MSG_TAG (raw NSP PDU follows 4-byte header)
	NthTagHBResp     byte = 0x05 // Heartbeat response (05 00 00 00)
	NthTagTF         byte = 0x09 // IMSAGENT_TF_MSG_TAG
)

// kdfConst is the 56-byte constant from the device server's nsKeyExpand
// (.devSvrManager .rodata 0x8298580). The key schedule derives from it.
var kdfConst = []byte{
	0x29, 0x6f, 0x58, 0xa0, 0xad, 0x84, 0xab, 0x3c, 0x01, 0x9c, 0x5b, 0x95, 0x41, 0x09, 0x8b, 0xdf,
	0xde, 0x23, 0x94, 0xb1, 0x7c, 0x44, 0x43, 0x54, 0xee, 0x22, 0xa4, 0x61, 0x3c, 0x2f, 0xcc, 0x84,
	0xfe, 0x2b, 0x90, 0x7b, 0x1c, 0x54, 0x43, 0x92, 0xfe, 0x83, 0x5b, 0xfc, 0x70, 0x05, 0x3f, 0x94,
	0x70, 0x25, 0x3f, 0xc4, 0x33, 0x45, 0x19, 0xcd,
}

// KeyExpand reproduces the device server's nsKeyExpand: a counter-mode HMAC-SHA1
// KDF. Each 20-byte block is HMAC-SHA1(key = BE32(counter) || kdfConst[4:],
// msg = seed), with the counter starting at 0. The seed is the first-connect OTP
// (the device's `set nsm init otp`, the server's clientOneTimePassword).
//
// Verified against ground truth from the binary: KeyExpand([]byte("pepe00"), 20)
// equals 96d5a028...8e49, and that key verifies a real captured device hello.
func KeyExpand(seed []byte, outLen int) []byte {
	out := make([]byte, 0, outLen)
	block := make([]byte, 56)
	copy(block[4:], kdfConst[4:])
	for counter := uint32(0); len(out) < outLen; counter++ {
		binary.BigEndian.PutUint32(block[0:4], counter)
		mac := hmac.New(sha1.New, block)
		mac.Write(seed)
		out = append(out, mac.Sum(nil)...)
	}
	return out[:outLen]
}

// HelloKey returns the 20-byte HMAC key for the first-connect hello, derived from
// the OTP.
func HelloKey(otp string) []byte {
	return KeyExpand([]byte(otp), 20)
}

// --- Message #1 (EX_ASYM_KEY_MSG) & Message #2 (EX_ASYM_KEY_ACK_MSG) ---

// Hello holds the fields the server reads from a first-connect hello (message #1).
type Hello struct {
	Code    int              // bytes 0..1, must be 1
	ID      [DeviceIDLen]byte // 21-byte key-exchange device ID at body[0x02:0x17]
	PubKey  []byte           // device RSA public key, body[0x1a : 0x1a+keyLen]
	MAC     []byte           // HMAC-SHA1 at body[0x21a:0x22e]
	macData []byte           // the region the MAC covers, body[0x18:0x21a]
}

// ParseHello decodes a first-connect hello body (without the 4-byte frame length).
func ParseHello(body []byte) (*Hello, bool) {
	if len(body) < ExAsymKeyLen {
		return nil, false
	}
	keyLen := int(binary.BigEndian.Uint16(body[0x18:0x1a]))
	h := &Hello{
		Code:    int(binary.BigEndian.Uint16(body[0:2])),
		MAC:     body[0x21a:0x22e],
		macData: body[0x18:0x21a],
	}
	copy(h.ID[:], body[0x02:0x17])
	if keyLen <= 0x200 && 0x1a+keyLen <= 0x21a {
		h.PubKey = body[0x1a : 0x1a+keyLen]
	}
	return h, true
}

// Verify checks the hello's HMAC against the key derived from the OTP. It mirrors
// nsCryptoMTMPlugServerRecv_S0: HMAC-SHA1(HelloKey(otp), hello[0x18:0x21a]) must
// equal hello[0x21a:0x22e].
func (h *Hello) Verify(otp string) bool {
	mac := hmac.New(sha1.New, HelloKey(otp))
	mac.Write(h.macData)
	return hmac.Equal(mac.Sum(nil), h.MAC)
}

// BuildHello constructs a client first-connect hello (message #1, 0x22e bytes)
// matching nsCryptoMTMPlugLowerPlugConnect (.devSvrManager 0x0816a45a).
func BuildHello(id [DeviceIDLen]byte, clientPub *RSAPublicKey, otp string) []byte {
	out := make([]byte, ExAsymKeyLen)
	binary.BigEndian.PutUint16(out[0:2], MsgExAsymKey)
	copy(out[0x02:0x17], id[:])
	pub := clientPub.Marshal()
	binary.BigEndian.PutUint16(out[0x18:0x1a], uint16(len(pub)))
	copy(out[0x1a:], pub)
	mac := hmac.New(sha1.New, HelloKey(otp))
	mac.Write(out[0x18:0x21a])
	copy(out[0x21a:0x22e], mac.Sum(nil))
	return out
}

// BuildHelloReply constructs the server's reply (message #2, 0x21a bytes) to a
// device hello, exactly as nsCryptoMTMPlugServerRecv_S0 emits it:
//
//	[0x000:0x002] code   = htons(2)
//	[0x002:0x004] status = htons(1)
//	[0x004:0x006] L      = htons(len(serverPub))
//	[0x006:0x006+L]      server RSA public key, NetScreen form (len(n) n len(e) e)
//	[0x006+L:0x206]      zero padding
//	[0x206:0x21a]        HMAC-SHA1(HelloKey(otp), reply[0x004:0x206])
func BuildHelloReply(hello []byte, serverPub *RSAPublicKey, otp string) []byte {
	out := make([]byte, ExAsymKeyAckLen)
	binary.BigEndian.PutUint16(out[0:2], MsgExAsymKeyAck)
	binary.BigEndian.PutUint16(out[2:4], StatusOK)
	pub := serverPub.Marshal()
	binary.BigEndian.PutUint16(out[4:6], uint16(len(pub)))
	copy(out[6:], pub)
	mac := hmac.New(sha1.New, HelloKey(otp))
	mac.Write(out[4:0x206])
	copy(out[0x206:0x21a], mac.Sum(nil))
	return out
}

// BuildHelloReject constructs the server's rejection reply (message #2 with
// status = 3), matching nsCryptoMTMPlugServerRecv_S0's HMAC-mismatch path.
func BuildHelloReject() []byte {
	out := make([]byte, ExAsymKeyAckLen)
	binary.BigEndian.PutUint16(out[0:2], MsgExAsymKeyAck)
	binary.BigEndian.PutUint16(out[2:4], StatusFail)
	return out
}

// ParseHelloReply parses and verifies a server message #2 (client-side helper).
func ParseHelloReply(body []byte, otp string) (status uint16, serverPub *RSAPublicKey, err error) {
	if len(body) < ExAsymKeyAckLen {
		return 0, nil, fmt.Errorf("short message #2 (%d < %d)", len(body), ExAsymKeyAckLen)
	}
	code := binary.BigEndian.Uint16(body[0:2])
	if code != MsgExAsymKeyAck {
		return 0, nil, fmt.Errorf("unexpected message #2 code %d", code)
	}
	status = binary.BigEndian.Uint16(body[2:4])
	if status != StatusOK {
		return status, nil, fmt.Errorf("server rejected hello with status %d", status)
	}
	mac := hmac.New(sha1.New, HelloKey(otp))
	mac.Write(body[4:0x206])
	if !hmac.Equal(mac.Sum(nil), body[0x206:0x21a]) {
		return status, nil, errors.New("message #2 HMAC mismatch")
	}
	pubLen := int(binary.BigEndian.Uint16(body[4:6]))
	if pubLen == 0 || 6+pubLen > 0x206 {
		return status, nil, fmt.Errorf("invalid server pubkey length %d", pubLen)
	}
	serverPub, err = ParseNetScreenPublicKey(body[6 : 6+pubLen])
	return status, serverPub, err
}

// --- Message #3 (EX_SYM_KEY_MSG) & Message #4 (EX_SYM_KEY_ACK_MSG) ---

// SymKeyMsg holds the parsed fields of message #3 (0x41c bytes):
//
//	[0x000:0x002] code   = htons(3)
//	[0x002:0x017] id[21] (21-byte device ID)
//	[0x017]       pad
//	[0x018:0x01a] encLen = htons(len(enc))
//	[0x01a:0x21a] enc    = nsRsaEncryptText2(serverPub, BE32(symKeyBits) || clientRand[48])
//	[0x21a:0x21c] sigLen = htons(len(sig))
//	[0x21c:0x41c] sig    = nsRsaSignText(clientPriv, enc)
type SymKeyMsg struct {
	ID  [DeviceIDLen]byte
	Enc []byte
	Sig []byte
}

// ParseSymKeyMsg parses a message #3 body.
func ParseSymKeyMsg(body []byte) (*SymKeyMsg, error) {
	if len(body) < ExSymKeyLen {
		return nil, fmt.Errorf("short message #3 (%d < %d)", len(body), ExSymKeyLen)
	}
	code := binary.BigEndian.Uint16(body[0:2])
	if code != MsgExSymKey {
		return nil, fmt.Errorf("unexpected message #3 code %d", code)
	}
	encLen := int(binary.BigEndian.Uint16(body[0x18:0x1a]))
	if encLen == 0 || encLen > 0x200 {
		return nil, fmt.Errorf("invalid message #3 encLen %d", encLen)
	}
	sigLen := int(binary.BigEndian.Uint16(body[0x21a:0x21c]))
	if sigLen == 0 || sigLen > 0x200 {
		return nil, fmt.Errorf("invalid message #3 sigLen %d", sigLen)
	}
	m := &SymKeyMsg{
		Enc: append([]byte(nil), body[0x1a:0x1a+encLen]...),
		Sig: append([]byte(nil), body[0x21c:0x21c+sigLen]...),
	}
	copy(m.ID[:], body[0x02:0x17])
	return m, nil
}

// BuildSymKeyMsg builds a client message #3 (0x41c bytes) matching
// nsCryptoMTMPlugClientSend_S1 (.devSvrManager 0x08168fd0).
func BuildSymKeyMsg(id [DeviceIDLen]byte, serverPub *RSAPublicKey, clientPriv *RSAPrivateKey, symKeyBits uint32, clientRand [RandBitsLen]byte) ([]byte, error) {
	if !ValidSymKeyBits(symKeyBits) {
		return nil, fmt.Errorf("unsupported symmetric key length %d", symKeyBits)
	}
	var plain [SymPayloadLen]byte
	binary.BigEndian.PutUint32(plain[0:4], symKeyBits)
	copy(plain[4:], clientRand[:])

	enc, err := serverPub.EncryptText2(plain[:])
	if err != nil {
		return nil, err
	}
	if len(enc) > 0x200 {
		return nil, fmt.Errorf("encrypted symmetric payload too large (%d > 512)", len(enc))
	}
	sig, err := clientPriv.SignText(enc)
	if err != nil {
		return nil, err
	}
	if len(sig) > 0x200 {
		return nil, fmt.Errorf("signature too large (%d > 512)", len(sig))
	}

	out := make([]byte, ExSymKeyLen)
	binary.BigEndian.PutUint16(out[0:2], MsgExSymKey)
	copy(out[0x02:0x17], id[:])
	binary.BigEndian.PutUint16(out[0x18:0x1a], uint16(len(enc)))
	copy(out[0x1a:], enc)
	binary.BigEndian.PutUint16(out[0x21a:0x21c], uint16(len(sig)))
	copy(out[0x21c:], sig)
	return out, nil
}

// ValidSymKeyBits mirrors nsCryptoMTMCheckKeyLength (.devSvrManager 0x08169530):
// allowed AES key sizes are 0 (HMAC-only), 128, 192, and 256 bits.
func ValidSymKeyBits(bits uint32) bool {
	return bits == 0 || bits == 128 || bits == 192 || bits == 256
}

// NegotiateSymKeyBits mirrors nsCryptoMTMPlugServerRecv_S1: 0xffff is treated
// as 0, both sides must specify valid key lengths, and the negotiated strength
// is max(serverBits, clientBits).
func NegotiateSymKeyBits(serverBits, clientBits uint32) (uint32, error) {
	if serverBits == 0xffff {
		serverBits = 0
	}
	if !ValidSymKeyBits(serverBits) {
		return 0, fmt.Errorf("invalid server symmetric key length %d", serverBits)
	}
	if !ValidSymKeyBits(clientBits) {
		return 0, fmt.Errorf("invalid client symmetric key length %d", clientBits)
	}
	if clientBits > serverBits {
		return clientBits, nil
	}
	return serverBits, nil
}

// VerifyAndDecryptSymKeyMsg verifies message #3's RSA signature over the
// ciphertext slice using devicePub and decrypts the 52-byte symmetric key
// payload using serverPriv.
func VerifyAndDecryptSymKeyMsg(msg *SymKeyMsg, devicePub *RSAPublicKey, serverPriv *RSAPrivateKey) (clientKeyBits uint32, clientRand [RandBitsLen]byte, err error) {
	if !devicePub.VerifyText(msg.Sig, msg.Enc) {
		return 0, clientRand, errors.New("message #3 RSA signature verification failed")
	}
	plain, err := serverPriv.DecryptText2(msg.Enc)
	if err != nil {
		return 0, clientRand, fmt.Errorf("message #3 RSA decrypt failed: %w", err)
	}
	if len(plain) != SymPayloadLen {
		return 0, clientRand, fmt.Errorf("unexpected message #3 plaintext length %d (want %d)", len(plain), SymPayloadLen)
	}
	clientKeyBits = binary.BigEndian.Uint32(plain[0:4])
	if !ValidSymKeyBits(clientKeyBits) {
		return 0, clientRand, fmt.Errorf("unsupported client symmetric key length %d", clientKeyBits)
	}
	copy(clientRand[:], plain[4:SymPayloadLen])
	return clientKeyBits, clientRand, nil
}

// BuildSymKeyAck builds the server's message #4 (EX_SYM_KEY_ACK_MSG, 0x408 = 1032
// bytes) matching nsCryptoMTMPlugServerRecv_S1 (.devSvrManager 0x081695b0):
//
//	[0x000:0x002] code   = htons(4)
//	[0x002:0x004] status = htons(1)
//	[0x004:0x006] encLen = htons(len(enc))
//	[0x006:0x206] enc    = nsRsaEncryptText2(devicePub, BE32(negotiatedBits) || serverRand[48])
//	[0x206:0x208] sigLen = htons(len(sig))
//	[0x208:0x408] sig    = nsRsaSignText(serverPriv, enc)
func BuildSymKeyAck(devicePub *RSAPublicKey, serverPriv *RSAPrivateKey, negotiatedBits uint32, serverRand [RandBitsLen]byte) ([]byte, error) {
	if !ValidSymKeyBits(negotiatedBits) {
		return nil, fmt.Errorf("unsupported negotiated key length %d", negotiatedBits)
	}
	var plain [SymPayloadLen]byte
	binary.BigEndian.PutUint32(plain[0:4], negotiatedBits)
	copy(plain[4:], serverRand[:])

	enc, err := devicePub.EncryptText2(plain[:])
	if err != nil {
		return nil, err
	}
	if len(enc) > 0x200 {
		return nil, fmt.Errorf("encrypted ack payload too large (%d > 512)", len(enc))
	}
	sig, err := serverPriv.SignText(enc)
	if err != nil {
		return nil, err
	}
	if len(sig) > 0x200 {
		return nil, fmt.Errorf("ack signature too large (%d > 512)", len(sig))
	}

	out := make([]byte, ExSymKeyAckLen)
	binary.BigEndian.PutUint16(out[0:2], MsgExSymKeyAck)
	binary.BigEndian.PutUint16(out[2:4], StatusOK)
	binary.BigEndian.PutUint16(out[4:6], uint16(len(enc)))
	copy(out[6:], enc)
	binary.BigEndian.PutUint16(out[0x206:0x208], uint16(len(sig)))
	copy(out[0x208:], sig)
	return out, nil
}

// ParseSymKeyAck verifies and decrypts message #4 (client-side helper).
func ParseSymKeyAck(body []byte, serverPub *RSAPublicKey, clientPriv *RSAPrivateKey) (negotiatedBits uint32, serverRand [RandBitsLen]byte, err error) {
	if len(body) < ExSymKeyAckLen {
		return 0, serverRand, fmt.Errorf("short message #4 (%d < %d)", len(body), ExSymKeyAckLen)
	}
	code := binary.BigEndian.Uint16(body[0:2])
	if code != MsgExSymKeyAck {
		return 0, serverRand, fmt.Errorf("unexpected message #4 code %d", code)
	}
	status := binary.BigEndian.Uint16(body[2:4])
	if status != StatusOK {
		return 0, serverRand, fmt.Errorf("message #4 failed with status %d", status)
	}
	encLen := int(binary.BigEndian.Uint16(body[4:6]))
	if encLen == 0 || encLen > 0x200 {
		return 0, serverRand, fmt.Errorf("invalid message #4 encLen %d", encLen)
	}
	sigLen := int(binary.BigEndian.Uint16(body[0x206:0x208]))
	if sigLen == 0 || sigLen > 0x200 {
		return 0, serverRand, fmt.Errorf("invalid message #4 sigLen %d", sigLen)
	}
	enc := body[6 : 6+encLen]
	sig := body[0x208 : 0x208+sigLen]
	if !serverPub.VerifyText(sig, enc) {
		return 0, serverRand, errors.New("message #4 RSA signature verification failed")
	}
	plain, err := clientPriv.DecryptText2(enc)
	if err != nil {
		return 0, serverRand, fmt.Errorf("message #4 RSA decrypt failed: %w", err)
	}
	if len(plain) != SymPayloadLen {
		return 0, serverRand, fmt.Errorf("unexpected message #4 plaintext length %d", len(plain))
	}
	negotiatedBits = binary.BigEndian.Uint32(plain[0:4])
	if !ValidSymKeyBits(negotiatedBits) {
		return 0, serverRand, fmt.Errorf("unsupported negotiated key length %d", negotiatedBits)
	}
	copy(serverRand[:], plain[4:SymPayloadLen])
	return negotiatedBits, serverRand, nil
}

// --- Message #5 (EX_DATA_MSG): Stateful AES-CBC + HMAC-SHA1 ---

// CryptoSession holds the bidirectional stateful AES-CBC + HMAC-SHA1 keys
// negotiated by messages #3 and #4 (nsCryptoMTMPlug state 5).
//
// Key derivation (identical on client and server):
//
//	combined[0..47] = serverRand[0..47] XOR clientRand[0..47]
//	hmacKey         = combined[0:16]              (16 bytes, NOT 20)
//	ivEnc, ivDec    = combined[0:16]              (chained across packets)
//	aesKey          = combined[16 : 16+bits/8]    (16/24/32 bytes; skipped if bits==0)
type CryptoSession struct {
	SymKeyBits uint32
	hmacKey    [16]byte

	encMu sync.Mutex
	enc   cipher.BlockMode

	decMu sync.Mutex
	dec   cipher.BlockMode
}

// NewCryptoSession derives session keys from the exchanged 48-byte random blobs.
func NewCryptoSession(symKeyBits uint32, clientRand, serverRand [RandBitsLen]byte) (*CryptoSession, error) {
	if !ValidSymKeyBits(symKeyBits) {
		return nil, fmt.Errorf("unsupported symmetric key length %d", symKeyBits)
	}
	var combined [RandBitsLen]byte
	for i := range combined {
		combined[i] = serverRand[i] ^ clientRand[i]
	}
	s := &CryptoSession{SymKeyBits: symKeyBits}
	copy(s.hmacKey[:], combined[0:16])

	if symKeyBits > 0 {
		keyLen := int(symKeyBits / 8)
		block, err := aes.NewCipher(combined[16 : 16+keyLen])
		if err != nil {
			return nil, err
		}
		var ivEnc, ivDec [aes.BlockSize]byte
		copy(ivEnc[:], combined[0:16])
		copy(ivDec[:], combined[0:16])
		s.enc = cipher.NewCBCEncrypter(block, ivEnc[:])
		s.dec = cipher.NewCBCDecrypter(block, ivDec[:])
	}
	return s, nil
}

// Seal encrypts and authenticates plaintext into an EX_DATA_MSG (#5) body:
//
//	[0x000:0x002] code     = htons(5)
//	[0x002:0x004] status   = htons(1)
//	[0x004:0x008] plainLen = htonl(len(plaintext))
//	[0x008:0x008+padded]   AES-CBC(zero-padded plaintext), chaining IV across packets
//	[0x008+padded:+20]     HMAC-SHA1(hmacKey[0:16], frame[0x004 : 0x008+padded])
func (s *CryptoSession) Seal(plaintext []byte) []byte {
	paddedLen := ((len(plaintext) + aes.BlockSize - 1) / aes.BlockSize) * aes.BlockSize
	out := make([]byte, 8+paddedLen+sha1.Size)
	binary.BigEndian.PutUint16(out[0:2], MsgExData)
	binary.BigEndian.PutUint16(out[2:4], StatusOK)
	binary.BigEndian.PutUint32(out[4:8], uint32(len(plaintext)))
	copy(out[8:], plaintext)

	s.encMu.Lock()
	if s.enc != nil && paddedLen > 0 {
		s.enc.CryptBlocks(out[8:8+paddedLen], out[8:8+paddedLen])
	}
	s.encMu.Unlock()

	mac := hmac.New(sha1.New, s.hmacKey[:])
	mac.Write(out[4 : 8+paddedLen])
	copy(out[8+paddedLen:], mac.Sum(nil))
	return out
}

// Open verifies the HMAC-SHA1 and decrypts an EX_DATA_MSG (#5) body, advancing
// the stateful CBC decryption IV.
func (s *CryptoSession) Open(frame []byte) ([]byte, error) {
	if len(frame) < ExDataMinLen {
		return nil, fmt.Errorf("short EX_DATA_MSG (%d < %d)", len(frame), ExDataMinLen)
	}
	code := binary.BigEndian.Uint16(frame[0:2])
	if code != MsgExData {
		return nil, fmt.Errorf("expected EX_DATA_MSG (5), got %d", code)
	}
	status := binary.BigEndian.Uint16(frame[2:4])
	if status != StatusOK {
		return nil, fmt.Errorf("EX_DATA_MSG bad status %d", status)
	}
	ctLen := len(frame) - ExDataMinLen
	if ctLen%aes.BlockSize != 0 {
		return nil, fmt.Errorf("EX_DATA_MSG ciphertext length %d not multiple of 16", ctLen)
	}

	// Encrypt-then-MAC: verify HMAC before mutating CBC state.
	mac := hmac.New(sha1.New, s.hmacKey[:])
	mac.Write(frame[4 : 8+ctLen])
	if !hmac.Equal(mac.Sum(nil), frame[8+ctLen:8+ctLen+sha1.Size]) {
		return nil, errors.New("EX_DATA_MSG HMAC mismatch")
	}

	plainLen := int(binary.BigEndian.Uint32(frame[4:8]))
	if plainLen > ctLen || ctLen-plainLen > aes.BlockSize-1 {
		return nil, fmt.Errorf("EX_DATA_MSG invalid plainLen %d for ctLen %d", plainLen, ctLen)
	}

	buf := make([]byte, ctLen)
	copy(buf, frame[8:8+ctLen])

	s.decMu.Lock()
	if s.dec != nil && ctLen > 0 {
		s.dec.CryptBlocks(buf, buf)
	}
	s.decMu.Unlock()

	return buf[:plainLen], nil
}

// --- nsNthConnPlug inner tunnel framing helpers (ScreenOS protocolType=0) ---

// BuildNthEndianConfig builds the 8-byte endian configuration frame sent by
// nsNthConnSendEndianConfig (.devSvrManager 0x080a3a20) immediately upon
// entering the encrypted tunnel (state 5).
func BuildNthEndianConfig() []byte {
	return []byte{NthTagCfg, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02}
}

// BuildNthHB builds an inner-tunnel heartbeat request (02 00 00 00).
func BuildNthHB() []byte {
	return []byte{NthTagHB, 0x00, 0x00, 0x00}
}

// BuildNthHBResp builds an inner-tunnel heartbeat response (05 00 00 00).
func BuildNthHBResp() []byte {
	return []byte{NthTagHBResp, 0x00, 0x00, 0x00}
}

// WrapNthNSP prepends the 4-byte device-to-server IMSAGENT_NSP_MSG_TAG header
// (04 00 00 00) to a raw NSP PDU (matching .devSvrManager's
// nsNthConnPlugLowerPlugData at 0x080a40b1).
func WrapNthNSP(nspPDU []byte) []byte {
	out := make([]byte, 4+len(nspPDU))
	out[0] = NthTagNSP
	copy(out[4:], nspPDU)
	return out
}

// ServerNthNSPHeaderLen is the 20-byte (0x14) header prepended to server->device
// NSP PDUs inside EX_DATA_MSG (#5): 4B NthTagNSP (04 00 00 00) + 4B padding +
// 12B CSP DATA header (06 00 00 00 | src=1 | dst=1). Verified against both
// .devSvrManager nsNthConnPlugTopPlugData (0x080a4d62: sub $8 ahead of 12B CSP
// header) and ScreenOS 5.4 imsAgentXportData (0xe01d05: lea 0x14(%edx), %eax).
const ServerNthNSPHeaderLen = 20

// WrapServerNthNSP wraps a server->device NSP PDU with the 20-byte (0x14)
// NthConn + CSP DATA header expected by ScreenOS imsAgentXportData.
func WrapServerNthNSP(nspPDU []byte) []byte {
	out := make([]byte, ServerNthNSPHeaderLen+len(nspPDU))
	out[0] = NthTagNSP
	// Bytes [8:20]: 12-byte CSP DATA header (opcode=0x06, src=1, dst=1).
	out[8] = 0x06
	out[15] = 0x01
	out[19] = 0x01
	copy(out[ServerNthNSPHeaderLen:], nspPDU)
	return out
}

// UnwrapSessionKey recovers a raw RSA block using the server private key.
// Retained for backwards compatibility; use VerifyAndDecryptSymKeyMsg for the
// full message #3 verification and chunked nsRsaDecryptText2 unwrap.
func UnwrapSessionKey(priv *RSAPrivateKey, wrapped []byte) []byte {
	return priv.DecryptRaw(wrapped)
}
