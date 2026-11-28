package nsp

import (
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
)

// NetScreen RSA keys are serialized as a sequence of 2-byte big-endian
// length-prefixed fields:
//
//	public key:  len(n) n  len(e) e
//	private key: len(p) p  len(q) q  len(n) n  len(e) e  len(d) d
//
// Confirmed against the device server's config (devSvr.cfg ourRsaPrivateKey /
// theirRsaPublicKey) and nsRsaPublicKeyGetToMem / nsRsaPublicKeyConstructFromMem
// in .devSvrManager: p*q == n and e*d == 1 (mod phi). Keys are 256-bit for
// ScreenOS MTM device connections and 1024-bit for GUI connections.

// RSAPublicKey is n and e.
type RSAPublicKey struct {
	N *big.Int
	E *big.Int
}

// RSAPrivateKey adds p, q, and the private exponent d.
type RSAPrivateKey struct {
	RSAPublicKey
	P, Q, D *big.Int
}

func readFields(b []byte, want int) ([][]byte, error) {
	var out [][]byte
	pos := 0
	for pos+2 <= len(b) {
		n := int(binary.BigEndian.Uint16(b[pos : pos+2]))
		pos += 2
		if pos+n > len(b) {
			return nil, errors.New("truncated NetScreen key field")
		}
		out = append(out, b[pos:pos+n])
		pos += n
	}
	if pos != len(b) {
		return nil, errors.New("trailing byte in NetScreen key")
	}
	if want > 0 && len(out) != want {
		return nil, errors.New("unexpected NetScreen key field count")
	}
	return out, nil
}

// ParseNetScreenPublicKey parses a serialized public key (n, e).
func ParseNetScreenPublicKey(b []byte) (*RSAPublicKey, error) {
	f, err := readFields(b, 2)
	if err != nil {
		return nil, err
	}
	n := new(big.Int).SetBytes(f[0])
	e := new(big.Int).SetBytes(f[1])
	if n.Sign() <= 0 || e.Sign() <= 0 {
		return nil, errors.New("invalid NetScreen RSA public key")
	}
	return &RSAPublicKey{N: n, E: e}, nil
}

// ParseNetScreenPrivateKey parses a serialized private key (p, q, n, e, d).
func ParseNetScreenPrivateKey(b []byte) (*RSAPrivateKey, error) {
	f, err := readFields(b, 5)
	if err != nil {
		return nil, err
	}
	return &RSAPrivateKey{
		RSAPublicKey: RSAPublicKey{N: new(big.Int).SetBytes(f[2]), E: new(big.Int).SetBytes(f[3])},
		P:            new(big.Int).SetBytes(f[0]),
		Q:            new(big.Int).SetBytes(f[1]),
		D:            new(big.Int).SetBytes(f[4]),
	}, nil
}

// GenerateNetScreenKey generates a NetScreen-compatible RSA keypair of the
// requested bit length (e.g. 256 for ScreenOS MTM or 1024 for GUI).
// Go's crypto/rsa rejects keys below 1024 bits, so this uses crypto/rand.Prime.
func GenerateNetScreenKey(bits int) (*RSAPrivateKey, error) {
	if bits < 256 || bits%2 != 0 {
		return nil, fmt.Errorf("unsupported NetScreen RSA key size %d", bits)
	}
	e := big.NewInt(65537)
	one := big.NewInt(1)
	half := bits / 2
	for {
		p, err := rand.Prime(rand.Reader, half)
		if err != nil {
			return nil, err
		}
		q, err := rand.Prime(rand.Reader, half)
		if err != nil {
			return nil, err
		}
		if p.Cmp(q) == 0 {
			continue
		}
		n := new(big.Int).Mul(p, q)
		if n.BitLen() != bits {
			continue
		}
		pm1 := new(big.Int).Sub(p, one)
		qm1 := new(big.Int).Sub(q, one)
		phi := new(big.Int).Mul(pm1, qm1)
		d := new(big.Int).ModInverse(e, phi)
		if d == nil {
			continue
		}
		return &RSAPrivateKey{
			RSAPublicKey: RSAPublicKey{N: n, E: e},
			P:            p,
			Q:            q,
			D:            d,
		}, nil
	}
}

// bigIntToBytes matches .devSvrManager's nsBigIntGetToMem: minimal big-endian
// unsigned bytes, with 0 encoded as a single 0x00 byte (mpz_sizeinbase(0,2)==1).
func bigIntToBytes(x *big.Int) []byte {
	if x.Sign() == 0 {
		return []byte{0}
	}
	return x.Bytes()
}

// modSize is the modulus length in bytes.
func (k *RSAPublicKey) modSize() int { return (k.N.BitLen() + 7) / 8 }

// ChunkSize returns the maximum plaintext chunk size used by nsRsaEncryptText2:
// (bitLen(N) >> 3) - (1 if bitLen(N)%8 == 0 else 0).
// For a 256-bit key this is 31 bytes (52 B splits into 31 + 21); for a 1024-bit
// key this is 127 bytes (52 B fits in 1 chunk).
func (k *RSAPublicKey) ChunkSize() int {
	if k == nil || k.N == nil {
		return 0
	}
	bits := k.N.BitLen()
	sz := bits >> 3
	if bits%8 == 0 {
		sz--
	}
	if sz < 1 {
		return 0
	}
	return sz
}

// EncryptRaw is textbook RSA (c = m^e mod n) over a big-endian block shorter than
// the modulus, left-padded to modSize.
func (k *RSAPublicKey) EncryptRaw(msg []byte) ([]byte, error) {
	m := new(big.Int).SetBytes(msg)
	if m.Cmp(k.N) >= 0 {
		return nil, errors.New("message too large for RSA modulus")
	}
	c := new(big.Int).Exp(m, k.E, k.N)
	return leftPad(c.Bytes(), k.modSize()), nil
}

// DecryptRaw is textbook RSA (m = c^d mod n).
func (k *RSAPrivateKey) DecryptRaw(ciphertext []byte) []byte {
	c := new(big.Int).SetBytes(ciphertext)
	m := new(big.Int).Exp(c, k.D, k.N)
	return m.Bytes()
}

// EncryptText reproduces .devSvrManager's nsRsaEncryptText:
//
//	BE32(len(plain)) || bigIntToBytes(BigInt(plain)^e mod n)
func (k *RSAPublicKey) EncryptText(plain []byte) ([]byte, error) {
	if k == nil || k.N == nil || k.E == nil {
		return nil, errors.New("nil RSA public key")
	}
	if len(plain) == 0 {
		return nil, errors.New("empty plaintext")
	}
	m := new(big.Int).SetBytes(plain)
	if m.Cmp(k.N) >= 0 {
		return nil, errors.New("plaintext integer >= RSA modulus")
	}
	c := new(big.Int).Exp(m, k.E, k.N)
	cb := bigIntToBytes(c)
	out := make([]byte, 4+len(cb))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(plain)))
	copy(out[4:], cb)
	return out, nil
}

// DecryptText reproduces .devSvrManager's nsRsaDecryptText:
// reads BE32(plainLen), computes m = BigInt(ct[4:])^d mod n, and left-pads m
// with zero bytes to plainLen.
func (k *RSAPrivateKey) DecryptText(ct []byte) ([]byte, error) {
	if k == nil || k.N == nil || k.D == nil {
		return nil, errors.New("nil RSA private key")
	}
	if len(ct) < 5 {
		return nil, errors.New("truncated nsRsaDecryptText block")
	}
	plainLen := int(binary.BigEndian.Uint32(ct[0:4]))
	if plainLen == 0 || plainLen > 1<<20 {
		return nil, fmt.Errorf("invalid nsRsaDecryptText plainLen %d", plainLen)
	}
	c := new(big.Int).SetBytes(ct[4:])
	if c.Cmp(k.N) >= 0 {
		return nil, errors.New("ciphertext integer >= RSA modulus")
	}
	m := new(big.Int).Exp(c, k.D, k.N)
	mb := bigIntToBytes(m)
	if len(mb) > plainLen {
		return nil, fmt.Errorf("decrypted integer (%d bytes) exceeds plainLen (%d)", len(mb), plainLen)
	}
	out := make([]byte, plainLen)
	copy(out[plainLen-len(mb):], mb)
	return out, nil
}

// EncryptText2 reproduces .devSvrManager's nsRsaEncryptText2: splits plain into
// ChunkSize()-byte chunks, encrypts each with EncryptText, and encodes:
//
//	BE32(numChunks) || concat_i(BE32(len(enc_i)) || enc_i)
func (k *RSAPublicKey) EncryptText2(plain []byte) ([]byte, error) {
	chunkSize := k.ChunkSize()
	if chunkSize <= 0 {
		return nil, errors.New("invalid RSA modulus for EncryptText2")
	}
	if len(plain) == 0 {
		return nil, errors.New("empty plaintext")
	}
	numChunks := (len(plain) + chunkSize - 1) / chunkSize
	out := make([]byte, 4, 4+numChunks*(8+k.modSize()))
	binary.BigEndian.PutUint32(out[0:4], uint32(numChunks))
	var lb [4]byte
	for off := 0; off < len(plain); off += chunkSize {
		end := off + chunkSize
		if end > len(plain) {
			end = len(plain)
		}
		enc, err := k.EncryptText(plain[off:end])
		if err != nil {
			return nil, err
		}
		binary.BigEndian.PutUint32(lb[:], uint32(len(enc)))
		out = append(out, lb[:]...)
		out = append(out, enc...)
	}
	return out, nil
}

// DecryptText2 reproduces .devSvrManager's nsRsaDecryptText2.
func (k *RSAPrivateKey) DecryptText2(ct []byte) ([]byte, error) {
	if len(ct) < 4 {
		return nil, errors.New("truncated nsRsaDecryptText2 input")
	}
	numChunks := int(binary.BigEndian.Uint32(ct[0:4]))
	if numChunks == 0 || numChunks > 1024 {
		return nil, fmt.Errorf("invalid nsRsaDecryptText2 chunk count %d", numChunks)
	}
	pos := 4
	var plain []byte
	for i := 0; i < numChunks; i++ {
		if pos+4 > len(ct) {
			return nil, errors.New("truncated nsRsaDecryptText2 chunk length")
		}
		clen := int(binary.BigEndian.Uint32(ct[pos : pos+4]))
		pos += 4
		if clen < 5 || pos+clen > len(ct) {
			return nil, errors.New("truncated nsRsaDecryptText2 chunk body")
		}
		chunk, err := k.DecryptText(ct[pos : pos+clen])
		if err != nil {
			return nil, err
		}
		plain = append(plain, chunk...)
		pos += clen
	}
	return plain, nil
}

// SignText reproduces .devSvrManager's nsRsaSignText: raw unpadded textbook RSA
// signature over SHA-1(data):
//
//	sig = bigIntToBytes(BigInt(SHA1(data))^d mod n)
func (k *RSAPrivateKey) SignText(data []byte) ([]byte, error) {
	if k == nil || k.N == nil || k.D == nil {
		return nil, errors.New("nil RSA private key")
	}
	sum := sha1.Sum(data)
	m := new(big.Int).SetBytes(sum[:])
	if m.Cmp(k.N) >= 0 {
		return nil, errors.New("RSA modulus too small for SHA-1 digest")
	}
	s := new(big.Int).Exp(m, k.D, k.N)
	return bigIntToBytes(s), nil
}

// VerifyText reproduces .devSvrManager's nsRsaVerifyText: computes
// v = BigInt(sig)^e mod n, checks len(v) <= 20, left-pads to 20 bytes, and
// compares against SHA-1(data).
func (k *RSAPublicKey) VerifyText(sig, data []byte) bool {
	if k == nil || k.N == nil || k.E == nil || len(sig) == 0 {
		return false
	}
	s := new(big.Int).SetBytes(sig)
	if s.Cmp(k.N) >= 0 {
		return false
	}
	v := new(big.Int).Exp(s, k.E, k.N)
	vb := bigIntToBytes(v)
	if len(vb) > sha1.Size {
		return false
	}
	var recovered [sha1.Size]byte
	copy(recovered[sha1.Size-len(vb):], vb)
	want := sha1.Sum(data)
	return subtle.ConstantTimeCompare(recovered[:], want[:]) == 1
}

func leftPad(b []byte, size int) []byte {
	if len(b) >= size {
		return b
	}
	out := make([]byte, size)
	copy(out[size-len(b):], b)
	return out
}

// Marshal serializes a public key back to the NetScreen format.
func (k *RSAPublicKey) Marshal() []byte {
	n := bigIntToBytes(k.N)
	e := bigIntToBytes(k.E)
	out := make([]byte, 0, 4+len(n)+len(e))
	out = append(out, byte(len(n)>>8), byte(len(n)))
	out = append(out, n...)
	out = append(out, byte(len(e)>>8), byte(len(e)))
	out = append(out, e...)
	return out
}

// DefaultServerKeyHex is ourRsaPrivateKey from the bundled devSvr.cfg. It is the
// key the device server would present; override with a real deployment's key.
const DefaultServerKeyHex = "0010E323C9F92010201D7DB795932409DA450010F5007A951EBA8D3FBE5885A97030C8610020D961AD0EC9086D02C7B4A6784BF94D7B094F5460A1BCB479A164A2CC77319C2500012300200C6BFB42AC66E1A8632EE4F0EE66046D53444A0C05A76E1EE13807BF1448A08B"

// LoadDefaultServerKey parses DefaultServerKeyHex into ServerKey.
func LoadDefaultServerKey() error {
	b, err := hexDecode(DefaultServerKeyHex)
	if err != nil {
		return err
	}
	k, err := ParseNetScreenPrivateKey(b)
	if err != nil {
		return err
	}
	ServerKey = k
	return nil
}

func hexDecode(s string) ([]byte, error) {
	out := make([]byte, len(s)/2)
	for i := 0; i < len(out); i++ {
		var hi, lo byte
		var err error
		if hi, err = hexNib(s[2*i]); err != nil {
			return nil, err
		}
		if lo, err = hexNib(s[2*i+1]); err != nil {
			return nil, err
		}
		out[i] = hi<<4 | lo
	}
	return out, nil
}

func hexNib(c byte) (byte, error) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', nil
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, nil
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, nil
	}
	return 0, errors.New("bad hex")
}
