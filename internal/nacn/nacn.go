// Package nacn implements the NetScreen NACN phone-home device-registration
// protocol (TCP 11122), reverse-engineered from backend.jar com.netscreen.nacn.
// All integers are big-endian.
//
// Request (device -> server):
//
//	header  01 01 00 00 | u32 body_len
//	body    u32 1 (version) | u32 body_len | TLV 0x7001 password |
//	        TLV 0x7002 serial | TLV 0x7003 policy domain
//	TLV     u32 type | u32 len | value
//
// Reply (server -> device):
//
//	header  01 01 00 00 | u32 body_len
//	body    TLV 0x0002 { TLV 0x8004 status(u32) | TLV 0x7005 message }
package nacn

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// Port is the NACN listener port.
const Port = 11122

var hdr = []byte{0x01, 0x01, 0x00, 0x00}

// TLV types.
const (
	tVersion  = 1
	tPassword = 0x7001
	tSerial   = 0x7002
	tDomain   = 0x7003
	tReply    = 0x0002
	tStatus   = 0x8004
	tMessage  = 0x7005
)

// Registration status codes (NacnManager).
const (
	StatusSuccess  = 1
	StatusUpdate   = 2
	StatusAuthFail = 3
	StatusNotFound = 4
	StatusBadIP    = 6
	StatusError    = -1
)

func tlv(t uint32, v []byte) []byte {
	out := make([]byte, 8+len(v))
	binary.BigEndian.PutUint32(out[0:4], t)
	binary.BigEndian.PutUint32(out[4:8], uint32(len(v)))
	copy(out[8:], v)
	return out
}

func header(body []byte) []byte {
	out := append([]byte{}, hdr...)
	n := make([]byte, 4)
	binary.BigEndian.PutUint32(n, uint32(len(body)))
	return append(out, n...)
}

// ParseHeader returns the body length from the 8-byte header.
func ParseHeader(h []byte) (int, error) {
	if len(h) != 8 || h[0] != 1 {
		return 0, errors.New("not a NACN header")
	}
	return int(binary.BigEndian.Uint32(h[4:8])), nil
}

// Request is the device's registration info.
type Request struct {
	Password, Serial, Domain string
}

// ParseRequest decodes a request body.
func ParseRequest(body []byte) (*Request, error) {
	if len(body) < 8 || binary.BigEndian.Uint32(body[0:4]) != tVersion {
		return nil, errors.New("bad NACN version")
	}
	pos := 8
	want := []struct {
		t    uint32
		dest *string
	}{{tPassword, nil}, {tSerial, nil}, {tDomain, nil}}
	r := &Request{}
	want[0].dest, want[1].dest, want[2].dest = &r.Password, &r.Serial, &r.Domain
	for _, w := range want {
		if pos+8 > len(body) {
			return nil, io.ErrUnexpectedEOF
		}
		t := binary.BigEndian.Uint32(body[pos : pos+4])
		n := int(binary.BigEndian.Uint32(body[pos+4 : pos+8]))
		if t != w.t {
			return nil, fmt.Errorf("expected field %#x, got %#x", w.t, t)
		}
		if pos+8+n > len(body) {
			return nil, io.ErrUnexpectedEOF
		}
		*w.dest = string(body[pos+8 : pos+8+n])
		pos += 8 + n
	}
	return r, nil
}

// BuildRequest encodes a request as a device would send it (used in tests).
func BuildRequest(password, serial, domain string) []byte {
	fields := tlv(tPassword, []byte(password))
	fields = append(fields, tlv(tSerial, []byte(serial))...)
	fields = append(fields, tlv(tDomain, []byte(domain))...)
	body := make([]byte, 8)
	binary.BigEndian.PutUint32(body[0:4], tVersion)
	binary.BigEndian.PutUint32(body[4:8], uint32(8+len(fields)))
	body = append(body, fields...)
	return append(header(body), body...)
}

// BuildReply encodes a registration status reply.
func BuildReply(status int, message string) []byte {
	s := make([]byte, 4)
	binary.BigEndian.PutUint32(s, uint32(int32(status)))
	inner := append(tlv(tStatus, s), tlv(tMessage, []byte(message))...)
	body := tlv(tReply, inner)
	return append(header(body), body...)
}

// Registry records which serials have phoned home, mapping serial to source IP.
type Registry struct {
	mu   sync.Mutex
	seen map[string]string
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{seen: map[string]string{}} }

// Record stores a serial's IP and reports whether it was seen before.
func (r *Registry) Record(serial, ip string) (seenBefore bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, seenBefore = r.seen[serial]
	r.seen[serial] = ip
	return seenBefore
}

// Snapshot returns a copy of the serial-to-IP map.
func (r *Registry) Snapshot() map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]string, len(r.seen))
	for k, v := range r.seen {
		out[k] = v
	}
	return out
}

func readN(c net.Conn, n int) ([]byte, error) {
	buf := make([]byte, n)
	_, err := io.ReadFull(c, buf)
	return buf, err
}

// Serve accepts connections on ln and auto-accepts every device: any password,
// any domain. A new serial gets StatusSuccess, a repeat gets StatusUpdate.
func Serve(ln net.Listener, reg *Registry, logf func(string, ...any)) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	logf("[*] NACN phone-home listener on %s (auto-accept)", ln.Addr())
	for {
		conn, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil { // e.g. out of file descriptors: keep serving once it clears
			logf("[!] NACN accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go handle(conn, reg, logf)
	}
}

func handle(conn net.Conn, reg *Registry, logf func(string, ...any)) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second)) // a stalled device must not hold its socket forever
	ip, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	h, err := readN(conn, 8)
	if err != nil {
		return
	}
	blen, err := ParseHeader(h)
	if err != nil {
		logf("[!] NACN from %s: %v", ip, err)
		return
	}
	body, err := readN(conn, blen)
	if err != nil {
		return
	}
	req, err := ParseRequest(body)
	if err != nil {
		logf("[!] NACN from %s: %v", ip, err)
		return
	}
	status := StatusSuccess
	if reg.Record(req.Serial, ip) {
		status = StatusUpdate
	}
	logf("[+] NACN %s serial=%s domain=%s -> %d", ip, req.Serial, req.Domain, status)
	conn.Write(BuildReply(status, "NACN: registered device "+req.Serial))
}

// ListenAndServe starts a NACN listener on host:Port.
func ListenAndServe(host string, reg *Registry, logf func(string, ...any)) (net.Listener, error) {
	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", host, Port))
	if err != nil {
		return nil, err
	}
	go Serve(ln, reg, logf)
	return ln, nil
}
