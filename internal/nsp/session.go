package nsp

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"juniper/internal/csp"
)

// LogFunc logs a formatted line.
type LogFunc func(string, ...any)

// ServerKey is the server's RSA key (from devSvr.cfg ourRsaPrivateKey), used to
// reply to message #1, decrypt message #3, and sign message #4. nil disables
// the RSA steps (hello is still verified).
var ServerKey *RSAPrivateKey

// DefaultSymKeyBits is the server's minimum negotiated AES key strength in bits
// (0, 128, 192, or 256). Matches devSvr.cfg `cryptoKeyLength` (default 128).
var DefaultSymKeyBits uint32 = 128

// DefaultDeviceKeysFile is the JSON file used by ListenCSP to persist paired
// device RSA public keys across restarts so Nth-connects (message #3) keep
// working after a server restart. Set to "" to disable automatic persistence.
var DefaultDeviceKeysFile = "nsm_device_keys.json"

// DeviceKeyRecord persists a paired device's RSA public key and the server
// private key it was paired with, indexed by its 21-byte key-exchange ID.
// This enables Nth-connects (where the device skips #1/#2 and sends #3 first).
type DeviceKeyRecord struct {
	ID         [DeviceIDLen]byte
	IP         string
	OTP        string
	DevicePub  *RSAPublicKey
	ServerPriv *RSAPrivateKey
	PairedAt   time.Time
	DomainID    uint32
	DeviceID    uint32
	Serial      string
	OSVersion   string
	LastHello   time.Time
	ConfigDirty bool
	DirtyAt     time.Time
}

type persistedDeviceKey struct {
	ID           string    `json:"id"`
	IP           string    `json:"ip"`
	OTP          string    `json:"otp,omitempty"`
	DevicePubHex string    `json:"device_pub_hex"`
	PairedAt     time.Time `json:"paired_at"`
	DomainID     uint32    `json:"domain_id,omitempty"`
	DeviceID     uint32    `json:"device_id,omitempty"`
	Serial       string    `json:"serial,omitempty"`
	OSVersion    string    `json:"os_version,omitempty"`
}

// DeviceKeyStore is a thread-safe store of paired device keys with optional
// atomic JSON file persistence and write-through callbacks.
type DeviceKeyStore struct {
	mu      sync.RWMutex
	path    string
	onPut   func(DeviceKeyRecord)
	records map[[DeviceIDLen]byte]*DeviceKeyRecord
}

// NewDeviceKeyStore creates an empty in-memory device key store.
func NewDeviceKeyStore() *DeviceKeyStore {
	return &DeviceKeyStore{records: make(map[[DeviceIDLen]byte]*DeviceKeyRecord)}
}

// SetOnPut registers a callback invoked after a paired device record is stored
// via Put/PutErr (for example, to write through to SQLite).
func (s *DeviceKeyStore) SetOnPut(fn func(DeviceKeyRecord)) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.onPut = fn
	s.mu.Unlock()
}

// List returns a snapshot of all paired device records, newest first
// (tie-broken by 21-byte device ID).
func (s *DeviceKeyStore) List() []DeviceKeyRecord {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	out := make([]DeviceKeyRecord, 0, len(s.records))
	for _, rec := range s.records {
		if rec != nil {
			out = append(out, *rec)
		}
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if !out[i].PairedAt.Equal(out[j].PairedAt) {
			return out[i].PairedAt.After(out[j].PairedAt)
		}
		return hex.EncodeToString(out[i].ID[:]) < hex.EncodeToString(out[j].ID[:])
	})
	return out
}

// Path returns the configured persistence file path, or "" if in-memory only.
func (s *DeviceKeyStore) Path() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.path
}

// Count returns the number of paired device records in the store.
func (s *DeviceKeyStore) Count() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.records)
}

// SetPath configures a JSON backing file for the store and loads any existing
// records from it (a missing file is not an error). Subsequent Put/PutErr calls
// atomically persist updates to this path.
func (s *DeviceKeyStore) SetPath(path string) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.path = path
	if path == "" {
		return nil
	}
	return s.loadLocked(path)
}

// LoadFile loads persisted device records from path into the store.
func (s *DeviceKeyStore) LoadFile(path string) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked(path)
}

// SaveFile atomically writes all device records to path as JSON.
func (s *DeviceKeyStore) SaveFile(path string) error {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.saveLocked(path)
}

func (s *DeviceKeyStore) loadLocked(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if len(data) == 0 {
		return nil
	}
	var items []persistedDeviceKey
	if err := json.Unmarshal(data, &items); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	if s.records == nil {
		s.records = make(map[[DeviceIDLen]byte]*DeviceKeyRecord)
	}
	for _, it := range items {
		idBytes, err := hex.DecodeString(it.ID)
		if err != nil || len(idBytes) != DeviceIDLen {
			continue
		}
		pubBytes, err := hex.DecodeString(it.DevicePubHex)
		if err != nil {
			continue
		}
		pub, err := ParseNetScreenPublicKey(pubBytes)
		if err != nil {
			continue
		}
		var id [DeviceIDLen]byte
		copy(id[:], idBytes)
		s.records[id] = &DeviceKeyRecord{
			ID:        id,
			IP:        it.IP,
			OTP:       it.OTP,
			DevicePub: pub,
			PairedAt:  it.PairedAt,
			DomainID:  it.DomainID,
			DeviceID:  it.DeviceID,
			Serial:    it.Serial,
			OSVersion: it.OSVersion,
		}
	}
	return nil
}

func (s *DeviceKeyStore) saveLocked(path string) error {
	items := make([]persistedDeviceKey, 0, len(s.records))
	for _, rec := range s.records {
		if rec == nil || rec.DevicePub == nil {
			continue
		}
		items = append(items, persistedDeviceKey{
			ID:           hex.EncodeToString(rec.ID[:]),
			IP:           rec.IP,
			OTP:          rec.OTP,
			DevicePubHex: hex.EncodeToString(rec.DevicePub.Marshal()),
			PairedAt:     rec.PairedAt.UTC(),
			DomainID:     rec.DomainID,
			DeviceID:     rec.DeviceID,
			Serial:       rec.Serial,
			OSVersion:    rec.OSVersion,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].ID < items[j].ID
	})
	raw, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	tmp := fmt.Sprintf("%s.tmp.%d", path, time.Now().UnixNano())
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// Put stores or updates a paired device record by its 21-byte ID, persisting
// to disk if a backing path is configured.
func (s *DeviceKeyStore) Put(rec *DeviceKeyRecord) {
	_ = s.PutErr(rec)
}

// PutErr stores or updates a paired device record and returns any persistence error.
func (s *DeviceKeyStore) PutErr(rec *DeviceKeyRecord) error {
	if s == nil || rec == nil {
		return nil
	}
	s.mu.Lock()
	if s.records == nil {
		s.records = make(map[[DeviceIDLen]byte]*DeviceKeyRecord)
	}
	cp := *rec
	s.records[rec.ID] = &cp
	var err error
	if s.path != "" {
		err = s.saveLocked(s.path)
	}
	onPut := s.onPut
	s.mu.Unlock()
	if onPut != nil {
		onPut(cp)
	}
	return err
}

// Get retrieves a paired device record by its 21-byte ID.
func (s *DeviceKeyStore) Get(id [DeviceIDLen]byte) (*DeviceKeyRecord, bool) {
	if s == nil {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.records[id]
	if !ok {
		return nil, false
	}
	cp := *rec
	return &cp, true
}

// Delete removes a paired device record by its 21-byte ID, updating the backing
// persistence file if configured. It reports whether a record existed.
func (s *DeviceKeyStore) Delete(id [DeviceIDLen]byte) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.records[id]; !ok {
		return false
	}
	delete(s.records, id)
	if s.path != "" {
		_ = s.saveLocked(s.path)
	}
	return true
}

// DeleteHex removes a paired device record by its 42-character hex ID.
func (s *DeviceKeyStore) DeleteHex(idHex string) bool {
	raw, err := hex.DecodeString(strings.TrimSpace(idHex))
	if err != nil || len(raw) != DeviceIDLen {
		return false
	}
	var id [DeviceIDLen]byte
	copy(id[:], raw)
	return s.Delete(id)
}

// RegisterHello records a device's Group 35 NSRD hello metadata (serial, OS
// version, timestamp) and assigns a stable (domainID, deviceID) pair if not
// yet assigned. Safe for devices connecting over plain NthConn (no prior key).
func (s *DeviceKeyStore) RegisterHello(id [DeviceIDLen]byte, ip, serial, osVersion string, now time.Time) (domainID, deviceID uint32) {
	domainID = DefaultDomainID
	if domainID == 0 {
		domainID = 1
	}
	if s == nil {
		return domainID, 1
	}
	s.mu.Lock()
	if s.records == nil {
		s.records = make(map[[DeviceIDLen]byte]*DeviceKeyRecord)
	}
	var maxDevID uint32
	for _, r := range s.records {
		if r != nil && r.DeviceID > maxDevID {
			maxDevID = r.DeviceID
		}
	}
	rec, ok := s.records[id]
	if !ok || rec == nil {
		// Plain NthConn or unregistered ID: check if another record already has this serial.
		if serial != "" {
			for _, r := range s.records {
				if r != nil && r.Serial == serial && r.DeviceID > 0 {
					if r.DomainID > 0 {
						domainID = r.DomainID
					}
					deviceID = r.DeviceID
					r.OSVersion = osVersion
					r.LastHello = now
					if ip != "" {
						r.IP = ip
					}
					s.mu.Unlock()
					return domainID, deviceID
				}
			}
		}
		s.mu.Unlock()
		return domainID, maxDevID + 1
	}
	if rec.DomainID == 0 {
		rec.DomainID = domainID
	}
	if rec.DeviceID == 0 {
		rec.DeviceID = maxDevID + 1
	}
	if ip != "" {
		rec.IP = ip
	}
	if serial != "" {
		rec.Serial = serial
	}
	if osVersion != "" {
		rec.OSVersion = osVersion
	}
	rec.LastHello = now
	domainID, deviceID = rec.DomainID, rec.DeviceID
	if s.path != "" {
		_ = s.saveLocked(s.path)
	}
	s.mu.Unlock()
	return domainID, deviceID
}

// MarkConfigDirty flags a device as having reported out-of-band local config
// changes via OID_DEVICE_DIRECTIVE_NSMGMT_DIRTY.
func (s *DeviceKeyStore) MarkConfigDirty(id [DeviceIDLen]byte, ip string, at time.Time) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec, ok := s.records[id]; ok && rec != nil {
		rec.ConfigDirty = true
		rec.DirtyAt = at
		return
	}
	for _, rec := range s.records {
		if rec != nil && ip != "" && rec.IP == ip {
			rec.ConfigDirty = true
			rec.DirtyAt = at
			return
		}
	}
}

// FindByVerify searches paired records (preferring those with matching IP) for
// one whose stored RSA public key cryptographically verifies sig over data.
// This handles devices whose message #3 key-exchange ID differs from #1 without
// ever weakening signature verification.
func (s *DeviceKeyStore) FindByVerify(ip string, sig, data []byte) (*DeviceKeyRecord, bool) {
	if s == nil || len(sig) == 0 || len(data) == 0 {
		return nil, false
	}
	recs := s.List() // copies: no lock is held across the RSA checks
	for _, sameIP := range []bool{true, false} {
		for i := range recs {
			rec := &recs[i]
			if (rec.IP == ip) == sameIP && rec.DevicePub != nil && rec.DevicePub.VerifyText(sig, data) {
				return rec, true
			}
		}
	}
	return nil, false
}

// DeviceKeys is the process-wide store of paired devices used by ServeCSP.
var DeviceKeys = NewDeviceKeyStore()

// ServeConfig configures a single device connection handler.
type ServeConfig struct {
	OTPs        []string
	ServerKey   *RSAPrivateKey
	SymKeyBits  uint32
	Store       *DeviceKeyStore
	Logf        LogFunc
	ReadTimeout time.Duration
	// OnNSP is an optional callback invoked when a decoded NSP message arrives
	// over the tunnel (NthTagNSP 0x04). If it returns a non-empty reply PDU, it
	// is wrapped in NthTagNSP and sent back over the tunnel.
	OnNSP func(ip string, id [DeviceIDLen]byte, msg *Message) []byte
}

// ServeCSP handles one ScreenOS device connection on TCP port 7800:
//
//  1. Reads the initial 4-byte Protocol Edition Tag (PET, e.g. 0x81000102 for
//     nsCryptoMTMPlug) WITHOUT replying to it (the real .devSvrManager sends
//     zero bytes in reply to a PET).
//  2. On first connect, handles Message #1 (EX_ASYM_KEY_MSG, OTP HMAC + device
//     RSA pubkey) -> replies with Message #2 (EX_ASYM_KEY_ACK_MSG, server RSA
//     pubkey + OTP HMAC) and persists the device's keypair by its 21-byte ID.
//  3. Handles Message #3 (EX_SYM_KEY_MSG, RSA-signed & RSA-encrypted 52-byte
//     keylen+random) on either the same connection or a fresh Nth-connect ->
//     verifies signature, decrypts, negotiates AES key length, sends Message #4
//     (EX_SYM_KEY_ACK_MSG), derives stateful AES-CBC + HMAC-SHA1 session keys,
//     and immediately sends nsNthConnSendEndianConfig inside Message #5.
//  4. Decrypts steady-state Message #5 (EX_DATA_MSG) frames and dispatches the
//     inner nsNthConnPlug protocol (cfg, heartbeats 0x02->0x05, NSP PDUs 0x04).
func ServeCSP(conn net.Conn, otps []string, logf LogFunc) {
	ServeCSPWithConfig(conn, ServeConfig{
		OTPs:       otps,
		ServerKey:  ServerKey,
		SymKeyBits: DefaultSymKeyBits,
		Store:      DeviceKeys,
		Logf:       logf,
	})
}

type connState int

const (
	stateInit connState = iota
	stateWaitSymKey
	stateTunnel
	statePlainNth
)

// ServeCSPWithConfig runs the device connection handler with explicit config.
func ServeCSPWithConfig(conn net.Conn, cfg ServeConfig) {
	defer conn.Close()
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	otps := cfg.OTPs
	if len(otps) == 0 {
		otps = []string{"netscreen-ssp-otp-default"}
	}
	readTimeout := cfg.ReadTimeout
	if readTimeout <= 0 {
		readTimeout = 5 * time.Minute
	}
	store := cfg.Store
	if store == nil {
		store = DeviceKeys
	}
	srvKey := cfg.ServerKey

	ip := ""
	if addr := conn.RemoteAddr(); addr != nil {
		if h, _, err := net.SplitHostPort(addr.String()); err == nil {
			ip = h
		} else {
			ip = addr.String()
		}
	}

	logf("[+] %s connected", ip)
	Events.Add(ip, "connected", "")

	state := stateInit
	var (
		petSeen    uint32
		devID      [DeviceIDLen]byte
		devPub     *RSAPublicKey
		cryptoSess *CryptoSession
	)

	// The interface poller writes from another goroutine; CBC chaining in Seal
	// means sealing and writing must happen together, in order.
	var writeMu sync.Mutex
	sendTunnel := func(plain []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		if cryptoSess != nil {
			return csp.WriteFrame(conn, cryptoSess.Seal(plain))
		}
		return csp.WriteFrame(conn, plain)
	}
	done := make(chan struct{})
	defer close(done)
	polling := false
	var split []byte // first frames of a reply split across NSP frames

	handleNth := func(plain []byte) error {
		if len(plain) < 4 {
			logf("    %s tunnel short payload len=%d (%x)", ip, len(plain), plain)
			Events.Add(ip, "tunnel-data", fmt.Sprintf("%d bytes", len(plain)))
			return nil
		}
		tag := plain[0]
		switch tag {
		case NthTagCfg:
			cfgDesc := DecodeNthCfg(plain)
			logf("    %s NthConn CFG_MSG_TAG (%d bytes): %s", ip, len(plain), cfgDesc)
			Events.AddDecoded(ip, "nth-cfg", cfgDesc, fmt.Sprintf("raw(%dB): %s", len(plain), hex.EncodeToString(plain)))
		case NthTagHB:
			logf("    %s NthConn HB -> HB_RESP", ip)
			Events.Add(ip, "heartbeat", "NthHB -> NthHBResp")
			return sendTunnel(BuildNthHBResp())
		case NthTagHBResp:
			logf("    %s NthConn HB_RESP", ip)
			Events.Add(ip, "heartbeat", "NthHBResp")
		case NthTagNSP:
			payload := plain[4:]
			if split != nil {
				// Keep the joined reply unless joining broke it (a new message, not a continuation).
				joined := JoinSplit(split, payload)
				if _, err := Parse(joined); err == nil || errors.Is(err, ErrOverrun) {
					payload = joined
				}
				split = nil
			}
			m, err := Parse(payload)
			if errors.Is(err, ErrOverrun) && len(payload) < 4<<20 {
				split = payload
				logf("    %s NthConn NSP reply split across frames, %d bytes so far", ip, len(payload))
				break
			}
			if err == nil {
				dec := DecodeNSPMessage(m)
				summary := dec.Summary()
				logf("    %s NthConn NSP %s", ip, summary)
				Events.AddDecoded(ip, "nsp-msg", summary, dec.Details(payload))
				recordInterfaceMetrics(ip, m)
				if h, ok := ParseNSRDHello(m); ok && !polling && InterfacePollInterval > 0 {
					polling = true
					go pollInterfaces(done, ip, h.Serial, h.NSPVersion, sendTunnel, logf)
				}
				var replies [][]byte
				if cfg.OnNSP != nil {
					if reply := cfg.OnNSP(ip, devID, m); len(reply) > 0 {
						replies = append(replies, reply)
					}
				} else {
					replies = HandleDefaultNSP(store, ip, devID, m)
				}
				for _, reply := range replies {
					if rm, rerr := Parse(reply); rerr == nil {
						rdec := DecodeNSPMessage(rm)
						rsummary := rdec.Summary()
						logf("    %s NthConn NSP -> %s", ip, rsummary)
						Events.AddDecoded(ip, "nsp-reply", rsummary, rdec.Details(reply))
					} else {
						logf("    %s NthConn NSP -> (%d bytes)", ip, len(reply))
						Events.Add(ip, "nsp-reply", fmt.Sprintf("%d bytes", len(reply)))
					}
					if err := sendTunnel(WrapServerNthNSP(reply)); err != nil {
						return err
					}
				}
			} else {
				n := min(len(payload), 48)
				logf("    %s NthConn NSP payload len=%d (parse err: %v) head=%x", ip, len(payload), err, payload[:n])
				Events.AddDecoded(ip, "nsp-raw", fmt.Sprintf("%d bytes (%v)", len(payload), err),
					fmt.Sprintf("raw(%dB): %s", len(payload), truncateHex(payload, 256)))
			}
		case NthTagThreatFlow, NthTagTF:
			payload := plain[4:]
			if logs, err := DecodeLogBatch(payload); err == nil && len(logs) > 0 {
				for _, dl := range logs {
					summary := dl.Summary()
					logf("    %s NthConn LOG (tag=0x%02x): %s", ip, tag, summary)
					Events.AddDecoded(ip, "nth-log", summary, dl.Details())
					recordLogMetric(ip, dl)
				}
			} else {
				logf("    %s NthConn log/TF tag=0x%02x len=%d (decode: %v) head=%x", ip, tag, len(payload), err, payload[:min(len(payload), 48)])
				Events.AddDecoded(ip, "nth-log", fmt.Sprintf("tag=0x%02x len=%d (raw)", tag, len(payload)),
					fmt.Sprintf("decode err: %v\nraw(%dB): %s", err, len(payload), truncateHex(payload, 256)))
			}
		default:
			n := min(len(plain), 48)
			logf("    %s NthConn unknown tag=0x%02x len=%d head=%x", ip, tag, len(plain), plain[:n])
			Events.AddDecoded(ip, "tunnel-data", fmt.Sprintf("tag=0x%02x len=%d", tag, len(plain)),
				fmt.Sprintf("raw(%dB): %s", len(plain), truncateHex(plain, 256)))
		}
		return nil
	}

	for {
		_ = conn.SetReadDeadline(time.Now().Add(readTimeout))
		body, err := csp.ReadFrame(conn)
		if err != nil {
			logf("[-] %s closed: %v", ip, err)
			Events.Add(ip, "closed", err.Error())
			return
		}

		// Steady-state encrypted tunnel: every wire frame must be EX_DATA_MSG (#5).
		if state == stateTunnel {
			plain, err := cryptoSess.Open(body)
			if err != nil {
				logf("    %s EX_DATA_MSG error: %v", ip, err)
				Events.Add(ip, "crypto-error", err.Error())
				return
			}
			if err := handleNth(plain); err != nil {
				logf("    %s tunnel write error: %v", ip, err)
				return
			}
			continue
		}

		// Unencrypted NthConn mode (PET 0x81000101).
		if state == statePlainNth {
			if err := handleNth(body); err != nil {
				logf("    %s plain NthConn write error: %v", ip, err)
				return
			}
			continue
		}

		// Initial 4-byte Protocol Edition Tag (or plain CSP control probe).
		if state == stateInit && len(body) == 4 && petSeen == 0 {
			pet := binary.BigEndian.Uint32(body)
			switch pet {
			case PETCryptoMTM:
				petSeen = pet
				logf("    %s PET 0x%08x (ScreenOS CryptoMTM — silent, awaiting #1 or #3)", ip, pet)
				Events.Add(ip, "pet", "0x81000102 CryptoMTM")
				continue
			case PETPlain:
				petSeen = pet
				state = statePlainNth
				logf("    %s PET 0x%08x (ScreenOS plain NthConn); sending endian config", ip, pet)
				Events.Add(ip, "pet", "0x81000101 plain")
				if err := csp.WriteFrame(conn, BuildNthEndianConfig()); err != nil {
					logf("    %s endian config write error: %v", ip, err)
					return
				}
				continue
			case PETTLS:
				petSeen = pet
				logf("    %s PET 0x%08x (TLS/IDP — not supported)", ip, pet)
				Events.Add(ip, "pet", "0x00544c53 TLS unsupported")
				return
			}
			// Fallback for non-PET plaintext CSP control probes (flag bit clear).
			if body[0]&csp.FlagBit == 0 && csp.Opcode(body) == csp.OpHB {
				resp := csp.HBResp()
				logf("    %s plain CSP HB %x -> HB_RESP %x", ip, body, resp)
				Events.Add(ip, "heartbeat", "HB -> HB_RESP")
				_ = csp.WriteFrame(conn, resp)
				continue
			}
			if body[0]&csp.FlagBit == 0 && csp.Opcode(body) == csp.OpInitiate {
				logf("    %s plain CSP INITIATE", ip)
				continue
			}
		}

		if len(body) < 2 {
			logf("    %s short frame len=%d", ip, len(body))
			continue
		}
		code := binary.BigEndian.Uint16(body[0:2])

		switch code {
		case MsgExAsymKey:
			// Message #1 (first-connect hello, 0x22e bytes).
			h, ok := ParseHello(body)
			if !ok {
				logf("    %s message #1 parse failed (len=%d)", ip, len(body))
				Events.Add(ip, "hello-failed", fmt.Sprintf("short len=%d", len(body)))
				return
			}
			matched := ""
			for _, otp := range otps {
				if h.Verify(otp) {
					matched = otp
					break
				}
			}
			if matched == "" {
				logf("    %s HELLO FAILED HMAC (id=%x, tried %d OTPs) — sending reject status=3", ip, h.ID, len(otps))
				Events.Add(ip, "hello-failed", "no OTP matched")
				_ = csp.WriteFrame(conn, BuildHelloReject())
				return
			}
			parsedPub, err := ParseNetScreenPublicKey(h.PubKey)
			if err != nil {
				logf("    %s HELLO VERIFIED (OTP %q) but bad device pubkey: %v", ip, matched, err)
				Events.Add(ip, "hello-failed", "bad device pubkey")
				return
			}
			logf("    %s HELLO VERIFIED (OTP %q, id=%x, devPub=%d-bit)", ip, matched, h.ID, parsedPub.N.BitLen())
			Events.Add(ip, "hello-verified", fmt.Sprintf("OTP %s id=%x", matched, h.ID[:6]))

			if srvKey == nil {
				logf("    %s (no server RSA key loaded; cannot send reply #2)", ip)
				return
			}
			devID = h.ID
			devPub = parsedPub
			if err := store.PutErr(&DeviceKeyRecord{
				ID:         h.ID,
				IP:         ip,
				OTP:        matched,
				DevicePub:  parsedPub,
				ServerPriv: srvKey,
				PairedAt:   time.Now(),
			}); err != nil {
				logf("    %s device key persist error: %v", ip, err)
			}

			reply := BuildHelloReply(body, &srvKey.RSAPublicKey, matched)
			if err := csp.WriteFrame(conn, reply); err != nil {
				logf("    %s reply #2 send error: %v", ip, err)
				return
			}
			state = stateWaitSymKey
			logf("    %s sent reply #2 (server pubkey %d-bit, %d bytes); awaiting #3", ip, srvKey.N.BitLen(), len(reply))
			Events.Add(ip, "reply", "sent #2 server pubkey")

		case MsgExSymKey:
			// Message #3 (symmetric key exchange, 0x41c bytes) — arrives right after #2
			// on the same connection OR as the first handshake frame on an Nth-connect.
			msg3, err := ParseSymKeyMsg(body)
			if err != nil {
				logf("    %s message #3 parse failed: %v", ip, err)
				Events.Add(ip, "message-3-failed", err.Error())
				return
			}
			peerPub := devPub
			pairSrvKey := srvKey
			if peerPub == nil || msg3.ID != devID {
				if rec, ok := store.Get(msg3.ID); ok {
					peerPub = rec.DevicePub
					if rec.ServerPriv != nil {
						pairSrvKey = rec.ServerPriv
					}
					devID = rec.ID
					devPub = peerPub
				} else if devPub != nil && devPub.VerifyText(msg3.Sig, msg3.Enc) {
					// Same connection, device presented a different ID in #3 than #1
					// but signed #3 with the RSA key it just paired in #1.
					logf("    %s MESSAGE #3 id=%x differs from #1 id=%x but verified by paired RSA key; adopting", ip, msg3.ID, devID)
					devID = msg3.ID
					_ = store.PutErr(&DeviceKeyRecord{
						ID:         msg3.ID,
						IP:         ip,
						DevicePub:  devPub,
						ServerPriv: srvKey,
						PairedAt:   time.Now(),
					})
				} else if rec, ok := store.FindByVerify(ip, msg3.Sig, msg3.Enc); ok {
					logf("    %s MESSAGE #3 id=%x matched stored device key from id=%x via RSA signature; adopting", ip, msg3.ID, rec.ID)
					peerPub = rec.DevicePub
					if rec.ServerPriv != nil {
						pairSrvKey = rec.ServerPriv
					}
					devID = msg3.ID
					devPub = peerPub
					rec.ID = msg3.ID
					rec.IP = ip
					_ = store.PutErr(rec)
				} else {
					// Read-only diagnostic: test whether ciphertext was encrypted to our
					// ServerKey (never establishes a tunnel without a verified DevicePub).
					diag := fmt.Sprintf("enc=%dB sig=%dB", len(msg3.Enc), len(msg3.Sig))
					if pairSrvKey != nil {
						if plain, derr := pairSrvKey.DecryptText2(msg3.Enc); derr == nil && len(plain) == SymPayloadLen {
							bits := binary.BigEndian.Uint32(plain[0:4])
							if ValidSymKeyBits(bits) {
								logf("    %s MESSAGE #3 for unknown device id=%x (%s) — ciphertext DECRYPTED with our ServerKey (AES-%d); device paired before key persistence — re-init NSM on firewall to re-pair", ip, msg3.ID, diag, bits)
								Events.Add(ip, "message-3-failed", fmt.Sprintf("unknown id=%x (paired to our key, AES-%d; reset NSM init on device to re-pair)", msg3.ID[:6], bits))
								return
							}
						} else if derr != nil {
							logf("    %s MESSAGE #3 for unknown device id=%x (%s, decrypt err: %v)", ip, msg3.ID, diag, derr)
							Events.Add(ip, "message-3-failed", fmt.Sprintf("unknown id=%x (%s; reset NSM init on device)", msg3.ID[:6], diag))
							return
						}
					}
					logf("    %s MESSAGE #3 for unknown device id=%x (%s)", ip, msg3.ID, diag)
					Events.Add(ip, "message-3-failed", fmt.Sprintf("unknown id=%x (%s; reset NSM init on device)", msg3.ID[:6], diag))
					return
				}
			}
			if pairSrvKey == nil {
				logf("    %s MESSAGE #3 received but no server RSA key available", ip)
				return
			}

			clientBits, clientRand, err := VerifyAndDecryptSymKeyMsg(msg3, peerPub, pairSrvKey)
			if err != nil {
				logf("    %s MESSAGE #3 rejected (id=%x enc=%dB sig=%dB): %v", ip, msg3.ID, len(msg3.Enc), len(msg3.Sig), err)
				Events.Add(ip, "message-3-failed", err.Error())
				return
			}
			negBits, err := NegotiateSymKeyBits(cfg.SymKeyBits, clientBits)
			if err != nil {
				logf("    %s MESSAGE #3 keylen negotiation failed: %v", ip, err)
				Events.Add(ip, "message-3-failed", err.Error())
				return
			}
			logf("    %s MESSAGE #3 verified & decrypted (id=%x, clientKeyBits=%d -> negotiated=%d)", ip, msg3.ID, clientBits, negBits)
			Events.Add(ip, "message-3", fmt.Sprintf("verified; AES-%d", negBits))

			var serverRand [RandBitsLen]byte
			if _, err := rand.Read(serverRand[:]); err != nil {
				logf("    %s rand error: %v", ip, err)
				return
			}
			ack4, err := BuildSymKeyAck(peerPub, pairSrvKey, negBits, serverRand)
			if err != nil {
				logf("    %s build #4 failed: %v", ip, err)
				return
			}
			sess, err := NewCryptoSession(negBits, clientRand, serverRand)
			if err != nil {
				logf("    %s session key derivation failed: %v", ip, err)
				return
			}
			if err := csp.WriteFrame(conn, ack4); err != nil {
				logf("    %s reply #4 send error: %v", ip, err)
				return
			}

			cryptoSess = sess
			state = stateTunnel
			logf("    %s sent reply #4 (%d bytes); tunnel UP (AES-%d-CBC + HMAC-SHA1); sending endian config", ip, len(ack4), negBits)
			Events.Add(ip, "tunnel-up", fmt.Sprintf("AES-%d-CBC id=%x", negBits, devID[:6]))

			// Immediately send nsNthConnSendEndianConfig inside EX_DATA_MSG (#5),
			// matching nsNthConnPlugLowerPlugConnect phase 3.
			if err := sendTunnel(BuildNthEndianConfig()); err != nil {
				logf("    %s endian config send error: %v", ip, err)
				return
			}

		default:
			if m, perr := Parse(body); perr == nil {
				logf("    %s NSP pdu=%d rid=%d varbinds=%d", ip, m.PDU, m.RequestID, len(m.Varbinds))
			} else {
				n := min(len(body), 32)
				logf("    %s unexpected frame len=%d code=%d head=%x", ip, len(body), code, body[:n])
			}
		}
	}
}

// CSPServer listens for device connections and runs a ServeCSP per connection.
type CSPServer struct {
	ln   net.Listener
	logf LogFunc
	otps []string
	cfg  *ServeConfig
	mu   sync.Mutex
}

// ListenCSP starts a ScreenOS NSM/CSP responder on host:port.
// If DefaultDeviceKeysFile is non-empty and DeviceKeys does not yet have a
// backing file configured, paired device keys are loaded from and persisted to
// DefaultDeviceKeysFile automatically.
func ListenCSP(host string, port int, otps []string, logf LogFunc) (*CSPServer, error) {
	if DefaultDeviceKeysFile != "" && DeviceKeys.Path() == "" {
		if err := DeviceKeys.SetPath(DefaultDeviceKeysFile); err != nil {
			if logf != nil {
				logf("device keys load %s: %v", DefaultDeviceKeysFile, err)
			}
		} else if logf != nil {
			logf("[*] NSM device key store %s (%d paired device(s))", DefaultDeviceKeysFile, DeviceKeys.Count())
		}
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(host, itoa(port)))
	if err != nil {
		return nil, err
	}
	s := &CSPServer{ln: ln, logf: logf, otps: otps}
	go s.accept()
	return s, nil
}

// ListenCSPWithConfig starts a responder with explicit ServeConfig.
func ListenCSPWithConfig(addr string, cfg ServeConfig) (*CSPServer, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	cp := cfg
	s := &CSPServer{ln: ln, cfg: &cp}
	go s.accept()
	return s, nil
}

// Addr returns the listener address.
func (s *CSPServer) Addr() net.Addr { return s.ln.Addr() }

// Close stops the listener.
func (s *CSPServer) Close() error { return s.ln.Close() }

func (s *CSPServer) accept() {
	for {
		conn, err := s.ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil { // e.g. out of file descriptors: keep serving once it clears
			if s.logf != nil {
				s.logf("[!] CSP accept: %v", err)
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if s.cfg != nil {
			go ServeCSPWithConfig(conn, *s.cfg)
		} else {
			go ServeCSP(conn, s.otps, s.logf)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
