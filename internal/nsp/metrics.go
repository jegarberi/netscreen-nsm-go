package nsp

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"time"
)

// Metric is one health or traffic record reported by a ScreenOS device over NSM:
// a CPU, memory or session alert, a dropped packet/connection log, or an
// interface statistics reply.
type Metric struct {
	Time     time.Time
	IP       string
	Kind     string // cpu | memory | session | drop | interface
	Subject  string // log subcategory, or the NSP OID name for interface stats
	Severity string
	Summary  string
}

// MetricSink receives each decoded metric. The storage layer sets it at startup;
// nil discards metrics.
var MetricSink func(Metric)

func emitMetric(m Metric) {
	if MetricSink != nil {
		MetricSink(m)
	}
}

// metricKindForLog classifies a decoded nsLog record, or returns "" when it is not
// one of the metrics we keep.
func metricKindForLog(l *DecodedLog) string {
	sub := strings.ToLower(l.Subcategory)
	switch {
	case strings.Contains(sub, "cpu usage") || strings.Contains(sub, "cpu overutil"):
		return "cpu"
	case strings.Contains(sub, "memory") || strings.Contains(sub, "mem alloc failed"):
		return "memory"
	case strings.Contains(sub, "session") && (strings.Contains(sub, "exceed") ||
		strings.Contains(sub, "threshold") || strings.Contains(sub, "limit") ||
		strings.Contains(sub, "too many") || strings.Contains(sub, "max session")):
		return "session"
	case l.Action == "Pckt Dropped" || l.Action == "Conn Dropped" || strings.Contains(sub, "drop"):
		return "drop"
	}
	return ""
}

// recordLogMetric emits a metric for a decoded log when its kind is one we keep.
func recordLogMetric(ip string, l *DecodedLog) {
	kind := metricKindForLog(l)
	if kind == "" {
		return
	}
	at := l.TimeGenerated
	if at.IsZero() {
		at = time.Now()
	}
	emitMetric(Metric{Time: at, IP: ip, Kind: kind, Subject: l.Subcategory,
		Severity: l.Severity, Summary: l.Summary()})
}

// OIDInterfaceStatsLong is OID_INTERFACE_STATS_ALL_LONG_EXT (11, 0, 11): get
// takes the device serial, the reply has one row per interface.
var OIDInterfaceStatsLong = OIDPack(11, 11, 0)

// ifNames maps device IP to its interface index -> name, from OID_DEV_IF
// (OIDDevIf) replies; the stats reply has no names.
var ifNames sync.Map // string -> map[int]string

// InterfacePollInterval is how often each connected firewall is asked for its
// interface counters; 0 disables polling.
var InterfacePollInterval = 15 * time.Minute

// ifStatsCols names the reply columns after the serial and interface index.
// ponytail: names are a best guess from the column types and ScreenOS's
// "get counter statistics"; confirm against a captured reply on /nsm.
var ifStatsCols = []string{"in_bytes", "out_bytes", "in_pkts", "out_pkts",
	"c6", "c7", "c8", "c9", "c10", "time", "c12", "c13", "c14"}

// BuildInterfaceStatsReq builds a GET_REQ taking only the device serial, for
// OIDInterfaceStatsLong or OIDDevIf.
func BuildInterfaceStatsReq(oid uint32, serial string, nspVersion int, requestID uint32) []byte {
	if nspVersion <= 0 {
		nspVersion = 3
	}
	return Build(PDUGetReq, requestID, []Varbind{VBBytes(oid, encodeNSPString(serial))}, nspVersion, 0)
}

// PollStatus is what happened to a device's latest interface poll, so a poll
// that gets no data says why.
type PollStatus struct {
	Sent         time.Time
	Names, Stats string // outcome of the OID_DEV_IF and stats requests
	namesRID     uint32
	statsRID     uint32
}

var (
	pollStatusMu sync.Mutex
	pollStatus   = map[string]*PollStatus{}
)

// InterfacePollStatus returns the latest interface poll of the device at ip.
func InterfacePollStatus(ip string) (PollStatus, bool) {
	pollStatusMu.Lock()
	defer pollStatusMu.Unlock()
	st, ok := pollStatus[ip]
	if !ok {
		return PollStatus{}, false
	}
	return *st, true
}

// pollReply records the outcome of a reply to one of ip's poll requests and
// reports whether m was one.
func pollReply(ip string, m *Message, outcome func() string) bool {
	pollStatusMu.Lock()
	defer pollStatusMu.Unlock()
	st := pollStatus[ip]
	if st == nil || m.PDU == PDUGetReq {
		return false
	}
	switch m.RequestID {
	case st.namesRID:
		st.Names = outcome()
	case st.statsRID:
		st.Stats = outcome()
	default:
		return false
	}
	return true
}

// pollInterfaces asks one device for its interface counters every
// InterfacePollInterval until done is closed or a write fails. The first poll is
// spread over a minute so hundreds of devices reconnecting at once don't all
// answer together.
func pollInterfaces(done <-chan struct{}, ip, serial string, nspVersion int, send func([]byte) error, logf LogFunc) {
	poke := make(chan struct{}, 1)
	pollers.Store(ip, poke)
	defer pollers.CompareAndDelete(ip, poke)
	wait := time.Duration(rand.Int64N(int64(time.Minute)))
	for {
		select {
		case <-done:
			return
		case <-time.After(wait):
		case <-poke:
		}
		wait = InterfacePollInterval
		st := &PollStatus{Sent: time.Now(), Names: "no reply yet", Stats: "no reply yet",
			namesRID: nextServerRequestID(), statsRID: nextServerRequestID()}
		pollStatusMu.Lock()
		pollStatus[ip] = st
		pollStatusMu.Unlock()
		// Names first, so the stats reply that follows can use them.
		for _, q := range []struct {
			oid uint32
			rid uint32
		}{{OIDDevIf, st.namesRID}, {OIDInterfaceStatsLong, st.statsRID}} {
			if err := send(WrapServerNthNSP(BuildInterfaceStatsReq(q.oid, serial, nspVersion, q.rid))); err != nil {
				logf("    %s interface stats poll: %v", ip, err)
				return
			}
		}
	}
}

// pollers maps device IP to the poke channel of its running interface poller.
var pollers sync.Map // string -> chan struct{}

// PollInterfacesNow makes the device at ip poll its interfaces now instead of
// at its next interval. It reports whether that device is connected.
func PollInterfacesNow(ip string) bool {
	v, ok := pollers.Load(ip)
	if ok {
		select {
		case v.(chan struct{}) <- struct{}{}:
		default: // a poll is already pending
		}
	}
	return ok
}

// InterfacePollerRunning reports whether the device at ip is connected with its
// interface poller running.
func InterfacePollerRunning(ip string) bool {
	_, ok := pollers.Load(ip)
	return ok
}

// recordInterfaceMetrics emits interface metrics from a device NSP message: one
// per interface for an OID_INTERFACE_STATS_ALL_LONG_EXT reply, or the decoded
// summary for any other interface statistics varbind the device sends.
func recordInterfaceMetrics(ip string, m *Message) {
	if m == nil {
		return
	}
	pollReply(ip, m, func() string {
		out := pollOutcome(m)
		Events.Add(ip, "interface-poll", out)
		return out
	})
	now := time.Now()
	for _, vb := range m.Varbinds {
		if vb.OID == OIDDevIf && vb.Kind == tagStr && m.PDU != PDUGetReq {
			// ponytail: assumes the first INT after the name is the index the stats
			// reply uses; the stats summary keeps ifindex= so a mismatch shows.
			if rows, _, ok := decodeVarbindRows(m.PDU, vb.OID, vb.Value); ok {
				names := make(map[int]string, len(rows))
				for _, row := range rows {
					name, _ := row[1].([]byte)
					if idx, ok := row[2].(int); ok && len(name) > 0 {
						names[idx] = string(name)
					}
				}
				ifNames.Store(ip, names)
			}
			continue
		}
		if vb.OID == OIDInterfaceStatsLong && vb.Kind == tagStr {
			rows, cols, ok := decodeVarbindRows(m.PDU, vb.OID, vb.Value)
			if !ok || len(cols) < 3 {
				continue
			}
			names, _ := ifNames.Load(ip)
			for _, row := range rows {
				var b strings.Builder
				fmt.Fprintf(&b, "ifindex=%v", row[1])
				subject := fmt.Sprintf("ifindex %v", row[1])
				if idx, ok := row[1].(int); ok && names != nil {
					if n := names.(map[int]string)[idx]; n != "" {
						subject = n
					}
				}
				for i, v := range row[2:] {
					b.WriteByte(' ')
					name := fmt.Sprintf("c%d", i+3)
					if i < len(ifStatsCols) {
						name = ifStatsCols[i]
					}
					b.WriteString(name + "=" + formatTypedCol(cols[i+2], v))
				}
				emitMetric(Metric{Time: now, IP: ip, Kind: "interface",
					Subject: subject, Summary: b.String()})
			}
			continue
		}
		name := OIDName(vb.OID)
		if strings.HasPrefix(name, "OID_INTERFACE_") && strings.Contains(name, "STATS") {
			if dv := decodeVarbind(m.PDU, vb); dv.Summary != "" {
				emitMetric(Metric{Time: now, IP: ip, Kind: "interface", Subject: name, Summary: dv.Summary})
			}
		}
	}
}

// pollOutcome describes a device's reply to an interface poll request.
func pollOutcome(m *Message) string {
	if m.ErrorStatus != 0 {
		return fmt.Sprintf("the firewall answered with error status %d (index %d)", m.ErrorStatus, m.ErrorIdx)
	}
	if len(m.Varbinds) == 0 {
		return "the firewall answered with no data"
	}
	vb := m.Varbinds[0]
	if vb.Kind != tagStr {
		return "the firewall answered " + decodeVarbind(m.PDU, vb).Summary
	}
	if rows, _, ok := decodeVarbindRows(m.PDU, vb.OID, vb.Value); ok {
		return fmt.Sprintf("%d interface(s)", len(rows))
	}
	return fmt.Sprintf("reply of %d bytes could not be decoded (raw bytes on the NSM page)", len(vb.Value))
}
