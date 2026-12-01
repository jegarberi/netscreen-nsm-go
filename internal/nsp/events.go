package nsp

import (
	"sort"
	"strings"
	"sync"
	"time"
)

// Event is one NSM activity record from a device connection.
type Event struct {
	Seq     int64 // increases with every event, also across restarts
	Time    time.Time
	IP      string
	Kind    string // connected | pet | hello-verified | hello-failed | reply | message-3 | message-3-failed | tunnel-up | nth-cfg | heartbeat | nsp-msg | nsp-raw | nth-log | tunnel-data | crypto-error | closed
	Detail  string
	Decoded string // optional multi-line decoded breakdown (OID/varbinds, nsLog fields, raw hex)
}

// eventLog is a bounded ring of recent NSM events, shared with the web UI.
type eventLog struct {
	mu   sync.Mutex
	ring []Event
	max  int
	seq  int64 // of the newest event
}

// Events is the process-wide NSM activity log.
var Events = &eventLog{max: 2000, seq: time.Now().UnixMicro()}

// Add records a plain event without a separate decoded breakdown.
func (l *eventLog) Add(ip, kind, detail string) {
	l.AddDecoded(ip, kind, detail, "")
}

// AddDecoded records an event along with a multi-line decoded payload breakdown.
func (l *eventLog) AddDecoded(ip, kind, detail, decoded string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	l.ring = append(l.ring, Event{
		Seq:     l.seq,
		Time:    time.Now(),
		IP:      ip,
		Kind:    kind,
		Detail:  detail,
		Decoded: decoded,
	})
	if len(l.ring) > l.max {
		l.ring = l.ring[len(l.ring)-l.max:]
	}
}

// Count returns the total number of buffered events.
func (l *eventLog) Count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.ring)
}

// Hosts returns the sorted distinct device IPs present in the event log.
func (l *eventLog) Hosts() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	seen := make(map[string]struct{})
	for _, e := range l.ring {
		if e.IP != "" {
			seen[e.IP] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

// Recent returns the most recent events, newest first.
func (l *eventLog) Recent(limit int) []Event {
	return l.RecentFiltered("", "", "", limit)
}

// RecentFiltered returns the most recent events (newest first) matching the
// optional host IP, view/kind filter ("", "decoded", "logs", "nsp", "handshake",
// "errors", "no-hb", or an exact event Kind), and case-insensitive substring query.
func (l *eventLog) RecentFiltered(host, filter, query string, limit int) []Event {
	out, _ := l.Since(0, host, filter, query, limit)
	return out
}

// Since is RecentFiltered for the events after sequence number after. It also
// returns the log's newest sequence number, to pass as after next time.
func (l *eventLog) Since(after int64, host, filter, query string, limit int) ([]Event, int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	host = strings.TrimSpace(host)
	filter = strings.TrimSpace(filter)
	q := strings.ToLower(strings.TrimSpace(query))

	n := len(l.ring)
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]Event, 0, limit)
	for i := n - 1; i >= 0 && len(out) < limit; i-- {
		e := l.ring[i]
		if e.Seq <= after {
			break
		}
		if host != "" && e.IP != host {
			continue
		}
		if filter != "" && !matchEventFilter(e.Kind, filter) {
			continue
		}
		if q != "" && !matchEventQuery(e, q) {
			continue
		}
		out = append(out, e)
	}
	return out, l.seq
}

func matchEventFilter(kind, filter string) bool {
	switch filter {
	case "decoded":
		return kind == "nsp-msg" || kind == "nsp-reply" || kind == "nsp-raw" || kind == "nth-log" || kind == "nth-cfg" || kind == "tunnel-data"
	case "logs":
		return kind == "nth-log"
	case "nsp":
		return kind == "nsp-msg" || kind == "nsp-reply" || kind == "nsp-raw"
	case "handshake":
		return kind == "connected" || kind == "pet" || kind == "hello-verified" || kind == "hello-failed" ||
			kind == "reply" || kind == "message-3" || kind == "message-3-failed" || kind == "tunnel-up" || kind == "closed"
	case "errors":
		return kind == "hello-failed" || kind == "message-3-failed" || kind == "crypto-error" || kind == "closed"
	case "no-hb":
		return kind != "heartbeat"
	default:
		return kind == filter
	}
}

func matchEventQuery(e Event, q string) bool {
	return strings.Contains(strings.ToLower(e.IP), q) ||
		strings.Contains(strings.ToLower(e.Kind), q) ||
		strings.Contains(strings.ToLower(e.Detail), q) ||
		strings.Contains(strings.ToLower(e.Decoded), q)
}
