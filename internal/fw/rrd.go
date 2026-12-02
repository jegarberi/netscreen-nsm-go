package fw

import (
	"strconv"
	"strings"
	"time"
)

// Round-robin archives of interface throughput, like RRDtool's RRAs: each poll's
// rate (from the counter change since the previous poll) is folded into an
// hourly and a daily bucket holding the average and the peak. Raw polls cover
// the last InterfaceMetricRetention; these cover longer ranges.
var IfArchives = []struct {
	Step time.Duration
	Keep time.Duration
}{
	{time.Hour, 35 * 24 * time.Hour},
	{24 * time.Hour, 3653 * 24 * time.Hour}, // 10 years
}

const ifRRASchema = `CREATE TABLE IF NOT EXISTS if_rra (
    ip TEXT NOT NULL, iface TEXT NOT NULL, step INTEGER NOT NULL, ts INTEGER NOT NULL,
    n INTEGER NOT NULL, in_avg REAL NOT NULL, out_avg REAL NOT NULL, in_max REAL NOT NULL, out_max REAL NOT NULL,
    PRIMARY KEY (ip, iface, step, ts)) WITHOUT ROWID`

// IfRate is one throughput point in bits per second.
type IfRate struct {
	IP, Iface     string
	Time          time.Time
	In, Out       float64 // average
	InMax, OutMax float64 // peak poll in the bucket
}

// ParseIfCounters reads in_bytes and out_bytes from an interface metric summary.
func ParseIfCounters(summary string) (in, out float64, ok bool) {
	got := 0
	for _, f := range strings.Fields(summary) {
		k, v, _ := strings.Cut(f, "=")
		if k != "in_bytes" && k != "out_bytes" {
			continue
		}
		n, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return 0, 0, false
		}
		if k == "in_bytes" {
			in = n
		} else {
			out = n
		}
		got++
	}
	return in, out, got == 2
}

type ifCounter struct {
	t       time.Time
	in, out float64
}

// ifRate returns the rate since the previous counters of the same interface and
// remembers these. Caller holds d.mu. The first poll after a restart, a counter
// that went down (reboot, wrap) or a gap longer than a day yields nothing.
// ponytail: previous counters live in memory, so a restart costs one poll per interface.
func (d *DB) ifRate(m NSMMetric) (IfRate, bool) {
	in, out, ok := ParseIfCounters(m.Summary)
	if !ok {
		return IfRate{}, false
	}
	if d.ifLast == nil {
		d.ifLast = map[string]ifCounter{}
	}
	key := m.IP + "\x00" + m.Subject
	prev, had := d.ifLast[key]
	d.ifLast[key] = ifCounter{m.Time, in, out}
	dt := m.Time.Sub(prev.t).Seconds()
	if !had || dt <= 0 || dt > 86400 || in < prev.in || out < prev.out {
		return IfRate{}, false
	}
	r := IfRate{IP: m.IP, Iface: m.Subject, Time: m.Time, In: (in - prev.in) * 8 / dt, Out: (out - prev.out) * 8 / dt}
	r.InMax, r.OutMax = r.In, r.Out
	return r, true
}

// IfRRA returns archived points of one step (an IfArchives Step) since a time,
// oldest first, for some device IPs (nil = all).
func (d *DB) IfRRA(ips []string, step time.Duration, since time.Time) []IfRate {
	d.flushMetrics()
	d.mu.Lock()
	defer d.mu.Unlock()
	q := `SELECT ip, iface, ts, in_avg, out_avg, in_max, out_max FROM if_rra WHERE step = ? AND ts >= ?`
	args := []any{int64(step.Seconds()), since.Unix()}
	if ips != nil {
		if len(ips) == 0 {
			return nil
		}
		q += " AND ip IN (" + strings.TrimSuffix(strings.Repeat("?,", len(ips)), ",") + ")"
		for _, ip := range ips {
			args = append(args, ip)
		}
	}
	rows, err := d.db.Query(q+" ORDER BY ts", args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []IfRate
	for rows.Next() {
		var r IfRate
		var ts int64
		if rows.Scan(&r.IP, &r.Iface, &ts, &r.In, &r.Out, &r.InMax, &r.OutMax) == nil {
			r.Time = time.Unix(ts, 0)
			out = append(out, r)
		}
	}
	return out
}
