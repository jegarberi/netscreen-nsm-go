package nsp

import (
	"strings"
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

// recordInterfaceMetrics emits one metric per interface-statistics varbind in a
// device NSP message. Only the decoded summary is kept; column names are not yet
// mapped (see the schema in api_gen.go).
func recordInterfaceMetrics(ip string, d *DecodedNSP) {
	if d == nil {
		return
	}
	now := time.Now()
	for _, vb := range d.Varbinds {
		if strings.HasPrefix(vb.OIDName, "OID_INTERFACE_") && strings.Contains(vb.OIDName, "STATS") && vb.Summary != "" {
			emitMetric(Metric{Time: now, IP: ip, Kind: "interface", Subject: vb.OIDName, Summary: vb.Summary})
		}
	}
}
