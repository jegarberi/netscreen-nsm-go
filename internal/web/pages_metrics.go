package web

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

var metricKinds = []struct{ Val, Label string }{
	{"", "All kinds"},
	{"cpu", "CPU usage alert"},
	{"memory", "Memory alert"},
	{"session", "Session alert"},
	{"drop", "Dropped packet/connection"},
	{"interface", "Interface metrics"},
}

// metricsPage lists stored NSM metrics (last 30 days), optionally filtered to one
// firewall. A firewall maps to its paired NSM devices by serial or IP, the same
// rule the NSM tab uses.
func (s *Server) metricsPage(host, kind, rng, flash string) string {
	paired := s.pairedNSMDevices()

	// Each paired device's IP maps to the firewall it matches, for the Firewall column.
	ipToHost := make(map[string]string)
	hosts := s.reg.Hosts()
	sort.Strings(hosts)
	for _, h := range hosts {
		serial := s.firewallSerial(h)
		for _, d := range paired {
			if _, dup := ipToHost[d.IP]; !dup && s.nsmMatchesFirewall(h, serial, d) {
				ipToHost[d.IP] = h
			}
		}
	}

	// nil ips = every device. A firewall with no paired device gets an empty, non-nil list.
	var ips []string
	note := ""
	if host != "" {
		ips = s.firewallNSMIPs(host, paired)
		if len(ips) == 0 {
			note = "<p class=muted>No paired NSM device matches this firewall, so it has no metrics yet.</p>"
		}
	}
	chart := ""
	if kind == "interface" && host != "" && len(ips) > 0 {
		chart = s.interfaceChartsFor(host, ips, rng, "/metrics?host="+qesc(host)+"&kind=interface", "metrics", time.Now())
	} else if kind == "interface" && host == "" {
		note += "<p class=muted>Pick a firewall to chart its interfaces.</p>"
	}
	metrics := s.db.NSMMetrics(ips, kind, 500)

	var rows strings.Builder
	for _, m := range metrics {
		fwHost := host
		if fwHost == "" {
			fwHost = ipToHost[m.IP]
		}
		fwCell := "<span class=muted>not loaded</span>"
		if fwHost != "" {
			fwCell = fmt.Sprintf("<a href='/device?host=%s'>%s</a>", qesc(fwHost), esc(fwHost))
		}
		rows.WriteString(fmt.Sprintf(
			"<tr><td class=mono>%s</td><td>%s</td><td class=mono>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>",
			esc(m.Time.Local().Format("2006-01-02 15:04:05")), fwCell, esc(m.IP),
			esc(m.Kind), esc(m.Subject), esc(m.Severity), esc(m.Summary)))
	}
	table := "<p class=muted>No metrics recorded for this selection in the last 30 days.</p>"
	if len(metrics) > 0 {
		table = "<table><thead><tr><th>Time</th><th>Firewall</th><th>Device IP</th><th>Kind</th>" +
			"<th>Subject</th><th>Severity</th><th>Detail</th></tr></thead><tbody>" + rows.String() + "</tbody></table>"
	}

	var hostOpts strings.Builder
	hostOpts.WriteString("<option value=''>All firewalls</option>")
	for _, h := range hosts {
		sel := ""
		if h == host {
			sel = " selected"
		}
		hostOpts.WriteString(fmt.Sprintf("<option value='%s'%s>%s</option>", attrEsc(h), sel, esc(h)))
	}
	var kindOpts strings.Builder
	for _, k := range metricKinds {
		sel := ""
		if k.Val == kind {
			sel = " selected"
		}
		kindOpts.WriteString(fmt.Sprintf("<option value='%s'%s>%s</option>", k.Val, sel, k.Label))
	}
	filterBar := fmt.Sprintf(
		"<form method=get action=/metrics class=filters>"+
			"<label>Firewall <select name=host onchange='this.form.requestSubmit()'>%s</select></label>"+
			"<label>Kind <select name=kind onchange='this.form.requestSubmit()'>%s</select></label>"+
			"<button type=submit class='btn primary'>Filter</button></form>",
		hostOpts.String(), kindOpts.String())

	body := "<section class=card><header><h2>NSM metrics</h2><span class=muted>kept 30 days (interfaces 7), newest first, up to 500</span></header>" +
		"<div class=body>" + filterBar + flash + note + chart + table + "</div></section>"
	return s.shell("NSM metrics", body, "metrics", "", "")
}

// firewallNSMIPs returns the IPs of the paired NSM devices that match host.
func (s *Server) firewallNSMIPs(host string, paired []pairedNSMRow) []string {
	ips := []string{}
	serial := s.firewallSerial(host)
	seen := make(map[string]bool)
	for _, d := range paired {
		if d.IP != "" && !seen[d.IP] && s.nsmMatchesFirewall(host, serial, d) {
			seen[d.IP] = true
			ips = append(ips, d.IP)
		}
	}
	return ips
}
