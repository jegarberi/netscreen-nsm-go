package web

import (
	"fmt"
	"strings"
	"time"

	"juniper/internal/fw"
)

func whenTime(epoch float64) string {
	if epoch == 0 {
		return ""
	}
	return time.Unix(int64(epoch), 0).Format("2006-01-02 15:04:05")
}

// historyHTML renders the action history table (fw_db.history_html).
func (s *Server) historyHTML(limit int, host string) string {
	rows := s.db.Histories(host, limit)
	if len(rows) == 0 {
		return "<p class=muted>No actions recorded yet.</p>"
	}
	var b strings.Builder
	for _, r := range rows {
		result := "<span style='color:#15803d'>ok</span>"
		if !r.OK {
			result = "<span style='color:#b00'>failed</span>"
		}
		detail := r.Error
		if detail == "" {
			detail = r.Output
		}
		label := r.Label
		if label == "" {
			label = r.Action
		}
		b.WriteString(fmt.Sprintf(
			"<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"+
				"<td><details><summary>commands</summary><pre>%s</pre></details>"+
				"<details><summary>output</summary><pre>%s</pre></details></td></tr>",
			whenTime(r.Time), esc(r.Host), esc(label), result, esc(r.Action), esc(r.Commands), esc(detail)))
	}
	return "<table><thead><tr><th>Time</th><th>Device</th><th>Action</th><th>Result</th><th>Type</th>" +
		"<th>Details</th></tr></thead><tbody>" + b.String() + "</tbody></table>"
}

// devicesCard renders the stored-devices table (fw_db.devices_card).
func (s *Server) devicesCard() string {
	devs := s.db.Devices(false)
	var rows strings.Builder
	for _, d := range devs {
		backup := "<span class=muted>none</span>"
		if t := s.db.LatestBackupTime(d.Host); t > 0 {
			backup = whenTime(t)
		}
		backup += fmt.Sprintf(" &middot; <a href='/configcheck?host=%s'>check vs running</a>", qesc(d.Host))
		rows.WriteString(fmt.Sprintf("<tr><td>%s</td><td>%s</td><td>%s %s</td><td>%s</td><td>%s</td><td>%s</td></tr>",
			esc(d.Host), esc(d.User), esc(d.Product), esc(d.Version), esc(d.Status), whenTime(d.LastSeen), backup))
	}
	table := "<p class=muted>No devices recorded yet.</p>"
	if len(devs) > 0 {
		table = "<table><thead><tr><th>Device</th><th>User</th><th>Product</th><th>Last status</th>" +
			"<th>Last seen</th><th>Last backup</th></tr></thead><tbody>" + rows.String() + "</tbody></table>"
	}
	return "<section class=card><header><h2>Devices (database)</h2></header>" +
		"<p class=muted>Devices and their passwords persist and are loaded again after a restart. " +
		"'check vs running' compares the live config to the last backup. " +
		"<a href=/history>Per-device history</a></p><div id=devices-db-wrap>" + table + "</div></section>"
}

// historyCard renders the recent-history card (fw_db.history_card).
func (s *Server) historyCard() string {
	return "<section class=card><header><h2>History</h2><a href=/history>all devices</a></header>" +
		s.historyHTML(50, "") + "</section>"
}

// devicePageHistory is the per-device history page (fw_db.device_page), served at /history.
func (s *Server) devicePageHistory(host string) string {
	devs := s.db.Devices(true)
	var picker strings.Builder
	picker.WriteString("<form method=get action=/history><select name=host onchange='this.form.requestSubmit()'>")
	picker.WriteString("<option value=''>choose a device</option>")
	for _, d := range devs {
		sel := ""
		if d.Host == host {
			sel = "selected"
		}
		removed := ""
		if d.RemovedAt != 0 {
			removed = " (removed)"
		}
		picker.WriteString(fmt.Sprintf("<option value='%s' %s>%s%s</option>", esc(d.Host), sel, esc(d.Host), removed))
	}
	picker.WriteString("</select></form>")
	body := ""
	if host != "" {
		var dev *fw.Device
		for i := range devs {
			if devs[i].Host == host {
				dev = &devs[i]
				break
			}
		}
		if dev == nil {
			body = "<div class=card><p>No record for " + esc(host) + ".</p></div>"
		} else {
			all := s.db.Histories(host, 10000)
			ok := 0
			for _, h := range all {
				if h.OK {
					ok++
				}
			}
			state := "loaded"
			if dev.RemovedAt != 0 {
				state = "removed"
			}
			body = fmt.Sprintf("<div class=card><h2 style='font-size:15px;margin:0 0 6px'>%s</h2>"+
				"<p class=muted>User %s &middot; %s %s &middot; last status %s (%s) &middot; %d action(s), %d succeeded</p></div>"+
				"<div class=card>%s</div>",
				esc(host), esc(dev.User), esc(dev.Product), esc(dev.Version), esc(dev.Status), state,
				len(all), ok, s.historyHTML(500, host))
		}
	}
	return s.shell("device history", "<section class=card>"+picker.String()+"</section>"+body, "history", "", "")
}
