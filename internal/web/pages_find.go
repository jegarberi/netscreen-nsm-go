package web

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"juniper/internal/fw"
)

// findURL is the /find page for a search; empty fields are left out.
func findURL(host, src, dst, port string) string {
	v := url.Values{}
	for k, val := range map[string]string{"host": host, "src": src, "dst": dst, "port": port} {
		if val != "" {
			v.Set(k, val)
		}
	}
	return "/find?" + v.Encode()
}

// findPage is the policy finder. It searches the stored snapshot, so opening it
// never waits on a firewall; "Fetch live config" refreshes the snapshot in the
// background.
func (s *Server) findPage(host, src, dst, port, taskID string, hosts []string) string {
	var opts strings.Builder
	for _, h := range hosts {
		sel := ""
		if h == host {
			sel = "selected"
		}
		opts.WriteString(fmt.Sprintf("<option value='%s' %s>%s</option>", esc(h), sel, esc(h)))
	}
	form := "<form method=get action=/find class=row style='flex-wrap:wrap;gap:8px'>" +
		"<select name=host>" + opts.String() + "</select>" +
		"<input name=src placeholder='src (name or IP/CIDR)' value='" + attrEsc(src) + "'>" +
		"<input name=dst placeholder='dst (name or IP/CIDR)' value='" + attrEsc(dst) + "'>" +
		"<input name=port placeholder='port (80, tcp/443, HTTP)' value='" + attrEsc(port) + "'>" +
		"<button class='btn primary' type=submit>Find</button></form>"
	result, taskCard, taskJS := "", "", ""
	if host != "" || taskID != "" {
		taskCard, taskJS = s.inlineTaskSection(taskID, []string{"device_refresh"}, host, findURL(host, src, dst, port), false, true, 2*time.Minute)
	}
	if host != "" && s.reg.Get(host) == nil {
		result = "<p style='color:#b00'>not loaded: " + esc(host) + "</p>"
	} else if host != "" {
		fetch := func(note string) string {
			return "<form method=post action=/device/refresh class=row><input type=hidden name=from value=find>" +
				"<input type=hidden name=host value='" + attrEsc(host) + "'>" +
				"<input type=hidden name=src value='" + attrEsc(src) + "'>" +
				"<input type=hidden name=dst value='" + attrEsc(dst) + "'>" +
				"<input type=hidden name=port value='" + attrEsc(port) + "'>" + note +
				"<button class=btn type=submit>Fetch live config</button></form>"
		}
		snap := s.db.LatestSnapshotData(host)
		if snap == nil || snap.Data == nil {
			result = fetch("<span class=muted>No stored config for " + esc(host) + " yet.</span>")
		} else {
			result = fetch("<span class=muted>Searching the config of " + esc(host) + " stored at <b>" +
				whenTime(snap.PolledAt) + "</b>. Later changes are not included.</span>")
			pols := snap.Data.Policies
			rows, ferr := fw.Find(pols, snap.Data.Services, snap.Data.Addresses, src, dst, port)
			if ferr != nil {
				result += "<p style='color:#b00'>" + esc(ferr.Error()) + "</p>"
			} else {
				ids := esc(fw.IDsText(rows))
				if ids == "" {
					ids = "none"
				}
				var trs strings.Builder
				for _, p := range rows {
					trs.WriteString(fmt.Sprintf("<tr><td>%d</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>",
						p.ID, esc(p.From), esc(p.To), esc(p.SrcText()), esc(p.DstText()), esc(p.ServiceText()), esc(p.Action)))
				}
				result += "<p><b>IDs:</b> " + ids + "</p>" +
					fmt.Sprintf("<p class=muted>%d of %d policies on %s</p>", len(rows), len(pols), esc(host))
				if len(rows) > 0 {
					result += "<table><thead><tr><th>ID</th><th>From</th><th>To</th><th>Source</th><th>Destination</th>" +
						"<th>Service</th><th>Action</th></tr></thead><tbody>" + trs.String() + "</tbody></table>"
				}
			}
		}
	}
	return s.shell("find policies", "<section class=card>"+form+"</section>"+taskCard+"<section class=card>"+result+"</section>", "find", taskJS, "")
}
