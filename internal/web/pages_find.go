package web

import (
	"fmt"
	"strings"

	"juniper/internal/fw"
)

// findPage is the policy finder (fw_find.page_html).
func (s *Server) findPage(host, src, dst, port string, hosts []string) string {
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
	result := ""
	if host != "" {
		pols, svcs, addrs, err := s.ops.ReadFind(host)
		if err != nil {
			result = "<p style='color:#b00'>" + esc(host) + ": " + esc(err.Error()) + "</p>"
		} else {
			rows, ferr := fw.Find(pols, svcs, addrs, src, dst, port)
			if ferr != nil {
				result = "<p style='color:#b00'>" + esc(ferr.Error()) + "</p>"
			} else {
				ids := esc(fw.IDsText(rows))
				if ids == "" {
					ids = "none"
				}
				var trs strings.Builder
				for _, p := range rows {
					trs.WriteString(fmt.Sprintf("<tr><td>%d</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>",
						p.ID, esc(p.From), esc(p.To), esc(p.Src), esc(p.Dst), esc(p.Service), esc(p.Action)))
				}
				result = "<p><b>IDs:</b> " + ids + "</p>" +
					fmt.Sprintf("<p class=muted>%d of %d policies on %s</p>", len(rows), len(pols), esc(host))
				if len(rows) > 0 {
					result += "<table><thead><tr><th>ID</th><th>From</th><th>To</th><th>Source</th><th>Destination</th>" +
						"<th>Service</th><th>Action</th></tr></thead><tbody>" + trs.String() + "</tbody></table>"
				}
			}
		}
	}
	return s.shell("find policies", "<section class=card>"+form+"</section><section class=card>"+result+"</section>", "find", "", "")
}
