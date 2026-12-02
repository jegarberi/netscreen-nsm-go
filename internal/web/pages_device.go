package web

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"juniper/internal/fw"
)

func devField(text, label string) string {
	m := regexp.MustCompile(label + `: ([^,\n]+)`).FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(m[1])
}

func devTable(headers []string, rows [][]string) string {
	if len(rows) == 0 {
		return "<p class=muted>None.</p>"
	}
	var head strings.Builder
	for _, h := range headers {
		head.WriteString("<th>" + esc(h) + "</th>")
	}
	var body strings.Builder
	for _, r := range rows {
		body.WriteString("<tr>")
		for _, c := range r {
			body.WriteString("<td>" + esc(c) + "</td>")
		}
		body.WriteString("</tr>")
	}
	return "<table><thead><tr>" + head.String() + "</tr></thead><tbody>" + body.String() + "</tbody></table>"
}

func devSection(title, inner string, count int, hasCount bool) string {
	label := ""
	if hasCount {
		label = fmt.Sprintf(" <span class=muted>(%d)</span>", count)
	}
	return "<section class=card><h2>" + esc(title) + label + "</h2>" + inner + "</section>"
}

type zoneInfo struct {
	ifaces    []string
	addresses int
	policies  int
}

func devZones(d *fw.DeviceData) map[string]*zoneInfo {
	z := map[string]*zoneInfo{}
	get := func(name string) *zoneInfo {
		if z[name] == nil {
			z[name] = &zoneInfo{}
		}
		return z[name]
	}
	for _, i := range d.Interfaces {
		zi := get(i.Zone)
		zi.ifaces = append(zi.ifaces, i.Name)
	}
	for _, a := range d.Addresses {
		get(a.Zone).addresses++
	}
	for _, p := range d.Policies {
		get(p.From).policies++
	}
	return z
}

func deviceBody(host string, d *fw.DeviceData) string {
	summary := [][2]string{
		{"Product", devField(d.System, "Product Name")},
		{"Software", devField(d.System, "Software Version")},
		{"Serial", devField(d.System, "Serial Number")},
		{"Hardware", strings.SplitN(devField(d.System, "Hardware Version"), ",", 2)[0]},
		{"Interfaces", fmt.Sprint(len(d.Interfaces))},
		{"Zones", fmt.Sprint(len(devZones(d)))},
		{"Address objects", fmt.Sprint(len(d.Addresses))},
		{"Policies", fmt.Sprint(len(d.Policies))},
		{"Services (all, incl. predefined)", fmt.Sprint(len(d.Services))},
	}
	var sum strings.Builder
	for _, kv := range summary {
		sum.WriteString("<tr><td class=muted>" + esc(kv[0]) + "</td><td>" + esc(kv[1]) + "</td></tr>")
	}
	var out strings.Builder
	out.WriteString("<section class=card><h2>" + esc(host) + "</h2><table><tbody>" + sum.String() + "</tbody></table></section>")
	// interfaces
	var ir [][]string
	for _, i := range d.Interfaces {
		ip := i.IP
		if ip == "0.0.0.0/0" {
			ip = "unnumbered"
		}
		ir = append(ir, []string{i.Name, ip, i.Zone, i.MAC, i.VLAN, i.State})
	}
	out.WriteString(devSection("Interfaces", devTable([]string{"Name", "IP/prefix", "Zone", "MAC", "VLAN", "State"}, ir), len(d.Interfaces), true))
	// zones
	zones := devZones(d)
	var znames []string
	for z := range zones {
		znames = append(znames, z)
	}
	sort.Strings(znames)
	var zr [][]string
	for _, z := range znames {
		zi := zones[z]
		ifs := strings.Join(zi.ifaces, ", ")
		if ifs == "" {
			ifs = "-"
		}
		zr = append(zr, []string{z, ifs, fmt.Sprint(zi.addresses), fmt.Sprint(zi.policies)})
	}
	out.WriteString(devSection("Zones", devTable([]string{"Zone", "Interfaces", "Address objects", "Policies from zone"}, zr), len(zr), true))
	// addresses by zone
	byZone := map[string][][]string{}
	var azorder []string
	for _, a := range d.Addresses {
		if _, ok := byZone[a.Zone]; !ok {
			azorder = append(azorder, a.Zone)
		}
		byZone[a.Zone] = append(byZone[a.Zone], []string{a.Name, a.Address, a.Comment})
	}
	sort.Strings(azorder)
	var ah strings.Builder
	for _, z := range azorder {
		ah.WriteString("<h3 style='font-size:13px'>" + esc(z) + "</h3>" + devTable([]string{"Name", "Address", "Comment"}, byZone[z]))
	}
	ahs := ah.String()
	if ahs == "" {
		ahs = "<p class=muted>None.</p>"
	}
	out.WriteString(devSection("Address objects", ahs, len(d.Addresses), true))
	// policies
	var pr [][]string
	for _, p := range d.Policies {
		pr = append(pr, []string{fmt.Sprint(p.ID), p.From, p.To, p.SrcText(), p.DstText(), p.ServiceText(), p.Action})
	}
	out.WriteString(devSection("Policies", devTable([]string{"ID", "From", "To", "Source", "Destination", "Service", "Action"}, pr), len(d.Policies), true))
	// services
	var sr [][]string
	for _, s := range d.Services {
		pr := "-"
		if s.Lo != nil {
			if *s.Lo == *s.Hi {
				pr = fmt.Sprint(*s.Lo)
			} else {
				pr = fmt.Sprintf("%d-%d", *s.Lo, *s.Hi)
			}
		}
		sr = append(sr, []string{s.Name, s.Proto, pr})
	}
	out.WriteString(devSection("Services", devTable([]string{"Name", "Protocol", "Port range"}, sr), len(d.Services), true))
	out.WriteString(devSection("Routes", "<pre>"+esc(d.Routes)+"</pre>", 0, false))
	out.WriteString(devSection("Admins and management", "<pre>"+esc(d.Admins)+"</pre>", 0, false))
	out.WriteString(devSection("System information", "<details><summary>show</summary><pre>"+esc(d.System)+"</pre></details>", 0, false))
	return out.String()
}

func yn(p *bool) string {
	if p == nil {
		return "<span class=muted>not checked</span>"
	}
	if *p {
		return "<span style='color:#15803d'>yes</span>"
	}
	return "<span style='color:#b00'>no</span>"
}

func statusHTML(host string, reach fw.Reach, snap *fw.Snapshot) string {
	polled := "never"
	okTxt := "no data yet"
	if snap != nil {
		polled = time.Unix(int64(snap.PolledAt), 0).Format("2006-01-02 15:04:05")
		if snap.OK {
			okTxt = "ok"
		} else {
			okTxt = "failed: " + esc(snap.Error)
		}
	}
	sshOpen := reach.SSH != nil && *reach.SSH
	var button string
	if reach.Ping && sshOpen {
		button = fmt.Sprintf("<form method=post action=/device/refresh style='margin:0'>"+
			"<input type=hidden name=host value='%s'><button class='btn primary' type=submit>Fetch again</button></form>", esc(host))
	} else {
		why := "ssh port (22) closed"
		if !reach.Ping {
			why = "no ping reply"
		}
		button = "<button class=btn disabled>Fetch again</button> <span class=muted>(" + why + ")</span>"
	}
	return "<section class=card><h2>Poll status</h2><table><tbody>" +
		"<tr><td class=muted>Reachable (ping)</td><td>" + yn(&reach.Ping) + "</td></tr>" +
		"<tr><td class=muted>Telnet (port 23) open</td><td>" + yn(reach.Telnet) + "</td></tr>" +
		"<tr><td class=muted>SSH (port 22) open</td><td>" + yn(reach.SSH) + "</td></tr>" +
		"<tr><td class=muted>Stored data polled at</td><td>" + polled + "</td></tr>" +
		"<tr><td class=muted>Last poll result</td><td>" + okTxt + "</td></tr>" +
		"</tbody></table><div style='margin-top:10px'>" + button + "</div></section>"
}

// devicePage is the device overview (fw_device.page).
func (s *Server) devicePage(host string, hosts []string, banner, taskID, rng, polled string) string {
	var picker strings.Builder
	picker.WriteString("<form method=get action=/device class=row style='gap:8px'><select name=host onchange='this.form.requestSubmit()'>")
	picker.WriteString("<option value=''>choose a firewall</option>")
	for _, h := range hosts {
		sel := ""
		if h == host {
			sel = "selected"
		}
		picker.WriteString(fmt.Sprintf("<option value='%s' %s>%s</option>", esc(h), sel, esc(h)))
	}
	picker.WriteString("</select> <noscript><button type=submit>Show</button></noscript>")
	if host != "" {
		picker.WriteString(fmt.Sprintf(" <a class='btn primary' href='/manage?host=%s'>Manage objects &amp; policies</a>", qesc(host)))
	}
	picker.WriteString("</form>")
	body := ""
	script := ""
	if host != "" || taskID != "" {
		devBase := "/device"
		if host != "" {
			devBase = "/device?host=" + qesc(host)
		}
		taskCard, taskJS := s.inlineTaskSection(taskID, []string{"device_refresh"}, host, devBase, false, true, 2*time.Minute)
		body += taskCard
		script = taskJS
	}
	if banner != "" {
		body += "<section class=card><p style='color:#b00'>" + esc(banner) + "</p></section>"
	}
	if host != "" {
		// Use the monitor's cached reachability so viewing a stored snapshot does
		// not block on a live probe; fall back to a check only if never polled.
		reach, ok := s.mon.Status(host)
		if !ok {
			reach = s.mon.CheckHost(host)
		}
		snap := s.db.LatestSnapshot(host)
		body += statusHTML(host, reach, snap)
		if ips := s.firewallNSMIPs(host, s.pairedNSMDevices()); len(ips) > 0 {
			body += "<section class=card><header><h2>Interface throughput</h2>" +
				"<a href='/metrics?host=" + qesc(host) + "&amp;kind=interface' class=muted>raw counters on Metrics</a></header><div class=body>" +
				s.interfaceChartsFor(host, ips, rng, "/device?host="+qesc(host), "device", time.Now()) + "</div></section>"
		}
		if snap != nil && snap.Data != nil {
			body += deviceBody(host, snap.Data)
		} else {
			body += "<section class=card><p class=muted>No stored data for this device yet.</p></section>"
		}
	}
	return s.shell("device", "<section class=card>"+picker.String()+"</section>"+body, "device", script, "")
}
