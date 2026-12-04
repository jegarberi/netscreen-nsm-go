package web

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"juniper/internal/fw"
)

func manageRedirectURL(host, tab, msg, errMsg, out string) string {
	v := url.Values{}
	if host != "" {
		v.Set("host", host)
	}
	if tab != "" {
		v.Set("tab", tab)
	}
	if msg != "" {
		v.Set("msg", msg)
	}
	if errMsg != "" {
		v.Set("err", errMsg)
	}
	if out != "" {
		if len(out) > 600 {
			out = out[:600] + "…"
		}
		v.Set("out", out)
	}
	if enc := v.Encode(); enc != "" {
		return "/manage?" + enc
	}
	return "/manage"
}

func (s *Server) handleManageRefresh(w http.ResponseWriter, r *http.Request) {
	host := strings.TrimSpace(r.FormValue("host"))
	tab := strings.TrimSpace(r.FormValue("tab"))
	retURL := manageRedirectURL(host, tab, "", "", "")
	task, err := s.ops.StartRefreshDevice(s.tasks, s.mon, host, "manage_refresh", retURL)
	if err != nil {
		if wantsJSON(r) {
			sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		http.Redirect(w, r, manageRedirectURL(host, tab, "", "fetch failed: "+err.Error(), ""), http.StatusSeeOther)
		return
	}
	if wantsJSON(r) {
		sendJSON(w, http.StatusAccepted, task)
		return
	}
	http.Redirect(w, r, withTaskParam(retURL, task.ID), http.StatusSeeOther)
}

func (s *Server) handleManageStage(w http.ResponseWriter, r *http.Request) {
	host := strings.TrimSpace(r.FormValue("host"))
	tab := strings.TrimSpace(r.FormValue("tab"))
	action := strings.TrimSpace(r.FormValue("action"))
	mode := strings.TrimSpace(r.FormValue("mode")) // "stage" (default) or "push"
	save := r.FormValue("save") != ""

	fields := fw.Fields{}
	for k, v := range r.Form {
		switch k {
		case "host", "tab", "action", "mode", "save":
			continue
		default:
			if len(v) > 0 {
				fields[k] = v[0]
			}
		}
	}

	if mode == "push" {
		retURL := manageRedirectURL(host, tab, "", "", "")
		task, err := s.ops.StartPushActionNow(s.tasks, s.mon, host, action, fields, save, retURL)
		if err != nil {
			if wantsJSON(r) {
				sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			http.Redirect(w, r, manageRedirectURL(host, tab, "", err.Error(), ""), http.StatusSeeOther)
			return
		}
		if wantsJSON(r) {
			sendJSON(w, http.StatusAccepted, task)
			return
		}
		http.Redirect(w, r, withTaskParam(retURL, task.ID), http.StatusSeeOther)
		return
	}

	ch, err := s.ops.StageAction(host, action, fields)
	if err != nil {
		http.Redirect(w, r, manageRedirectURL(host, tab, "", err.Error(), ""), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, manageRedirectURL(host, tab, "Staged: "+ch.Summary, "", ""), http.StatusSeeOther)
}

func (s *Server) handleManageUnstage(w http.ResponseWriter, r *http.Request) {
	host := strings.TrimSpace(r.FormValue("host"))
	tab := strings.TrimSpace(r.FormValue("tab"))
	s.ops.RemoveStagedChange(host, strings.TrimSpace(r.FormValue("id")))
	http.Redirect(w, r, manageRedirectURL(host, tab, "Removed staged change", "", ""), http.StatusSeeOther)
}

func (s *Server) handleManageClear(w http.ResponseWriter, r *http.Request) {
	host := strings.TrimSpace(r.FormValue("host"))
	tab := strings.TrimSpace(r.FormValue("tab"))
	s.ops.ClearStagedChanges(host)
	http.Redirect(w, r, manageRedirectURL(host, tab, "Cleared staged queue for "+host, "", ""), http.StatusSeeOther)
}

func (s *Server) handleManagePush(w http.ResponseWriter, r *http.Request) {
	host := strings.TrimSpace(r.FormValue("host"))
	tab := strings.TrimSpace(r.FormValue("tab"))
	save := r.FormValue("save") != ""
	retURL := manageRedirectURL(host, tab, "", "", "")
	task, err := s.ops.StartPushStaged(s.tasks, s.mon, host, save, retURL)
	if err != nil {
		if wantsJSON(r) {
			sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		http.Redirect(w, r, manageRedirectURL(host, tab, "", err.Error(), ""), http.StatusSeeOther)
		return
	}
	if wantsJSON(r) {
		sendJSON(w, http.StatusAccepted, task)
		return
	}
	http.Redirect(w, r, withTaskParam(retURL, task.ID), http.StatusSeeOther)
}

func isBuiltinAddress(name string) bool {
	return strings.EqualFold(name, "Any") || strings.EqualFold(name, "Dial-Up VPN")
}

func sortedUnique(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func buildDatalist(id string, items []string) string {
	var b strings.Builder
	b.WriteString("<datalist id='" + esc(id) + "'>")
	for _, it := range items {
		b.WriteString("<option value='" + attrEsc(it) + "'>")
	}
	b.WriteString("</datalist>")
	return b.String()
}

// managePage renders the interactive Addresses / Objects / Policies manager
// with per-firewall staged changes and one-click push.
func (s *Server) managePage(host string, hosts []string, activeTab, msg, errMsg, cliOut, taskID string) string {
	host = strings.TrimSpace(host)
	switch activeTab {
	case "interfaces", "addresses", "objects", "policies":
	default:
		activeTab = "addresses"
	}

	// Firewall selector card.
	var pickerOpts strings.Builder
	pickerOpts.WriteString("<option value=''>choose a firewall</option>")
	for _, h := range hosts {
		sel := ""
		if h == host {
			sel = " selected"
		}
		pickerOpts.WriteString(fmt.Sprintf("<option value='%s'%s>%s</option>", attrEsc(h), sel, esc(h)))
	}

	var data *fw.DeviceData
	snapInfo := "<span class=muted>No snapshot loaded yet.</span>"
	if host != "" && s.db != nil {
		if snap := s.db.LatestSnapshot(host); snap != nil && snap.Data != nil {
			data = snap.Data
			snapInfo = fmt.Sprintf("<span class=muted>Config snapshot: %s</span>",
				time.Unix(int64(snap.PolledAt), 0).Format("2006-01-02 15:04:05"))
		}
	}

	refreshBtn := ""
	quickLinks := ""
	if host != "" {
		refreshBtn = fmt.Sprintf(
			"<form method=post action=/manage/refresh style='margin:0;display:inline'>"+
				"<input type=hidden name=host value='%s'>"+
				"<input type=hidden name=tab value='%s'>"+
				"<button class=btn type=submit>Fetch live config</button></form>",
			attrEsc(host), attrEsc(activeTab),
		)
		quickLinks = fmt.Sprintf(" <a class=btn href='/device?host=%s'>Device overview</a> <a class=btn href='/view?host=%s'>Visualize</a>",
			qesc(host), qesc(host))
	}

	headerCard := fmt.Sprintf(
		"<section class=card><header><h2>Manage firewall objects, addresses &amp; policies</h2>%s</header>"+
			"<div class=row style='gap:8px'>"+
			"<form method=get action=/manage class=row style='margin:0;gap:8px'>"+
			"<label>Selected firewall <select name=host onchange='this.form.requestSubmit()'>%s</select></label>"+
			"<input type=hidden name=tab value='%s'>"+
			"<noscript><button class=btn type=submit>Select</button></noscript></form>%s%s</div></section>",
		snapInfo, pickerOpts.String(), attrEsc(activeTab), refreshBtn, quickLinks,
	)

	var banner strings.Builder
	if msg != "" {
		banner.WriteString("<section class=card><p style='margin:0;color:var(--ok);font-weight:600'>" + esc(msg) + "</p>")
		if cliOut != "" {
			banner.WriteString("<details style='margin-top:6px'><summary>Device CLI output</summary><pre>" + esc(cliOut) + "</pre></details>")
		}
		banner.WriteString("</section>")
	}
	if errMsg != "" {
		banner.WriteString("<section class=card><p style='margin:0;color:var(--bad);font-weight:600'>" + esc(errMsg) + "</p>")
		if cliOut != "" {
			banner.WriteString("<details open style='margin-top:6px'><summary>Device CLI output</summary><pre>" + esc(cliOut) + "</pre></details>")
		}
		banner.WriteString("</section>")
	}

	if host == "" {
		empty := "<section class=card><p class=muted>Load a firewall on the <a href='/'>Firewalls</a> tab first, then select it here to create, modify, delete, and push addresses, objects, and policies.</p></section>"
		return s.shell("Manage", headerCard+banner.String()+empty, "manage", "", fmt.Sprintf("%d firewalls", len(hosts)))
	}

	// Collect autocomplete datalists from the selected firewall's snapshot.
	zoneList := []string{"Trust", "Untrust", "DMZ", "Global"}
	addrNames := []string{"Any"}
	svcNames := []string{"ANY", "HTTP", "HTTPS", "SSH", "PING", "DNS", "SMTP", "NTP", "ICMP-ANY", "TCP-ANY", "UDP-ANY"}
	if data != nil {
		zoneList = append(zoneList, zonesOf(data)...)
		for _, a := range data.Addresses {
			addrNames = append(addrNames, a.Name)
		}
		for _, g := range data.AddressGroups {
			addrNames = append(addrNames, g.Name)
		}
		for _, sv := range data.Services {
			svcNames = append(svcNames, sv.Name)
		}
		for _, sg := range data.ServiceGroups {
			svcNames = append(svcNames, sg.Name)
		}
	}
	zones := sortedUnique(zoneList)
	addrs := sortedUnique(addrNames)
	svcs := sortedUnique(svcNames)

	datalists := buildDatalist("dl-zones", zones) + buildDatalist("dl-addrs", addrs) + buildDatalist("dl-svcs", svcs)

	// Staged changes card.
	staged := s.ops.StagedChanges(host)
	stagedCard := ""
	if len(staged) > 0 {
		var rows strings.Builder
		var allCmds []string
		for i, ch := range staged {
			allCmds = append(allCmds, ch.Commands...)
			rows.WriteString(fmt.Sprintf(
				"<tr><td class=mono>#%d</td><td><b>%s</b><pre style='margin:4px 0 0'>%s</pre></td>"+
					"<td style='white-space:nowrap'><form method=post action=/manage/unstage style='margin:0'>"+
					"<input type=hidden name=host value='%s'><input type=hidden name=tab value='%s'>"+
					"<input type=hidden name=id value='%s'><button class='btn danger' type=submit>Remove</button></form></td></tr>",
				i+1, esc(ch.Summary), esc(strings.Join(ch.Commands, "\n")),
				attrEsc(host), attrEsc(activeTab), attrEsc(ch.ID),
			))
		}
		stagedCard = fmt.Sprintf(
			"<section class=card style='border-color:var(--accent)'>"+
				"<header><h2>Staged changes for %s</h2><span class='badge ok'>%d pending &middot; %d CLI line(s)</span></header>"+
				"<table><thead><tr><th>#</th><th>Change &amp; exact ScreenOS CLI</th><th></th></tr></thead><tbody>%s</tbody></table>"+
				"<div class=row style='margin-top:10px;gap:10px'>"+
				"<form method=post action=/manage/push class=row style='margin:0;gap:10px'>"+
				"<input type=hidden name=host value='%s'><input type=hidden name=tab value='%s'>"+
				"<label><input type=checkbox name=save value=1 checked> save config to flash</label>"+
				"<button class='btn primary' type=submit>Push %d change(s) to %s</button></form>"+
				"<form method=post action=/manage/clear style='margin:0'>"+
				"<input type=hidden name=host value='%s'><input type=hidden name=tab value='%s'>"+
				"<button class='btn danger' type=submit>Clear queue</button></form>"+
				"</div></section>",
			esc(host), len(staged), len(allCmds), rows.String(),
			attrEsc(host), attrEsc(activeTab), len(staged), esc(host),
			attrEsc(host), attrEsc(activeTab),
		)
	}

	// Build the 3 panels.
	addrCount, objCount, polCount := 0, 0, 0
	if data != nil {
		addrCount = len(data.Addresses)
		for _, sv := range data.Services {
			if sv.Custom {
				objCount++
			}
		}
		objCount += len(data.AddressGroups) + len(data.ServiceGroups)
		polCount = len(data.Policies)
	}

	ifPanel := "<section class=card><p class=muted>No snapshot loaded yet. Click <b>Fetch live config</b> above to view this firewall's interfaces.</p></section>"
	ifCount := 0
	if data != nil {
		ifCount = len(data.Interfaces)
		var ir [][]string
		for _, i := range data.Interfaces {
			ip := i.IP
			if ip == "0.0.0.0/0" {
				ip = "unnumbered"
			}
			ir = append(ir, []string{i.Name, ip, i.Zone, i.MAC, i.VLAN, i.State})
		}
		ifPanel = devSection("Interfaces", devTable([]string{"Name", "IP/prefix", "Zone", "MAC", "VLAN", "State"}, ir), ifCount, true)
	}
	addrPanel := s.manageAddressesPanel(host, data)
	objPanel := s.manageObjectsPanel(host, data, addrs, svcs)
	polPanel := s.managePoliciesPanel(host, data)

	tabs := fmt.Sprintf(
		"<nav class=tabs>"+
			"<button type=button data-mtab=interfaces>Interfaces <span class=count>%d</span></button>"+
			"<button type=button data-mtab=addresses>Addresses <span class=count>%d</span></button>"+
			"<button type=button data-mtab=objects>Objects (Services &amp; Groups) <span class=count>%d</span></button>"+
			"<button type=button data-mtab=policies>Policies <span class=count>%d</span></button>"+
			"</nav>",
		ifCount, addrCount, objCount, polCount,
	)

	panelsHTML := fmt.Sprintf(
		"%s<div data-mpanel=interfaces>%s</div><div data-mpanel=addresses>%s</div><div data-mpanel=objects>%s</div><div data-mpanel=policies>%s</div>",
		tabs, ifPanel, addrPanel, objPanel, polPanel,
	)

	meta := fmt.Sprintf("%s &middot; %d staged", esc(host), len(staged))
	manageBase := manageRedirectURL(host, activeTab, "", "", "")
	taskCard, taskJS := s.inlineTaskSection(taskID, []string{"manage_refresh", "manage_push"}, host, manageBase, false, true, 2*time.Minute)
	script := fmt.Sprintf(manageJS, activeTab)
	if taskJS != "" {
		script += "\n" + taskJS
	}
	return s.shell("Manage "+host, datalists+headerCard+taskCard+banner.String()+stagedCard+panelsHTML, "manage", script, meta)
}

func (s *Server) manageAddressesPanel(host string, data *fw.DeviceData) string {
	formCard := fmt.Sprintf(
		"<section class=card><header><h2 id=addr-form-title>Create address object</h2>"+
			"<button type=button id=addr-reset class='btn hidden'>Cancel edit</button></header>"+
			"<form id=addr-form method=post action=/manage/stage>"+
			"<input type=hidden name=host value='%s'>"+
			"<input type=hidden name=tab value=addresses>"+
			"<input type=hidden id=addr-action name=action value=address_add>"+
			"<div class=filters>"+
			"<label>Zone <input id=addr-zone name=zone list=dl-zones value=Trust required style='width:120px'></label>"+
			"<label>Name <input id=addr-name name=name placeholder='web-srv-01' required style='width:170px'></label>"+
			"<label>IP / CIDR <input id=addr-ip name=ip placeholder='10.1.2.3/32 or 10.1.2.0' required style='width:185px'></label>"+
			"<label>Mask <input id=addr-mask name=mask placeholder='optional if CIDR' style='width:145px'></label>"+
			"<label>Comment <input id=addr-comment name=comment placeholder='optional description' style='width:190px'></label>"+
			"</div>"+
			"<div class=row style='margin-top:8px;gap:8px'>"+
			"<button class='btn primary' type=submit name=mode value=stage id=addr-stage-btn>Stage create</button>"+
			"<button class=btn type=submit name=mode value=push id=addr-push-btn>Push now</button>"+
			"<label class=muted><input type=checkbox name=save value=1 checked> save config (on Push now)</label>"+
			"</div></form></section>",
		attrEsc(host),
	)

	var tableHTML string
	if data == nil {
		tableHTML = "<p class=muted>No snapshot loaded yet. Click <b>Fetch live config</b> above to view and edit existing addresses on this firewall.</p>"
	} else if len(data.Addresses) == 0 {
		tableHTML = "<p class=muted>No addresses found.</p>"
	} else {
		var rows strings.Builder
		for _, a := range data.Addresses {
			var actions string
			if isBuiltinAddress(a.Name) {
				actions = "<span class=muted>built-in</span>"
			} else {
				actions = fmt.Sprintf(
					"<button type=button class=btn data-edit-addr data-zone='%s' data-name='%s' data-ip='%s' data-comment='%s'>Edit</button> "+
						"<form method=post action=/manage/stage style='display:inline;margin:0'>"+
						"<input type=hidden name=host value='%s'><input type=hidden name=tab value=addresses>"+
						"<input type=hidden name=action value=address_delete><input type=hidden name=mode value=stage>"+
						"<input type=hidden name=zone value='%s'><input type=hidden name=name value='%s'>"+
						"<button class='btn danger' type=submit>Delete</button></form>",
					attrEsc(a.Zone), attrEsc(a.Name), attrEsc(a.Address), attrEsc(a.Comment),
					attrEsc(host), attrEsc(a.Zone), attrEsc(a.Name),
				)
			}
			searchTxt := strings.ToLower(a.Zone + " " + a.Name + " " + a.Address + " " + a.Comment)
			rows.WriteString(fmt.Sprintf(
				"<tr data-addr-row='%s'><td>%s</td><td class=mono>%s</td><td class=mono>%s</td><td>%s</td><td style='white-space:nowrap'>%s</td></tr>",
				attrEsc(searchTxt), esc(a.Zone), esc(a.Name), esc(a.Address), esc(a.Comment), actions,
			))
		}
		tableHTML = "<div class=filters><input type=search id=addr-filter placeholder='Filter addresses by zone, name, IP…' style='min-width:240px'></div>" +
			"<table><thead><tr><th>Zone</th><th>Name</th><th>Address / Prefix</th><th>Comment</th><th>Actions</th></tr></thead><tbody>" +
			rows.String() + "</tbody></table>"
	}

	listCard := "<section class=card><header><h2>Addresses on " + esc(host) + "</h2></header>" + tableHTML + "</section>"
	return formCard + listCard
}

func (s *Server) manageObjectsPanel(host string, data *fw.DeviceData, addrNames, svcNames []string) string {
	// 1. Custom Service Objects card.
	svcForm := fmt.Sprintf(
		"<section class=card><header><h2 id=svc-form-title>Create custom service object</h2>"+
			"<button type=button id=svc-reset class='btn hidden'>Cancel edit</button></header>"+
			"<form id=svc-form method=post action=/manage/stage>"+
			"<input type=hidden name=host value='%s'>"+
			"<input type=hidden name=tab value=objects>"+
			"<input type=hidden id=svc-action name=action value=service_add>"+
			"<div class=filters>"+
			"<label>Name <input id=svc-name name=name placeholder='TCP-8080' required style='width:160px'></label>"+
			"<label>Protocol <select id=svc-proto name=proto>"+
			"<option value=tcp>TCP</option><option value=udp>UDP</option><option value=icmp>ICMP</option>"+
			"</select></label>"+
			"<label>Src port <input id=svc-src name=src_port value='0-65535' style='width:110px'></label>"+
			"<label>Dst port <input id=svc-dst name=dst_port placeholder='8080 or 8000-8080' style='width:140px'></label>"+
			"</div>"+
			"<div class=row style='margin-top:8px;gap:8px'>"+
			"<button class='btn primary' type=submit name=mode value=stage id=svc-stage-btn>Stage create</button>"+
			"<button class=btn type=submit name=mode value=push>Push now</button>"+
			"<label class=muted><input type=checkbox name=save value=1 checked> save config (on Push now)</label>"+
			"</div></form>",
		attrEsc(host),
	)

	var svcTable string
	if data == nil {
		svcTable = "<p class=muted style='margin-top:10px'>Fetch live config to browse existing services.</p>"
	} else {
		var rows strings.Builder
		for _, sv := range data.Services {
			portStr := "-"
			dstVal := ""
			if sv.Lo != nil {
				if *sv.Lo == *sv.Hi {
					portStr = fmt.Sprint(*sv.Lo)
					dstVal = portStr
				} else {
					portStr = fmt.Sprintf("%d-%d", *sv.Lo, *sv.Hi)
					dstVal = portStr
				}
			}
			protoLabel := sv.Proto
			protoKey := strings.ToLower(sv.Proto)
			switch sv.Proto {
			case "6":
				protoLabel, protoKey = "TCP (6)", "tcp"
			case "17":
				protoLabel, protoKey = "UDP (17)", "udp"
			case "1":
				protoLabel, protoKey = "ICMP (1)", "icmp"
			}
			actions := "<span class=muted>pre-defined</span>"
			customAttr := "0"
			if sv.Custom {
				customAttr = "1"
				actions = fmt.Sprintf(
					"<button type=button class=btn data-edit-svc data-name='%s' data-proto='%s' data-dst='%s'>Edit</button> "+
						"<form method=post action=/manage/stage style='display:inline;margin:0'>"+
						"<input type=hidden name=host value='%s'><input type=hidden name=tab value=objects>"+
						"<input type=hidden name=action value=service_delete><input type=hidden name=mode value=stage>"+
						"<input type=hidden name=name value='%s'><button class='btn danger' type=submit>Delete</button></form>",
					attrEsc(sv.Name), attrEsc(protoKey), attrEsc(dstVal),
					attrEsc(host), attrEsc(sv.Name),
				)
			}
			searchTxt := strings.ToLower(sv.Name + " " + protoLabel + " " + portStr)
			rows.WriteString(fmt.Sprintf(
				"<tr data-svc-row='%s' data-svc-custom='%s'><td class=mono>%s</td><td>%s</td><td class=mono>%s</td><td style='white-space:nowrap'>%s</td></tr>",
				attrEsc(searchTxt), customAttr, esc(sv.Name), esc(protoLabel), esc(portStr), actions,
			))
		}
		svcTable = "<div class=filters style='margin-top:12px'>" +
			"<input type=search id=svc-filter placeholder='Filter services…' style='min-width:200px'>" +
			"<label><input type=checkbox id=svc-custom-only checked> Custom services only</label></div>" +
			"<table><thead><tr><th>Name</th><th>Protocol</th><th>Dst Port</th><th>Actions</th></tr></thead><tbody>" +
			rows.String() + "</tbody></table>"
	}
	svcCard := svcForm + svcTable + "</section>"

	// 2. Address Groups card.
	var addrPickOpts strings.Builder
	addrPickOpts.WriteString("<option value=''>+ add member…</option>")
	for _, a := range addrNames {
		if isBuiltinAddress(a) {
			continue
		}
		addrPickOpts.WriteString("<option value='" + attrEsc(a) + "'>" + esc(a) + "</option>")
	}
	agForm := fmt.Sprintf(
		"<section class=card><header><h2 id=ag-form-title>Create address group</h2>"+
			"<button type=button id=ag-reset class='btn hidden'>Cancel edit</button></header>"+
			"<form id=ag-form method=post action=/manage/stage>"+
			"<input type=hidden name=host value='%s'>"+
			"<input type=hidden name=tab value=objects>"+
			"<input type=hidden id=ag-action name=action value=addrgroup_add>"+
			"<div class=filters>"+
			"<label>Zone <input id=ag-zone name=zone list=dl-zones value=Trust required style='width:120px'></label>"+
			"<label>Group name <input id=ag-name name=name placeholder='Web-Servers' required style='width:170px'></label>"+
			"<label>Members <input id=ag-members name=members placeholder='addr1, addr2' style='width:240px'></label>"+
			"<select id=ag-member-pick aria-label='Add address member'>%s</select>"+
			"<label>Comment <input id=ag-comment name=comment placeholder='optional' style='width:160px'></label>"+
			"</div>"+
			"<div class=row style='margin-top:8px;gap:8px'>"+
			"<button class='btn primary' type=submit name=mode value=stage id=ag-stage-btn>Stage create</button>"+
			"<button class=btn type=submit name=mode value=push>Push now</button>"+
			"<label class=muted><input type=checkbox name=save value=1 checked> save config (on Push now)</label>"+
			"</div></form>",
		attrEsc(host), addrPickOpts.String(),
	)
	var agTable string
	if data == nil || len(data.AddressGroups) == 0 {
		agTable = "<p class=muted style='margin-top:10px'>No address groups defined on this firewall (or snapshot not yet fetched).</p>"
	} else {
		var rows strings.Builder
		for _, g := range data.AddressGroups {
			mJoined := strings.Join(g.Members, ", ")
			actions := fmt.Sprintf(
				"<button type=button class=btn data-edit-ag data-zone='%s' data-name='%s' data-members='%s' data-comment='%s'>Edit</button> "+
					"<form method=post action=/manage/stage style='display:inline;margin:0'>"+
					"<input type=hidden name=host value='%s'><input type=hidden name=tab value=objects>"+
					"<input type=hidden name=action value=addrgroup_delete><input type=hidden name=mode value=stage>"+
					"<input type=hidden name=zone value='%s'><input type=hidden name=name value='%s'>"+
					"<button class='btn danger' type=submit>Delete</button></form>",
				attrEsc(g.Zone), attrEsc(g.Name), attrEsc(mJoined), attrEsc(g.Comment),
				attrEsc(host), attrEsc(g.Zone), attrEsc(g.Name),
			)
			rows.WriteString(fmt.Sprintf("<tr><td>%s</td><td class=mono>%s</td><td class=mono>%s</td><td>%s</td><td style='white-space:nowrap'>%s</td></tr>",
				esc(g.Zone), esc(g.Name), esc(mJoined), esc(g.Comment), actions))
		}
		agTable = "<table style='margin-top:10px'><thead><tr><th>Zone</th><th>Name</th><th>Members</th><th>Comment</th><th>Actions</th></tr></thead><tbody>" +
			rows.String() + "</tbody></table>"
	}
	agCard := agForm + agTable + "</section>"

	// 3. Service Groups card.
	var svcPickOpts strings.Builder
	svcPickOpts.WriteString("<option value=''>+ add service…</option>")
	for _, sv := range svcNames {
		svcPickOpts.WriteString("<option value='" + attrEsc(sv) + "'>" + esc(sv) + "</option>")
	}
	sgForm := fmt.Sprintf(
		"<section class=card><header><h2 id=sg-form-title>Create service group</h2>"+
			"<button type=button id=sg-reset class='btn hidden'>Cancel edit</button></header>"+
			"<form id=sg-form method=post action=/manage/stage>"+
			"<input type=hidden name=host value='%s'>"+
			"<input type=hidden name=tab value=objects>"+
			"<input type=hidden id=sg-action name=action value=svcgroup_add>"+
			"<div class=filters>"+
			"<label>Group name <input id=sg-name name=name placeholder='Web-Ports' required style='width:170px'></label>"+
			"<label>Members <input id=sg-members name=members placeholder='HTTP, HTTPS' style='width:240px'></label>"+
			"<select id=sg-member-pick aria-label='Add service member'>%s</select>"+
			"<label>Comment <input id=sg-comment name=comment placeholder='optional' style='width:160px'></label>"+
			"</div>"+
			"<div class=row style='margin-top:8px;gap:8px'>"+
			"<button class='btn primary' type=submit name=mode value=stage id=sg-stage-btn>Stage create</button>"+
			"<button class=btn type=submit name=mode value=push>Push now</button>"+
			"<label class=muted><input type=checkbox name=save value=1 checked> save config (on Push now)</label>"+
			"</div></form>",
		attrEsc(host), svcPickOpts.String(),
	)
	var sgTable string
	if data == nil || len(data.ServiceGroups) == 0 {
		sgTable = "<p class=muted style='margin-top:10px'>No custom service groups defined on this firewall (or snapshot not yet fetched).</p>"
	} else {
		var rows strings.Builder
		for _, g := range data.ServiceGroups {
			mJoined := strings.Join(g.Members, ", ")
			actions := fmt.Sprintf(
				"<button type=button class=btn data-edit-sg data-name='%s' data-members='%s' data-comment='%s'>Edit</button> "+
					"<form method=post action=/manage/stage style='display:inline;margin:0'>"+
					"<input type=hidden name=host value='%s'><input type=hidden name=tab value=objects>"+
					"<input type=hidden name=action value=svcgroup_delete><input type=hidden name=mode value=stage>"+
					"<input type=hidden name=name value='%s'><button class='btn danger' type=submit>Delete</button></form>",
				attrEsc(g.Name), attrEsc(mJoined), attrEsc(g.Comment),
				attrEsc(host), attrEsc(g.Name),
			)
			rows.WriteString(fmt.Sprintf("<tr><td class=mono>%s</td><td class=mono>%s</td><td>%s</td><td style='white-space:nowrap'>%s</td></tr>",
				esc(g.Name), esc(mJoined), esc(g.Comment), actions))
		}
		sgTable = "<table style='margin-top:10px'><thead><tr><th>Name</th><th>Members</th><th>Comment</th><th>Actions</th></tr></thead><tbody>" +
			rows.String() + "</tbody></table>"
	}
	sgCard := sgForm + sgTable + "</section>"

	return svcCard + agCard + sgCard
}

func (s *Server) managePoliciesPanel(host string, data *fw.DeviceData) string {
	formCard := fmt.Sprintf(
		"<section class=card><header><h2 id=pol-form-title>Create security policy</h2>"+
			"<button type=button id=pol-reset class='btn hidden'>Cancel edit</button></header>"+
			"<form id=pol-form method=post action=/manage/stage>"+
			"<input type=hidden name=host value='%s'>"+
			"<input type=hidden name=tab value=policies>"+
			"<input type=hidden id=pol-action-kind name=action value=policy_add>"+
			"<div class=filters>"+
			"<label>ID <input id=pol-id name=policy_id placeholder='auto' style='width:76px'></label>"+
			"<label>Name <input id=pol-name name=pol_name placeholder='optional' style='width:140px'></label>"+
			"<label>From <input id=pol-from name=from_zone list=dl-zones value=Trust required style='width:115px'></label>"+
			"<label>To <input id=pol-to name=to_zone list=dl-zones value=Untrust required style='width:115px'></label>"+
			"<label>Source <input id=pol-src name=src list=dl-addrs value=Any required style='width:180px' title='Several names: separate with commas'></label>"+
			"<label>Destination <input id=pol-dst name=dst list=dl-addrs value=Any required style='width:180px' title='Several names: separate with commas'></label>"+
			"<label>Service <input id=pol-svc name=service list=dl-svcs value=ANY required style='width:180px' title='Several names: separate with commas'></label>"+
			"<label>Action <select id=pol-act name=pol_action>"+
			"<option value=permit>permit</option><option value=deny>deny</option>"+
			"<option value=reject>reject</option><option value=tunnel>tunnel</option>"+
			"</select></label>"+
			"<label><input id=pol-log type=checkbox name=log value=1> log</label>"+
			"<label id=pol-top-wrap><input id=pol-top type=checkbox name=position value=top> top</label>"+
			"<label><input id=pol-disabled type=checkbox name=disabled value=1> disabled</label>"+
			"</div>"+
			"<p class=muted style='margin:6px 0 0'>Several sources, destinations or services: separate them with commas (a new policy then needs an ID).</p>"+
			"<div class=row style='margin-top:8px;gap:8px'>"+
			"<button class='btn primary' type=submit name=mode value=stage id=pol-stage-btn>Stage create</button>"+
			"<button class=btn type=submit name=mode value=push id=pol-push-btn>Push now</button>"+
			"<label class=muted><input type=checkbox name=save value=1 checked> save config (on Push now)</label>"+
			"</div></form></section>",
		attrEsc(host),
	)

	var tableHTML string
	if data == nil {
		tableHTML = "<p class=muted>No snapshot loaded yet. Click <b>Fetch live config</b> above to view and edit existing policies on this firewall.</p>"
	} else if len(data.Policies) == 0 {
		tableHTML = "<p class=muted>No policies found.</p>"
	} else {
		var rows strings.Builder
		for _, p := range data.Policies {
			actStyle := "color:var(--bad);font-weight:600"
			if strings.EqualFold(p.Action, "permit") {
				actStyle = "color:var(--ok);font-weight:600"
			}
			enabled := !strings.HasPrefix(strings.ToLower(p.State), "disab")
			stateBadge := "<span class='pill on'>enabled</span>"
			toggleAction, toggleLabel := "policy_disable", "Disable"
			if !enabled {
				stateBadge = "<span class=pill>disabled</span>"
				toggleAction, toggleLabel = "policy_enable", "Enable"
			}
			disabledFlag := "0"
			if !enabled {
				disabledFlag = "1"
			}
			actions := fmt.Sprintf(
				"<button type=button class=btn data-edit-pol data-id='%d' data-from='%s' data-to='%s' data-src='%s' data-dst='%s' data-svc='%s' data-act='%s' data-disabled='%s'>Edit</button> "+
					"<form method=post action=/manage/stage style='display:inline;margin:0'>"+
					"<input type=hidden name=host value='%s'><input type=hidden name=tab value=policies>"+
					"<input type=hidden name=action value='%s'><input type=hidden name=mode value=stage>"+
					"<input type=hidden name=policy_id value='%d'><button class=btn type=submit>%s</button></form> "+
					"<form method=post action=/manage/stage style='display:inline;margin:0'>"+
					"<input type=hidden name=host value='%s'><input type=hidden name=tab value=policies>"+
					"<input type=hidden name=action value=policy_delete><input type=hidden name=mode value=stage>"+
					"<input type=hidden name=policy_id value='%d'><button class='btn danger' type=submit>Delete</button></form>",
				p.ID, attrEsc(p.From), attrEsc(p.To), attrEsc(p.SrcText()), attrEsc(p.DstText()), attrEsc(p.ServiceText()),
				attrEsc(strings.ToLower(p.Action)), disabledFlag,
				attrEsc(host), toggleAction, p.ID, toggleLabel,
				attrEsc(host), p.ID,
			)
			searchTxt := strings.ToLower(fmt.Sprintf("%d %s %s %s %s %s %s %s", p.ID, p.From, p.To, p.SrcText(), p.DstText(), p.ServiceText(), p.Action, p.State))
			rows.WriteString(fmt.Sprintf(
				"<tr data-pol-row='%s'><td class=mono>%d</td><td>%s</td><td>%s</td><td class=mono>%s</td><td class=mono>%s</td><td class=mono>%s</td><td style='%s'>%s</td><td>%s</td><td style='white-space:nowrap'>%s</td></tr>",
				attrEsc(searchTxt), p.ID, esc(p.From), esc(p.To), esc(p.SrcText()), esc(p.DstText()), esc(p.ServiceText()),
				actStyle, esc(p.Action), stateBadge, actions,
			))
		}
		tableHTML = "<div class=filters><input type=search id=pol-filter placeholder='Filter policies by ID, zone, address, service…' style='min-width:260px'></div>" +
			"<table><thead><tr><th>ID</th><th>From</th><th>To</th><th>Source</th><th>Destination</th><th>Service</th><th>Action</th><th>State</th><th>Actions</th></tr></thead><tbody>" +
			rows.String() + "</tbody></table>"
	}

	listCard := "<section class=card><header><h2>Policies on " + esc(host) + "</h2></header>" + tableHTML + "</section>"
	return formCard + listCard
}

const manageJS = `(function(){
  var DEF = %q;
  function showTab(k){
    document.querySelectorAll('[data-mpanel]').forEach(function(p){ p.classList.toggle('hidden', p.dataset.mpanel !== k); });
    document.querySelectorAll('[data-mtab]').forEach(function(b){ b.classList.toggle('on', b.dataset.mtab === k); });
    var u = new URL(location.href);
    u.searchParams.set('tab', k);
    try { history.replaceState(history.state, '', u.pathname + u.search); } catch (e) {}
  }
  showTab(DEF);
  document.querySelectorAll('[data-mtab]').forEach(function(b){
    b.addEventListener('click', function(){ showTab(b.dataset.mtab); });
  });

  // Live table filters
  function bindFilter(inputId, attr){
    var inp = document.getElementById(inputId);
    if (!inp) return;
    inp.addEventListener('input', function(){
      var q = inp.value.toLowerCase();
      document.querySelectorAll('[' + attr + ']').forEach(function(tr){
        tr.classList.toggle('hidden', q !== '' && tr.getAttribute(attr).indexOf(q) === -1);
      });
    });
  }
  bindFilter('addr-filter', 'data-addr-row');
  bindFilter('pol-filter', 'data-pol-row');

  // Service filter (custom-only toggle + search)
  var svcFilter = document.getElementById('svc-filter');
  var svcCustomOnly = document.getElementById('svc-custom-only');
  function applySvcFilter(){
    var q = svcFilter ? svcFilter.value.toLowerCase() : '';
    var onlyCustom = svcCustomOnly ? svcCustomOnly.checked : false;
    document.querySelectorAll('[data-svc-row]').forEach(function(tr){
      var matchQ = q === '' || tr.getAttribute('data-svc-row').indexOf(q) !== -1;
      var matchC = !onlyCustom || tr.getAttribute('data-svc-custom') === '1';
      tr.classList.toggle('hidden', !(matchQ && matchC));
    });
  }
  if (svcFilter) svcFilter.addEventListener('input', applySvcFilter);
  if (svcCustomOnly) svcCustomOnly.addEventListener('change', applySvcFilter);
  applySvcFilter();

  // Member picker helper for Address & Service Groups
  function bindMemberPicker(selectId, inputId){
    var sel = document.getElementById(selectId), inp = document.getElementById(inputId);
    if (!sel || !inp) return;
    sel.addEventListener('change', function(){
      var v = sel.value;
      if (!v) return;
      var cur = inp.value.trim();
      var parts = cur ? cur.split(',').map(function(s){ return s.trim(); }).filter(Boolean) : [];
      if (parts.indexOf(v) === -1) parts.push(v);
      inp.value = parts.join(', ');
      sel.value = '';
    });
  }
  bindMemberPicker('ag-member-pick', 'ag-members');
  bindMemberPicker('sg-member-pick', 'sg-members');

  // Inline Edit: Address
  var addrReset = document.getElementById('addr-reset');
  function resetAddr(){
    document.getElementById('addr-form-title').textContent = 'Create address object';
    document.getElementById('addr-action').value = 'address_add';
    document.getElementById('addr-stage-btn').textContent = 'Stage create';
    document.getElementById('addr-name').readOnly = false;
    document.getElementById('addr-name').value = '';
    document.getElementById('addr-ip').value = '';
    document.getElementById('addr-mask').value = '';
    document.getElementById('addr-comment').value = '';
    if (addrReset) addrReset.classList.add('hidden');
  }
  if (addrReset) addrReset.addEventListener('click', resetAddr);
  document.querySelectorAll('[data-edit-addr]').forEach(function(btn){
    btn.addEventListener('click', function(){
      document.getElementById('addr-form-title').textContent = 'Modify address: ' + btn.dataset.zone + ' / ' + btn.dataset.name;
      document.getElementById('addr-action').value = 'address_modify';
      document.getElementById('addr-stage-btn').textContent = 'Stage modify';
      document.getElementById('addr-zone').value = btn.dataset.zone;
      document.getElementById('addr-name').value = btn.dataset.name;
      document.getElementById('addr-ip').value = btn.dataset.ip;
      document.getElementById('addr-mask').value = '';
      document.getElementById('addr-comment').value = btn.dataset.comment || '';
      if (addrReset) addrReset.classList.remove('hidden');
      document.getElementById('addr-form').scrollIntoView({behavior:'smooth', block:'center'});
    });
  });

  // Inline Edit: Service
  var svcReset = document.getElementById('svc-reset');
  function resetSvc(){
    document.getElementById('svc-form-title').textContent = 'Create custom service object';
    document.getElementById('svc-action').value = 'service_add';
    document.getElementById('svc-stage-btn').textContent = 'Stage create';
    document.getElementById('svc-name').value = '';
    document.getElementById('svc-proto').value = 'tcp';
    document.getElementById('svc-src').value = '0-65535';
    document.getElementById('svc-dst').value = '';
    if (svcReset) svcReset.classList.add('hidden');
  }
  if (svcReset) svcReset.addEventListener('click', resetSvc);
  document.querySelectorAll('[data-edit-svc]').forEach(function(btn){
    btn.addEventListener('click', function(){
      document.getElementById('svc-form-title').textContent = 'Modify service: ' + btn.dataset.name;
      document.getElementById('svc-action').value = 'service_modify';
      document.getElementById('svc-stage-btn').textContent = 'Stage modify';
      document.getElementById('svc-name').value = btn.dataset.name;
      document.getElementById('svc-proto').value = btn.dataset.proto || 'tcp';
      document.getElementById('svc-dst').value = btn.dataset.dst || '';
      if (svcReset) svcReset.classList.remove('hidden');
      document.getElementById('svc-form').scrollIntoView({behavior:'smooth', block:'center'});
    });
  });

  // Inline Edit: Address Group
  var agReset = document.getElementById('ag-reset');
  function resetAG(){
    document.getElementById('ag-form-title').textContent = 'Create address group';
    document.getElementById('ag-action').value = 'addrgroup_add';
    document.getElementById('ag-stage-btn').textContent = 'Stage create';
    document.getElementById('ag-name').value = '';
    document.getElementById('ag-members').value = '';
    document.getElementById('ag-comment').value = '';
    if (agReset) agReset.classList.add('hidden');
  }
  if (agReset) agReset.addEventListener('click', resetAG);
  document.querySelectorAll('[data-edit-ag]').forEach(function(btn){
    btn.addEventListener('click', function(){
      document.getElementById('ag-form-title').textContent = 'Modify address group: ' + btn.dataset.zone + ' / ' + btn.dataset.name;
      document.getElementById('ag-action').value = 'addrgroup_modify';
      document.getElementById('ag-stage-btn').textContent = 'Stage modify';
      document.getElementById('ag-zone').value = btn.dataset.zone;
      document.getElementById('ag-name').value = btn.dataset.name;
      document.getElementById('ag-members').value = btn.dataset.members || '';
      document.getElementById('ag-comment').value = btn.dataset.comment || '';
      if (agReset) agReset.classList.remove('hidden');
      document.getElementById('ag-form').scrollIntoView({behavior:'smooth', block:'center'});
    });
  });

  // Inline Edit: Service Group
  var sgReset = document.getElementById('sg-reset');
  function resetSG(){
    document.getElementById('sg-form-title').textContent = 'Create service group';
    document.getElementById('sg-action').value = 'svcgroup_add';
    document.getElementById('sg-stage-btn').textContent = 'Stage create';
    document.getElementById('sg-name').value = '';
    document.getElementById('sg-members').value = '';
    document.getElementById('sg-comment').value = '';
    if (sgReset) sgReset.classList.add('hidden');
  }
  if (sgReset) sgReset.addEventListener('click', resetSG);
  document.querySelectorAll('[data-edit-sg]').forEach(function(btn){
    btn.addEventListener('click', function(){
      document.getElementById('sg-form-title').textContent = 'Modify service group: ' + btn.dataset.name;
      document.getElementById('sg-action').value = 'svcgroup_modify';
      document.getElementById('sg-stage-btn').textContent = 'Stage modify';
      document.getElementById('sg-name').value = btn.dataset.name;
      document.getElementById('sg-members').value = btn.dataset.members || '';
      document.getElementById('sg-comment').value = btn.dataset.comment || '';
      if (sgReset) sgReset.classList.remove('hidden');
      document.getElementById('sg-form').scrollIntoView({behavior:'smooth', block:'center'});
    });
  });

  // Inline Edit: Policy
  var polReset = document.getElementById('pol-reset');
  function resetPol(){
    document.getElementById('pol-form-title').textContent = 'Create security policy';
    document.getElementById('pol-action-kind').value = 'policy_add';
    document.getElementById('pol-stage-btn').textContent = 'Stage create';
    document.getElementById('pol-id').value = '';
    document.getElementById('pol-id').readOnly = false;
    document.getElementById('pol-name').value = '';
    document.getElementById('pol-from').value = 'Trust';
    document.getElementById('pol-to').value = 'Untrust';
    document.getElementById('pol-src').value = 'Any';
    document.getElementById('pol-dst').value = 'Any';
    document.getElementById('pol-svc').value = 'ANY';
    document.getElementById('pol-act').value = 'permit';
    document.getElementById('pol-log').checked = false;
    document.getElementById('pol-top').checked = false;
    document.getElementById('pol-disabled').checked = false;
    document.getElementById('pol-top-wrap').classList.remove('hidden');
    if (polReset) polReset.classList.add('hidden');
  }
  if (polReset) polReset.addEventListener('click', resetPol);
  document.querySelectorAll('[data-edit-pol]').forEach(function(btn){
    btn.addEventListener('click', function(){
      document.getElementById('pol-form-title').textContent = 'Modify policy #' + btn.dataset.id;
      document.getElementById('pol-action-kind').value = 'policy_modify';
      document.getElementById('pol-stage-btn').textContent = 'Stage modify';
      document.getElementById('pol-id').value = btn.dataset.id;
      document.getElementById('pol-id').readOnly = true;
      document.getElementById('pol-from').value = btn.dataset.from;
      document.getElementById('pol-to').value = btn.dataset.to;
      document.getElementById('pol-src').value = btn.dataset.src;
      document.getElementById('pol-dst').value = btn.dataset.dst;
      document.getElementById('pol-svc').value = btn.dataset.svc;
      document.getElementById('pol-act').value = btn.dataset.act || 'permit';
      document.getElementById('pol-disabled').checked = (btn.dataset.disabled === '1');
      document.getElementById('pol-top-wrap').classList.add('hidden');
      if (polReset) polReset.classList.remove('hidden');
      document.getElementById('pol-form').scrollIntoView({behavior:'smooth', block:'center'});
    });
  });
})();`
