package web

import (
	"fmt"
	"strings"

	"juniper/internal/fw"
)

// firewallsCard is the CSV loader card + loaded-firewall table (fw_web.card_html).
func (s *Server) firewallsCard(loadJobID string) string {
	progress := s.loadProgressHTML(loadJobID)
	var notes strings.Builder
	if progress == "" {
		msg, errs := s.reg.LastMessage()
		if msg != "" {
			notes.WriteString("<p>" + esc(msg) + "</p>")
		}
		for i, e := range errs {
			if i >= 10 {
				break
			}
			notes.WriteString("<p class=muted>" + esc(e) + "</p>")
		}
	}
	var rows strings.Builder
	any := false
	paired := s.pairedNSMDevices()
	s.reg.Each(func(host string, e *fw.Entry) {
		any = true
		detail := e.Error
		if detail == "" {
			detail = strings.TrimSpace(e.Product + " " + e.Version)
		}
		nsmCell := "<span class=muted>not paired</span>"
		serial := s.firewallSerial(host)
		for _, d := range paired {
			if nsmMatchesFirewall(host, serial, d) {
				nsmCell = fmt.Sprintf("<a href='/nsm?host=%s'>paired</a>", qesc(d.IP))
				break
			}
		}
		rows.WriteString(fmt.Sprintf(
			"<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"+
				"<td><form method=post action=/firewalls/remove style='margin:0'>"+
				"<input type=hidden name=host value='%s'><button class=btn type=submit>Remove</button></form></td></tr>",
			esc(host), esc(e.User), esc(e.Status), esc(detail), esc(s.mon.Label(host)), nsmCell, attrEsc(host)))
	})
	if !any {
		rows.WriteString("<tr><td colspan=7 class=muted>No firewalls loaded.</td></tr>")
	}
	return "<section class=card><header><h2>Firewalls (CSV)</h2></header><div class=body>" +
		"<p class=muted>One firewall per line: <code>ip_or_hostname,user,password</code>. " +
		"A header line is allowed. Loading runs in the background with a tracked job ID so you can navigate away and check progress anytime. " +
		"Credentials are saved in the device database so firewalls reconnect after a restart.</p>" +
		"<form method=post action=/firewalls/load>" +
		"<input type=file id=csvfile accept='.csv,text/csv' aria-label='CSV file'>" +
		"<textarea name=csv id=csvtext rows=5 style='width:100%;margin-top:8px' placeholder='192.168.1.1,netscreen,netscreen'></textarea>" +
		"<div class=row style='margin-top:8px'><button class='btn primary' type=submit>Load and check</button></div></form>" +
		"<script>document.getElementById('csvfile').addEventListener('change',function(e){" +
		"var f=e.target.files[0];if(!f)return;var r=new FileReader();" +
		"r.onload=function(){document.getElementById('csvtext').value=r.result};r.readAsText(f);});</script>" +
		progress + notes.String() +
		"<table><thead><tr><th>Address</th><th>User</th><th>Status</th><th>Detail</th><th>Reachable</th><th>NSM</th><th></th></tr></thead>" +
		"<tbody id=firewalls-tbody>" + rows.String() + "</tbody></table></div></section>"
}

// checkboxes renders a host checkbox row bound to a form, preceded by
// Select all / Deselect all controls scoped to that form.
func (s *Server) checkboxes(form string) string {
	hosts := s.reg.Hosts()
	if len(hosts) == 0 {
		return "<span class=muted>Load firewalls first.</span>"
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf(
		"<div class=row style='width:100%%;margin-bottom:4px'>"+
			"<button type=button class=btn data-host-toggle='%s' data-checked='1'>Select all</button>"+
			"<button type=button class=btn data-host-toggle='%s' data-checked='0'>Deselect all</button>"+
			"<span class=muted style='font-size:12px' data-host-count='%s'>0 / %d selected</span>"+
			"</div>",
		attrEsc(form), attrEsc(form), attrEsc(form), len(hosts)))
	for _, h := range hosts {
		b.WriteString(fmt.Sprintf("<label style='margin-right:14px'><input type=checkbox name=host value='%s' form=%s> %s</label>",
			attrEsc(h), attrEsc(form), esc(h)))
	}
	return b.String()
}

// opsCard is the Operations form (fw_ops.card_html).
func (s *Server) opsCard() string {
	var opts strings.Builder
	for _, a := range fw.Actions {
		opts.WriteString("<option value=" + a.Key + ">" + esc(a.Label) + "</option>")
	}
	cb := s.checkboxes("opsform")
	if len(s.reg.Hosts()) == 0 {
		cb = "<p class=muted>Load firewalls first (CSV card above).</p>"
	}
	return "<section class=card><header><h2>Operations</h2><a class=btn href='/manage'>Open interactive Manage tab</a></header><div class=body>" +
		"<details><summary>Help</summary>" +
		"<p class=muted>Choose firewalls and an action. Preview shows the exact CLI commands; Apply runs those commands only. For per-firewall interactive editing, staging, and push, use the <a href='/manage'>Manage</a> tab.</p>" +
		"<p class=muted>Delete all matching: fill any of from zone, to zone, policy action, text; matches are found on each firewall and listed as delete commands in the preview.</p>" +
		"<p class=muted>Local network placeholders, filled in per firewall: <code>{ip:X}</code> interface address, <code>{net:X}</code> network, <code>{mask:X}</code> netmask, <code>{cidr:X}</code> network/prefix. X is an interface (eth1) or a zone with one addressed interface.</p></details>" +
		"<form id=opsform method=post action=/ops/preview>" +
		"<div class=row>" + cb + "</div>" +
		"<div class=row style='margin-top:10px'><label>Action <select name=action>" + opts.String() + "</select></label>" +
		"<label><input type=checkbox name=save> save config after changes</label>" + retryCheckbox + "</div>" +
		"<div class=row style='margin-top:10px;flex-wrap:wrap;gap:8px'>" +
		"<input name=zone placeholder='zone (Trust)' aria-label=zone>" +
		"<input name=name placeholder='object name' aria-label=name>" +
		"<input name=ip placeholder='ip or cidr' aria-label=ip>" +
		"<input name=mask placeholder='mask 255.255.255.255' aria-label=mask>" +
		"<input name=comment placeholder='comment' aria-label=comment>" +
		"<input name=proto placeholder='proto (tcp/udp/icmp)' aria-label=proto>" +
		"<input name=src_port placeholder='src port (0-65535)' aria-label='src port'>" +
		"<input name=dst_port placeholder='dst port (8080)' aria-label='dst port'>" +
		"<input name=members placeholder='group members (comma-sep)' aria-label=members>" +
		"<input name=from_zone placeholder='from zone' aria-label='from zone'>" +
		"<input name=to_zone placeholder='to zone' aria-label='to zone'>" +
		"<input name=src placeholder='src address' aria-label=src>" +
		"<input name=dst placeholder='dst address' aria-label=dst>" +
		"<input name=service placeholder='service (ANY)' aria-label=service>" +
		"<input name=pol_action placeholder='permit/deny' aria-label='policy action'>" +
		"<input name=pol_name placeholder='policy name' aria-label='policy name'>" +
		"<input name=policy_id placeholder='policy id' aria-label='policy id' style='width:110px'>" +
		"<input name=match_text placeholder='text in src/dst/service' aria-label='match text'>" +
		"<label><input type=checkbox name=log> log</label>" +
		"<label><input type=checkbox name=position value=top> top</label>" +
		"<label><input type=checkbox name=disabled value=1> disabled</label></div>" +
		"<textarea name=raw rows=4 style='width:100%;margin-top:10px' placeholder='raw CLI, one command per line (used only by Raw action)'></textarea>" +
		"<div class=row style='margin-top:10px'><button class='btn primary' type=submit>Preview commands</button></div>" +
		"</form></div></section>"
}

// opsSection is the plan preview or results (fw_ops.section_html).
func (s *Server) opsSection() string {
	planID, message, plan, results := s.ops.Snapshot()
	if plan == nil && len(results) == 0 && message == "" {
		return ""
	}
	var out strings.Builder
	out.WriteString("<section class=card><header><h2>Operation</h2></header><div class=body>")
	if message != "" {
		out.WriteString("<p>" + esc(message) + "</p>")
	}
	if plan != nil {
		out.WriteString("<p><b>Preview:</b> " + esc(plan.Label) + ". These commands are sent exactly as shown.</p>")
		for _, item := range plan.Items {
			out.WriteString("<h3 style='margin:10px 0 4px'>" + esc(item.Host) + "</h3><pre>" + esc(strings.Join(item.Commands, "\n")) + "</pre>")
		}
		if plan.Save {
			out.WriteString("<p class=muted>Then: save config</p>")
		}
		out.WriteString("<form method=post action=/ops/apply><input type=hidden name=plan value='" + esc(planID) +
			"'><button class='btn primary' type=submit>Apply these commands</button></form>")
	}
	for _, r := range results {
		if r.OK {
			line := "<b>" + esc(r.Host) + "</b>: ok"
			if r.Backup != "" {
				line += " &middot; <a href='/jobs/backup?id=" + r.Backup + "'>download backup</a>"
			}
			out.WriteString("<p>" + line + "</p>")
			if r.Output != "" && r.Backup == "" {
				out.WriteString("<pre>" + esc(r.Output) + "</pre>")
			}
		} else {
			out.WriteString("<p><b>" + esc(r.Host) + "</b>: <span style='color:#b00'>" + esc(r.Error) + "</span></p>")
		}
	}
	out.WriteString("</div></section>")
	return out.String()
}

// alignCard is the ID-alignment card (fw_id_align.card_html).
func (s *Server) alignCard() string {
	cb := s.checkboxes("alignform")
	return "<section class=card><header><h2>Align policy IDs across firewalls</h2></header><div class=body>" +
		"<p class=muted>Rules that exist on two or more selected firewalls get the same ID on each. " +
		"Rules that use addresses local to a firewall (its interface IPs and subnets) are not aligned.</p>" +
		"<form id=alignform method=post action=/ids/align><div class=row>" + cb + "</div>" +
		"<div class=row style='margin-top:10px'><button class='btn primary' type=submit>Preview alignment</button>" + retryCheckbox + "</div>" +
		"</form></div></section>"
}

// scriptCard is the scripting card (fw_script.card_html).
func (s *Server) scriptCard() string {
	cb := s.checkboxes("scriptform")
	example := esc("let web = find port=80 src=lan\nlet ver = get system\necho ${web}\ndelete $web\n")
	return "<section class=card><header><h2>Script</h2></header><div class=body>" +
		"<p class=muted>Reads run now on each firewall and set variables for that firewall. Queued commands show in the preview and run only when applied.</p>" +
		"<p class=muted><code>let NAME = find src=X dst=Y port=Z</code> &middot; <code>let NAME = get &lt;command&gt;</code> &middot; " +
		"<code>let NAME = random_device_id()</code> &middot; " +
		"<code>delete $NAME</code> &middot; <code>run &lt;command&gt;</code> (use <code>${NAME}</code>) &middot; <code>echo &lt;text&gt;</code></p>" +
		"<form id=scriptform method=post action=/script/preview><div class=row>" + cb + "</div>" +
		"<textarea name=script rows=6 style='width:100%;margin-top:10px' placeholder='" + example + "'></textarea>" +
		"<div class=row style='margin-top:10px'><button class='btn primary' type=submit>Run script and preview</button>" + retryCheckbox + "</div>" +
		"</form></div></section>"
}
