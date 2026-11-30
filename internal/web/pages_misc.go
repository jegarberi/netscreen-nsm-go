package web

import (
	_ "embed"
	"encoding/json"
	"sort"
	"strings"
)

//go:embed commands.json
var commandsJSON []byte

// examplesPage is the static examples page (fw_examples.page).
func (s *Server) examplesPage() string {
	type ex struct {
		title string
		items [][2]string
		note  string
	}
	examples := []ex{
		{"Load firewalls", [][2]string{{"CSV, one firewall per line (a header line is allowed)",
			"ip_or_hostname,user,password\n192.168.1.1,netscreen,netscreen\n10.0.0.2,ops,\"pa,ss\""}},
			"Each device is probed and its status saved in the device database, along with its password so it is usable again after a restart."},
		{"Backup and history", [][2]string{
			{"Backup: choose firewalls, action 'Backup configuration', then Preview and Apply", "action = backup\nhost = 192.168.1.1"},
			{"History: /history?host=192.168.1.1 lists every action on that device, with commands and output", "/history?host=192.168.1.1"}},
			"A backup is stored and can be downloaded from the results."},
		{"Address objects", [][2]string{
			{"Create an address object", "action = address_add\nzone = Trust\nname = web-srv\nip = 10.1.1.20\nmask = 255.255.255.255"},
			{"Create a network object from this device's own LAN (placeholder, see below)", "action = address_add\nzone = Trust\nname = local-lan\nip = {net:eth1}\nmask = {mask:eth1}"}},
			"Preview shows the exact CLI before anything is sent."},
		{"Policies", [][2]string{
			{"Create a policy", "action = policy_add\nfrom zone = Trust\nto zone = Untrust\nsrc = web-srv\ndst = Any\nservice = HTTP\npolicy action = permit"},
			{"Delete one policy by ID", "action = policy_delete\npolicy id = 7"},
			{"Delete all policies matching filters (zone, action, text), per firewall", "action = Delete all matching filters\nmatch text = web-srv"}},
			"The filtered delete reads each firewall's own policies, so the IDs are different on each device."},
		{"Placeholders for local networks", [][2]string{
			{"Same command on several firewalls, each with its own LAN", "ip = {net:eth1}      -> 192.168.1.0 on one, 10.0.5.0 on another\nmask = {mask:eth1}   -> 255.255.255.0\n{cidr:eth1} -> 192.168.1.0/24\n{ip:eth1}   -> 192.168.1.1"},
			{"A zone works only when it has one addressed interface; otherwise give the interface name", "{ip:Trust}   -> refused on a device whose Trust zone has two addressed interfaces\n{ip:eth1}    -> accepted"}},
			"The placeholders are also filled in inside raw commands."},
		{"Find policy IDs", [][2]string{
			{"By source", "/find?host=192.168.1.1&src=192.168.1.77"},
			{"By destination name", "/find?host=192.168.1.1&dst=web-srv"},
			{"By port (service name, port, or protocol and port)", "/find?host=192.168.1.1&port=HTTP\n/find?host=192.168.1.1&port=80\n/find?host=192.168.1.1&port=tcp/443\n/find?host=192.168.1.1&port=5190-5192"},
			{"Combined", "/find?host=192.168.1.1&src=10.1.1.5&port=tcp/443"}},
			"A policy whose service is ANY, or whose address is 0.0.0.0/0, is included when it could match, because it covers every port or address. Service and address groups are matched by name only."},
		{"Visualize and filter policies", [][2]string{
			{"Diagram and policy table: open the page, then use the filter bar (Action, Zone, Search)", "/view?host=192.168.1.1   -> Action: deny, Zone: Trust, Search: web-srv"}},
			"The zoom buttons, mouse wheel and drag work on the diagram."},
		{"Duplicate and overlapping policies", [][2]string{
			{"Find duplicates on the Visualize page, then preview the removal", "/view?host=192.168.1.1  -> 'Duplicate and overlapping policies' card\nkeep #2, remove #3: Trust dup-test > Untrust Any Deny"}},
			"Duplicates keep the lowest ID. Overlaps (a broad rule covering a narrow one) are reported only."},
		{"Align policy IDs across firewalls", [][2]string{
			{"Tick two or more firewalls, then 'Preview alignment'", "Rule 'a' is policy 3 on fw1 and 7 on fw2\nResult: both get ID 1 (lowest free ID on both)"}},
			"Rules that use a firewall's own addresses are skipped. Not yet tested on two real firewalls."},
		{"Scripts", [][2]string{
			{"Read values, echo them, and queue commands", "let web = find port=80 src=lan\nlet ver = get system\necho ${web}\ndelete $web"},
			{"Show the matching IDs and queue a delete for them", "let ids = find src=10.1.1.5\necho matches: ${ids}\ndelete $ids"},
			{"Decommission a host: drop every rule that references it as source or destination, then save", "# retire 10.0.5.9\nlet inbound  = find dst=10.0.5.9\nlet outbound = find src=10.0.5.9\necho inbound ${inbound} / outbound ${outbound}\ndelete $inbound\ndelete $outbound\nrun save"},
			{"Audit only (queues nothing): which rules expose admin ports to the LAN?", "# read-only: just lists IDs in the preview log\nlet ssh = find port=22 src=lan\nlet rdp = find port=3389 src=lan\necho SSH rules: ${ssh}\necho RDP rules: ${rdp}"},
			{"Surgical delete with a combined match (source + destination subnet + port)", "# remove just the HTTPS path app-vip -> DB subnet\nlet narrow = find src=app-vip dst=10.2.0.0/24 port=tcp/443\necho removing ${narrow}\ndelete $narrow\nrun save"},
			{"Pull a live table into the preview, then queue a new object + rule and save", "let pols = get policy\necho ${pols}\nrun set address Trust web-srv 10.1.1.20 255.255.255.255\nrun set policy from Trust to Untrust web-srv Any HTTP permit\nrun save"},
			{"Conditionals and loops: disable (not delete) every Telnet rule if any exist, else note none", "let tel = find port=23\nif $tel\n  foreach id in $tel\n    run set policy id $id disable\n  end\n  run save\nelse\n  echo no telnet rules\nend"},
			{"Generate a unique random 42-char hex NSM device ID per firewall", "let devid = random_device_id()\necho device id: ${devid}\nrun set nsm init id ${devid}\nrun save"},
			{"Errors are reported with the line number", "echo ${nope}   -> line 1: variable 'nope' is not set"}},
			"Reads (find, get, echo) and random_device_id() run during the preview; writes (delete, run) are queued and run only on Apply. The same script runs on each selected firewall using that device's own policy IDs (and a fresh 42-char hex ID per firewall from random_device_id()). A find binds the list of matching policy IDs — only a find-variable can be deleted, and a list expands to '1, 2, 3' inside echo/run; a foreach variable is a single ID. A get (or show) binds the command's text output, handy to echo into the preview. Control flow: if [not] $x [contains T | == T | != T] / else / end, and foreach V in $list / end — conditions and loop lists run at preview, and there is no while. Only get and show are allowed in let; values in find= cannot contain spaces."},
		{"Reachability and database", [][2]string{
			{"Each loaded firewall is pinged every minute; if it answers, port 22 is checked", "Labels: ssh open, ping only (ssh closed), offline, not checked"}},
			"The device database keeps devices (with their password, so they reconnect after a restart) and history."},
	}
	var parts strings.Builder
	for _, e := range examples {
		var rows strings.Builder
		for _, it := range e.items {
			rows.WriteString("<tr><td>" + esc(it[0]) + "</td><td><pre>" + esc(it[1]) + "</pre></td></tr>")
		}
		parts.WriteString("<section class=card><h2>" + esc(e.title) + "</h2><table><tbody>" + rows.String() +
			"</tbody></table><p class=muted>" + esc(e.note) + "</p></section>")
	}
	return s.shell("examples", parts.String(), "examples", "", "")
}

// catalog is the parsed command catalog: every command path the device's '?' help
// lists, walked to every level (see cmd/fwtool -walk).
type catalog struct {
	Generated string `json:"generated"`
	Device    string `json:"device"`
	Commands  []struct {
		Cmd  string `json:"cmd"`
		Desc string `json:"desc"`
	} `json:"commands"`
}

const helpNote = "Generated from the device's own '?' help (NS5GT, ScreenOS 5.4.0r3a), walked to every level — including " +
	"set/unset/exec/clear. The crawl disables the pager and only ever types '<prefix> ?' then kills the line (Ctrl-U), so " +
	"no command is ever executed. Instance names (zones, interfaces) appear as the device lists them; <value> arguments " +
	"are omitted. Regenerate with: fwtool -host <ip> -walk > internal/web/commands.json."

func helpRows(pairs [][2]string) string {
	var b strings.Builder
	for _, p := range pairs {
		b.WriteString("<tr><td><code>" + esc(p[0]) + "</code></td><td>" + esc(p[1]) + "</td></tr>")
	}
	return b.String()
}

// helpPage is the CLI command reference (fw_help.page). It groups every walked
// command path by its root word (get, set, unset, exec, clear, …).
func (s *Server) helpPage() string {
	var c catalog
	json.Unmarshal(commandsJSON, &c)
	groups := map[string][][2]string{}
	var order []string
	for _, cmd := range c.Commands {
		root := cmd.Cmd
		if i := strings.IndexByte(root, ' '); i > 0 {
			root = root[:i]
		}
		if _, ok := groups[root]; !ok {
			order = append(order, root)
		}
		groups[root] = append(groups[root], [2]string{cmd.Cmd, cmd.Desc})
	}
	sort.Strings(order)
	meta := itoa(len(c.Commands)) + " commands"
	if c.Device != "" {
		meta += " · " + esc(firstLine(c.Device)) // Shell inserts meta into HTML unescaped
	}
	var body strings.Builder
	body.WriteString("<section class=card><p class=muted>" + esc(helpNote) + "</p>" +
		"<input id=q placeholder='filter commands' aria-label='filter commands' style='width:100%;margin-top:6px'></section>")
	for _, root := range order {
		pairs := groups[root]
		sort.Slice(pairs, func(i, j int) bool { return pairs[i][0] < pairs[j][0] })
		body.WriteString("<section class=card><h2>" + esc(root) +
			" <span class=muted>(" + itoa(len(pairs)) + ")</span></h2>" +
			"<table><tbody>" + helpRows(pairs) + "</tbody></table></section>")
	}
	script := "var q=document.getElementById('q');q.addEventListener('input',function(){" +
		"var t=q.value.toLowerCase();document.querySelectorAll('section.card').forEach(function(s){" +
		"var any=false;s.querySelectorAll('tbody tr').forEach(function(r){" +
		"var m=r.textContent.toLowerCase().indexOf(t)>-1;r.style.display=m?'':'none';if(m)any=true});" +
		"if(s.querySelector('table'))s.style.display=any?'':'none'})});"
	return s.shell("CLI help", body.String(), "help", script, meta)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
