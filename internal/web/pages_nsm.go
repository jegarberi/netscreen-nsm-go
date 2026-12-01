package web

import (
	"context"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"juniper/internal/nsp"
)

// handleNSMDeleteDevices deletes one or more selected paired NSM devices from
// both the live in-memory key store and SQLite persistence.
func (s *Server) handleNSMDeleteDevices(w http.ResponseWriter, r *http.Request) {
	seen := map[string]bool{}
	var deleted []string
	for _, raw := range r.Form["id"] {
		id := strings.ToLower(strings.TrimSpace(raw))
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		memDel := nsp.DeviceKeys.DeleteHex(id)
		if s.db != nil {
			s.db.DeleteNSMDeviceKey(id)
		}
		if memDel || s.db != nil {
			deleted = append(deleted, id)
		}
	}
	if wantsJSON(r) {
		sendJSON(w, http.StatusOK, map[string]any{"deleted": len(deleted), "ids": deleted})
		return
	}
	dest := nsmURL(
		strings.TrimSpace(r.FormValue("host")),
		strings.TrimSpace(r.FormValue("kind")),
		strings.TrimSpace(r.FormValue("q")),
		r.FormValue("pause") == "1",
	)
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

type pairedNSMRow struct {
	ID          string
	IP          string
	OTP         string
	KeyBits     int
	PairedAt    time.Time
	DomainID    uint32
	DeviceID    uint32
	Serial      string
	OSVersion   string
	ConfigDirty bool
	DirtyAt     time.Time
}

func (s *Server) pairedNSMDevices() []pairedNSMRow {
	seen := make(map[string]bool)
	var out []pairedNSMRow
	for _, rec := range nsp.DeviceKeys.List() {
		id := hex.EncodeToString(rec.ID[:])
		seen[id] = true
		bits := 0
		if rec.DevicePub != nil && rec.DevicePub.N != nil {
			bits = rec.DevicePub.N.BitLen()
		}
		out = append(out, pairedNSMRow{
			ID:          id,
			IP:          rec.IP,
			OTP:         rec.OTP,
			KeyBits:     bits,
			PairedAt:    rec.PairedAt,
			DomainID:    rec.DomainID,
			DeviceID:    rec.DeviceID,
			Serial:      rec.Serial,
			OSVersion:   rec.OSVersion,
			ConfigDirty: rec.ConfigDirty,
			DirtyAt:     rec.DirtyAt,
		})
	}
	if s != nil && s.db != nil {
		for _, k := range s.db.NSMDeviceKeys() {
			if seen[k.DeviceID] {
				continue
			}
			bits := 0
			if raw, err := hex.DecodeString(k.DevicePubHex); err == nil {
				if pub, err := nsp.ParseNetScreenPublicKey(raw); err == nil && pub.N != nil {
					bits = pub.N.BitLen()
				}
			}
			out = append(out, pairedNSMRow{
				ID:       k.DeviceID,
				IP:       k.IP,
				OTP:      k.OTP,
				KeyBits:  bits,
				PairedAt: time.Unix(0, int64(k.PairedAt*1e9)),
			})
		}
	}
	return out
}

// firewallSerial returns the serial number of a manually loaded firewall from its
// last successful config snapshot, or "" if none has been read yet.
func (s *Server) firewallSerial(host string) string {
	if s == nil || s.db == nil {
		return ""
	}
	return devField(s.db.LatestSystem(host), "Serial Number")
}

// nsmMatchesFirewall reports whether a paired NSM device is the same physical box
// as a manually loaded firewall. Serial numbers decide when both sides have one;
// otherwise the device's NSM source IP must be one of the firewall's addresses
// (firewalls may be loaded by hostname, NSM only sees IPs).
func (s *Server) nsmMatchesFirewall(host, serial string, d pairedNSMRow) bool {
	if serial != "" && d.Serial != "" {
		return serial == d.Serial
	}
	return d.IP != "" && host != "" && (d.IP == host || slices.Contains(s.firewallIPs(host), d.IP))
}

// nsmLinks maps each loaded firewall that matches a paired NSM device to that
// device's IP.
func (s *Server) nsmLinks(paired []pairedNSMRow) map[string]string {
	out := make(map[string]string)
	if s.reg == nil {
		return out
	}
	for _, host := range s.reg.Hosts() {
		serial := s.firewallSerial(host)
		for _, d := range paired {
			if s.nsmMatchesFirewall(host, serial, d) {
				out[host] = d.IP
				break
			}
		}
	}
	return out
}

// nsmSnapshotForm is the NSM cell of an unlinked firewall: a snapshot reads its
// serial number, which links it to the NSM device reporting the same one.
func nsmSnapshotForm(host string) string {
	return fmt.Sprintf("<form method=post action=/device/refresh class=row style='margin:0'>"+
		"<span class=muted>not paired</span><input type=hidden name=from value=nsm>"+
		"<input type=hidden name=host value='%s'><button class=btn type=submit>Snapshot to link</button></form>", attrEsc(host))
}

// lookupHost is swapped out in tests.
var lookupHost = net.DefaultResolver.LookupHost

// firewallIPs returns the known IPs of a loaded firewall. It runs while pages
// render, so it never waits on DNS: a hostname is resolved once in the background
// and kept in the database until refreshed by hand; one that has never resolved
// is retried after a minute.
func (s *Server) firewallIPs(host string) []string {
	if net.ParseIP(host) != nil {
		return []string{host}
	}
	// Only loaded firewalls: host can come straight from a query string.
	if s.db == nil || s.reg == nil || s.reg.Get(host) == nil {
		return nil
	}
	h := s.db.HostIPs(host)
	if h == nil || (len(h.IPs) == 0 && time.Now().Unix()-int64(h.CheckedAt) >= 60) {
		if _, busy := s.resolving.LoadOrStore(host, true); !busy {
			go func() {
				defer s.resolving.Delete(host)
				s.resolveHost(host)
			}()
		}
	}
	if h == nil {
		return nil
	}
	return h.IPs
}

// resolveHost looks host up in DNS and stores the outcome.
func (s *Server) resolveHost(host string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	ips, err := lookupHost(ctx, host)
	errMsg := ""
	if err != nil {
		ips, errMsg = nil, err.Error()
	}
	s.db.SaveHostIPs(host, ips, errMsg)
}

// loadedHostnames returns the firewalls loaded by hostname rather than IP.
func (s *Server) loadedHostnames() []string {
	if s.reg == nil {
		return nil
	}
	return slices.DeleteFunc(s.reg.Hosts(), func(h string) bool { return net.ParseIP(h) != nil })
}

// handleNSMRefreshDNS re-resolves every firewall loaded by hostname.
func (s *Server) handleNSMRefreshDNS(w http.ResponseWriter, r *http.Request) {
	if s.db != nil {
		var wg sync.WaitGroup
		for _, h := range s.loadedHostnames() {
			wg.Go(func() { s.resolveHost(h) })
		}
		wg.Wait()
	}
	http.Redirect(w, r, "/nsm", http.StatusSeeOther)
}

// hostIPsCard shows the stored DNS results of firewalls loaded by hostname.
func (s *Server) hostIPsCard() string {
	hosts := s.loadedHostnames()
	if s.db == nil || len(hosts) == 0 {
		return ""
	}
	var rows strings.Builder
	for _, host := range hosts {
		ips, at, status := "&mdash;", "&mdash;", "<span class=muted>not looked up yet</span>"
		if h := s.db.HostIPs(host); h != nil {
			if len(h.IPs) > 0 {
				ips = esc(strings.Join(h.IPs, ", "))
				at = time.Unix(int64(h.ResolvedAt), 0).Format("2006-01-02 15:04:05")
			}
			status = "ok"
			if h.Error != "" {
				status = "<span style='color:var(--bad)'>" + esc(h.Error) + "</span> <span class=muted>(" +
					time.Unix(int64(h.CheckedAt), 0).Format("2006-01-02 15:04:05") + ")</span>"
			}
		}
		rows.WriteString(fmt.Sprintf("<tr><td>%s</td><td class=mono>%s</td><td>%s</td><td>%s</td></tr>", esc(host), ips, at, status))
	}
	return "<section class=card><header><h2>Firewall hostnames (DNS)</h2>" +
		"<form method=post action=/nsm/dns/refresh style='margin:0'><button class=btn type=submit>Refresh DNS</button></form></header>" +
		"<p class=muted>NSM only sees IPs, so hostnames are matched by these stored addresses. A failed refresh keeps the previous ones.</p>" +
		"<table><thead><tr><th>Hostname</th><th>IPs</th><th>Resolved</th><th>Last lookup</th></tr></thead><tbody>" +
		rows.String() + "</tbody></table></section>"
}

// maxNSMEvents is how many event rows the NSM page shows.
const maxNSMEvents = 500

// nsmEventRows renders event table rows, newest first.
func nsmEventRows(events []nsp.Event, kind, q string, pause bool) string {
	var rows strings.Builder
	for _, e := range events {
		detailCell := esc(e.Detail)
		if e.Decoded != "" {
			detailCell += fmt.Sprintf(
				"<details style='margin-top:4px'><summary class=muted style='cursor:pointer'>decoded payload</summary>"+
					"<pre class=mono style='margin:4px 0 0;white-space:pre-wrap;font-size:12px'>%s</pre></details>",
				esc(e.Decoded),
			)
		}
		devCell := esc(e.IP)
		if e.IP != "" {
			devCell = fmt.Sprintf("<a href='%s'>%s</a>", esc(nsmURL(e.IP, kind, q, pause)), esc(e.IP))
		}
		rows.WriteString(fmt.Sprintf("<tr><td style='white-space:nowrap'>%s</td><td class=mono style='white-space:nowrap'>%s</td><td style='white-space:nowrap;%s'>%s</td><td>%s</td></tr>",
			e.Time.Format("15:04:05"), devCell, nsmEventStyle(e.Kind), esc(e.Kind), detailCell))
	}
	return rows.String()
}

// pairedFingerprint changes whenever the paired devices table would look different.
func pairedFingerprint(paired []pairedNSMRow) string {
	h := fnv.New64a()
	for _, d := range paired {
		d.DirtyAt = time.Time{} // moves with every report of an already dirty device
		fmt.Fprintf(h, "%+v\n", d)
	}
	return strconv.FormatUint(h.Sum64(), 16)
}

// handleNSMEvents answers the NSM page's poll with only the events after ?after=.
func (s *Server) handleNSMEvents(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	kind, q := strings.TrimSpace(v.Get("kind")), strings.TrimSpace(v.Get("q"))
	events, seq := nsp.Events.Since(atoi64(v.Get("after")), strings.TrimSpace(v.Get("host")), kind, q, maxNSMEvents)
	sendJSON(w, http.StatusOK, map[string]any{
		"seq":    seq,
		"rows":   nsmEventRows(events, kind, q, false),
		"total":  nsp.Events.Count(),
		"paired": pairedFingerprint(s.pairedNSMDevices()),
		"time":   time.Now().Format("15:04:05"),
	})
}

func nsmEventStyle(kind string) string {
	switch kind {
	case "hello-verified", "message-3", "tunnel-up", "nsp-msg":
		return "color:#15803d;font-weight:600"
	case "nsp-reply":
		return "color:#7c3aed;font-weight:600"
	case "hello-failed", "message-3-failed", "crypto-error", "closed":
		return "color:#b00;font-weight:600"
	case "nth-log":
		return "color:#1d4ed8;font-weight:600"
	case "pet", "reply", "nth-cfg", "heartbeat", "nsp-raw", "tunnel-data":
		return "color:#6b7280"
	default:
		return ""
	}
}

func nsmURL(host, kind, q string, pause bool) string {
	v := url.Values{}
	if host != "" {
		v.Set("host", host)
	}
	if kind != "" {
		v.Set("kind", kind)
	}
	if q != "" {
		v.Set("q", q)
	}
	if pause {
		v.Set("pause", "1")
	}
	if enc := v.Encode(); enc != "" {
		return "/nsm?" + enc
	}
	return "/nsm"
}

// nsmPage shows paired NSM devices and live decoded device-protocol activity
// recorded by the NSP/CSP listener, filterable by host, event category, and query.
// pauseParam is "" (use browser saved preference, default live), "1" (paused), or "0" (live).
func (s *Server) nsmPage(host, kind, q, pauseParam, taskID string) string {
	host = strings.TrimSpace(host)
	kind = strings.TrimSpace(kind)
	q = strings.TrimSpace(q)
	pause := pauseParam == "1"

	paired := s.pairedNSMDevices()

	// Collect all known NSM hosts (paired + seen in events + active filter).
	hostSet := make(map[string]struct{})
	for _, d := range paired {
		if d.IP != "" {
			hostSet[d.IP] = struct{}{}
		}
	}
	for _, ip := range nsp.Events.Hosts() {
		hostSet[ip] = struct{}{}
	}
	if host != "" {
		hostSet[host] = struct{}{}
	}
	allHosts := make([]string, 0, len(hostSet))
	for ip := range hostSet {
		allHosts = append(allHosts, ip)
	}
	sort.Strings(allHosts)

	var pairedRows strings.Builder
	// Manually loaded firewalls (CSV / DB), with their serials, for the Firewall column.
	type fwHost struct{ host, serial string }
	var fwHosts []fwHost
	if s.reg != nil {
		for _, h := range s.reg.Hosts() {
			fwHosts = append(fwHosts, fwHost{h, s.firewallSerial(h)})
		}
	}
	for _, d := range paired {
		fwCell := "<span class=muted>not loaded</span>"
		for _, f := range fwHosts {
			if s.nsmMatchesFirewall(f.host, f.serial, d) {
				fwCell = fmt.Sprintf("<a href='/device?host=%s'>%s</a>", qesc(f.host), esc(f.host))
				break
			}
		}
		bits := "&mdash;"
		if d.KeyBits > 0 {
			bits = fmt.Sprintf("%d-bit RSA", d.KeyBits)
		}
		otp := "&mdash;"
		if d.OTP != "" {
			otp = esc(d.OTP)
		}
		pairedAt := "&mdash;"
		if !d.PairedAt.IsZero() {
			pairedAt = d.PairedAt.Local().Format("2006-01-02 15:04:05")
		}
		ipCell := esc(d.IP)
		if d.IP != "" {
			cls := "mono"
			if d.IP == host {
				ipCell = fmt.Sprintf("<a href='%s' style='font-weight:700'>%s</a> <span class=muted>(filtered)</span>",
					esc(nsmURL("", kind, q, pause)), esc(d.IP))
			} else {
				ipCell = fmt.Sprintf("<a href='%s'>%s</a>", esc(nsmURL(d.IP, kind, q, pause)), esc(d.IP))
			}
			_ = cls
		}
		regParts := []string{}
		if d.DomainID > 0 || d.DeviceID > 0 {
			regParts = append(regParts, fmt.Sprintf("%d/%d", d.DomainID, d.DeviceID))
		}
		if d.Serial != "" {
			regParts = append(regParts, d.Serial)
		}
		if d.OSVersion != "" {
			regParts = append(regParts, d.OSVersion)
		}
		regCell := "&mdash;"
		if len(regParts) > 0 {
			regCell = esc(strings.Join(regParts, " · "))
		}
		if d.ConfigDirty {
			title := "Device reported out-of-band local config changes (OID_DEVICE_DIRECTIVE_NSMGMT_DIRTY)"
			if !d.DirtyAt.IsZero() {
				title += " at " + d.DirtyAt.Local().Format("15:04:05")
			}
			regCell += fmt.Sprintf(" <span class=badge style='background:color-mix(in srgb,var(--warn) 16%%,transparent);color:var(--warn)' title='%s'>config dirty</span>", esc(title))
		}
		pairedRows.WriteString(fmt.Sprintf(
			"<tr><td class=c><input type=checkbox name=id value='%s' data-nsm-dev aria-label='Select %s'></td>"+
				"<td class=mono>%s</td><td class=mono>%s</td><td class=mono>%s</td><td class=mono>%s</td><td>%s</td><td>%s</td><td>%s</td>"+
				"<td style='white-space:nowrap'><button type=button class='btn danger' data-nsm-del-one='%s'>Delete</button></td></tr>",
			attrEsc(d.ID), attrEsc(d.ID),
			esc(d.ID), ipCell, regCell, otp, bits, pairedAt, fwCell,
			attrEsc(d.ID)))
	}
	pauseVal := ""
	if pause {
		pauseVal = "1"
	}
	hiddenFilters := fmt.Sprintf(
		"<input type=hidden name=host value='%s'><input type=hidden name=kind value='%s'>"+
			"<input type=hidden name=q value='%s'><input type=hidden name=pause value='%s' data-nsm-pause-sync>",
		attrEsc(host), attrEsc(kind), attrEsc(q), attrEsc(pauseVal),
	)
	pairedTable := "<p class=muted>No paired NSM devices yet. A device appears here after completing first-connect (#1/#2 OTP RSA exchange).</p>"
	if len(paired) > 0 {
		pairedTable = "<form id=nsm-del-form method=post action=/nsm/devices/delete>" + hiddenFilters +
			"<div class=row style='margin-bottom:8px;gap:6px'>" +
			"<button type=button class=btn id=nsm-sel-all-btn>Select all</button>" +
			"<button type=button class=btn id=nsm-desel-all-btn>Deselect all</button>" +
			"<button type=submit class='btn danger' id=nsm-del-selected disabled>Delete selected</button>" +
			"<span class=muted id=nsm-sel-count style='font-size:12px'>0 / " + itoa(len(paired)) + " selected</span>" +
			"</div>" +
			"<table><thead><tr>" +
			"<th class=c><input type=checkbox id=nsm-sel-master aria-label='Select all NSM devices'></th>" +
			"<th>Device ID (21 bytes)</th><th>IP (click to filter)</th><th>Domain/Dev &middot; Serial &middot; OS</th>" +
			"<th>OTP</th><th>Device Key</th><th>Paired</th><th>Firewall (loaded)</th><th></th></tr></thead><tbody>" +
			pairedRows.String() + "</tbody></table></form>" +
			"<form id=nsm-del-one-form method=post action=/nsm/devices/delete class=hidden>" + hiddenFilters +
			"<input type=hidden name=id id=nsm-del-one-id value=''></form>"
	}
	// Firewalls not linked to any paired device: a snapshot reads the serial to link by.
	if len(paired) > 0 {
		links := s.nsmLinks(paired)
		var opts strings.Builder
		for _, f := range fwHosts {
			if _, ok := links[f.host]; ok {
				continue
			}
			note := ""
			if f.serial != "" {
				note = " (serial " + f.serial + ")"
			}
			opts.WriteString(fmt.Sprintf("<option value='%s'>%s</option>", attrEsc(f.host), esc(f.host+note)))
		}
		if opts.Len() > 0 {
			pairedTable += "<form method=post action=/device/refresh class=row style='margin-top:8px'>" +
				"<input type=hidden name=from value=nsm>" +
				"<label>Unlinked firewall <select id=nsm-link-host name=host>" + opts.String() + "</select></label>" +
				"<button class=btn type=submit>Snapshot to link</button>" +
				"<span class=muted>Reads the serial number over SSH to match it to a paired device.</span></form>"
		}
	}
	taskCard, taskJS := s.inlineTaskSection(taskID, []string{"nsm_snapshot"}, "", "/nsm", false, true, 2*time.Minute)
	pairedCard := fmt.Sprintf("<section class=card><header><h2>Paired NSM devices</h2><span class=muted>min AES-%d</span></header>%s</section>",
		nsp.DefaultSymKeyBits, pairedTable)

	// Filter bar form (GET /nsm?host=...&kind=...&q=...).
	var hostOpts strings.Builder
	hostOpts.WriteString("<option value=''>All hosts</option>")
	for _, ip := range allHosts {
		sel := ""
		if ip == host {
			sel = " selected"
		}
		hostOpts.WriteString(fmt.Sprintf("<option value='%s'%s>%s</option>", esc(ip), sel, esc(ip)))
	}
	kindOptions := []struct{ Val, Label string }{
		{"", "All events"},
		{"no-hb", "Hide heartbeats"},
		{"decoded", "Decoded (NSP + Logs + Cfg)"},
		{"logs", "Logs only (nth-log)"},
		{"nsp", "NSP only (nsp-msg / nsp-reply)"},
		{"handshake", "Handshake &amp; Tunnel"},
		{"errors", "Errors only"},
	}
	var kindOpts strings.Builder
	for _, opt := range kindOptions {
		sel := ""
		if opt.Val == kind {
			sel = " selected"
		}
		kindOpts.WriteString(fmt.Sprintf("<option value='%s'%s>%s</option>", esc(opt.Val), sel, opt.Label))
	}
	pauseHidden := ""
	pillClass := "pill on"
	pillText := "Auto-refresh 5s"
	btnClass := "btn"
	btnText := "Pause auto-refresh"
	if pause {
		pauseHidden = "<input type=hidden id=nsm-pause-input name=pause value=1>"
		pillClass = "pill"
		pillText = "Auto-refresh paused"
		btnClass = "btn primary"
		btnText = "Resume auto-refresh"
	} else {
		pauseHidden = "<input type=hidden id=nsm-pause-input name=pause value=''>"
	}
	clearLink := ""
	if host != "" || kind != "" || q != "" {
		clearLink = fmt.Sprintf(" <a class=btn href='%s'>Clear</a>", esc(nsmURL("", "", "", pause)))
	}
	refreshControls := fmt.Sprintf(
		"<div class=row>"+
			"<span id=nsm-refresh-pill class='%s'>%s</span>"+
			"<button type=button id=nsm-pause-btn class='%s'>%s</button>"+
			"<button type=button id=nsm-refresh-now class=btn>Refresh now</button>"+
			"</div>",
		pillClass, pillText, btnClass, btnText,
	)
	filterBar := fmt.Sprintf(
		"<form method=get action=/nsm class=filters>%s"+
			"<label>Host <select name=host onchange='this.form.requestSubmit()'>%s</select></label>"+
			"<label>Type <select name=kind onchange='this.form.requestSubmit()'>%s</select></label>"+
			"<input id=nsm-q type=search name=q value='%s' placeholder='Search OID, IP, log text…' style='min-width:200px'>"+
			"<button type=submit class='btn primary'>Filter</button>%s</form>",
		pauseHidden, hostOpts.String(), kindOpts.String(), esc(q), clearLink,
	)

	totalEvents := nsp.Events.Count()
	events, seq := nsp.Events.Since(0, host, kind, q, maxNSMEvents)
	rows := nsmEventRows(events, kind, q, pause)
	table := "<p class=muted>No matching NSM events.</p>"
	if len(events) == 0 && totalEvents == 0 {
		table = "<p class=muted>No NSM device activity yet. Devices appear here when a ScreenOS firewall connects to the NSM port (7800).</p>"
	} else if len(events) > 0 {
		table = "<table><thead><tr><th>Time</th><th>Device</th><th>Event</th><th>Decoded / Detail</th></tr></thead>" +
			fmt.Sprintf("<tbody id=nsm-events-tbody data-max=%d>", maxNSMEvents) + rows + "</tbody></table>"
	}
	countLabel := fmt.Sprintf("%d events", len(events))
	if len(events) != totalEvents {
		countLabel = fmt.Sprintf("showing %d of %d events", len(events), totalEvents)
	}
	activityCard := fmt.Sprintf(
		"<section class=card><header><h2>NSM device activity</h2><span class=muted id=nsm-events data-seq=%d data-paired=%s>%s</span>%s</header>"+
			"<p class=muted>Live decoded frames from the NSP/CSP listener (<code>nsCryptoMTMPlug</code> + <code>nsNthConnPlug</code>): "+
			"<code>PET 0x81000102</code> &rarr; <code>#1/#2</code> OTP RSA exchange &rarr; <code>#3/#4</code> AES-CBC key agreement "+
			"&rarr; <code>#5</code> encrypted NthConn/NSP tunnel.</p>%s%s</section>",
		seq, pairedFingerprint(paired), countLabel, refreshControls, filterBar, table,
	)

	const nsmScript = `(function(){
  var KEY = 'nsm_auto_refresh_paused';
  var pill = document.getElementById('nsm-refresh-pill');
  var btn = document.getElementById('nsm-pause-btn');
  var nowBtn = document.getElementById('nsm-refresh-now');
  var hidden = document.getElementById('nsm-pause-input');
  var search = document.getElementById('nsm-q');
  var params = new URLSearchParams(location.search);
  var urlPause = params.get('pause');
  var paused = false;
  try {
    if (urlPause === '1') { paused = true; localStorage.setItem(KEY, '1'); }
    else if (urlPause === '0') { paused = false; localStorage.setItem(KEY, '0'); }
    else { paused = localStorage.getItem(KEY) === '1'; }
  } catch (e) { paused = (urlPause === '1'); }

  var timer = null;
  function hasSelectedDevices() {
    return document.querySelector('input[data-nsm-dev]:checked') !== null;
  }
  function isInspecting() {
    if (search && document.activeElement === search) return true;
    if (hasSelectedDevices()) return true;
    if (document.activeElement && document.activeElement.id === 'nsm-link-host') return true;
    return Array.prototype.some.call(document.querySelectorAll('details[open]'), function(d){ return !d.closest('#task-card'); });
  }
  function syncURL() {
    var u = new URL(location.href);
    if (paused) u.searchParams.set('pause', '1');
    else u.searchParams.delete('pause');
    try { history.replaceState(history.state, '', u.pathname + u.search); } catch (e) {}
    if (hidden) hidden.value = paused ? '1' : '';
    document.querySelectorAll('[data-nsm-pause-sync]').forEach(function(el){ el.value = paused ? '1' : ''; });
  }
  function render() {
    if (!pill || !btn) return;
    if (paused) {
      pill.className = 'pill';
      pill.textContent = 'Auto-refresh paused';
      btn.className = 'btn primary';
      btn.textContent = 'Resume auto-refresh';
    } else if (isInspecting()) {
      pill.className = 'pill';
      pill.textContent = 'Held (inspecting)';
      btn.className = 'btn';
      btn.textContent = 'Pause auto-refresh';
    } else {
      pill.className = 'pill on';
      pill.textContent = 'Auto-refresh 5s';
      btn.className = 'btn';
      btn.textContent = 'Pause auto-refresh';
    }
  }
  // Fetch only the events that are new since the last poll. The rest of the page
  // is refreshed only when the paired devices changed.
  var ev = document.getElementById('nsm-events');
  var seq = ev.dataset.seq, busy = false;
  function poll() {
    if (busy) return;
    busy = true;
    var u = new URLSearchParams(location.search);
    u.set('after', seq);
    fetch('/nsm/events?' + u, {cache:'no-store', signal: page.signal()})
      .then(function(r){ if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(function(d){
        page.offline(false);
        if (paused || isInspecting()) return; // same events come again next time
        var tb = document.getElementById('nsm-events-tbody');
        if (d.paired !== ev.dataset.paired || (d.rows && !tb)) { page.refresh(); return; }
        seq = d.seq;
        document.getElementById('nsm-events-time').textContent = d.time;
        if (d.rows) {
          tb.insertAdjacentHTML('afterbegin', d.rows);
          while (tb.rows.length > +tb.dataset.max) tb.deleteRow(-1);
          if (window.htmx) htmx.process(tb);
        }
        var n = tb ? tb.rows.length : 0;
        var label = n === d.total ? n + ' events' : 'showing ' + n + ' of ' + d.total + ' events';
        ev.textContent = label;
        document.getElementById('nsm-events-count').textContent = label;
      })
      .catch(function(e){ if (e.name !== 'AbortError') page.offline(true); })
      .finally(function(){ busy = false; });
  }
  function schedule() {
    if (timer) { clearInterval(timer); timer = null; }
    if (!paused) {
      timer = page.every(function(){
        if (paused || document.hidden) return;
        render();
        if (!isInspecting()) poll();
      }, 5000);
    }
  }
  if (btn) {
    btn.addEventListener('click', function(){
      paused = !paused;
      try { localStorage.setItem(KEY, paused ? '1' : '0'); } catch (e) {}
      syncURL();
      render();
      schedule();
    });
  }
  if (nowBtn) {
    nowBtn.addEventListener('click', function(){ page.refresh(); });
  }
  if (search) {
    search.addEventListener('focus', render);
    search.addEventListener('blur', render);
  }
  document.addEventListener('toggle', function(){ render(); }, {capture: true, signal: page.signal()});

  // Paired NSM device selection & delete controls
  var devBoxes = Array.prototype.slice.call(document.querySelectorAll('input[data-nsm-dev]'));
  var masterCb = document.getElementById('nsm-sel-master');
  var selAllBtn = document.getElementById('nsm-sel-all-btn');
  var deselAllBtn = document.getElementById('nsm-desel-all-btn');
  var delSelBtn = document.getElementById('nsm-del-selected');
  var selCnt = document.getElementById('nsm-sel-count');
  var delForm = document.getElementById('nsm-del-form');
  var delOneForm = document.getElementById('nsm-del-one-form');
  var delOneId = document.getElementById('nsm-del-one-id');

  function syncSelection() {
    var n = 0;
    devBoxes.forEach(function(cb){
      if (cb.checked) n++;
      var tr = cb.closest('tr');
      if (tr) tr.classList.toggle('sel', cb.checked);
    });
    if (masterCb) {
      masterCb.checked = devBoxes.length > 0 && n === devBoxes.length;
      masterCb.indeterminate = n > 0 && n < devBoxes.length;
    }
    if (selCnt) selCnt.textContent = n + ' / ' + devBoxes.length + ' selected';
    if (delSelBtn) {
      delSelBtn.disabled = n === 0;
      delSelBtn.textContent = n > 0 ? ('Delete selected (' + n + ')') : 'Delete selected';
    }
    render();
  }
  function setAll(on) {
    devBoxes.forEach(function(cb){ cb.checked = on; });
    syncSelection();
  }
  devBoxes.forEach(function(cb){ cb.addEventListener('change', syncSelection); });
  if (masterCb) masterCb.addEventListener('change', function(){ setAll(masterCb.checked); });
  if (selAllBtn) selAllBtn.addEventListener('click', function(){ setAll(true); });
  if (deselAllBtn) deselAllBtn.addEventListener('click', function(){ setAll(false); });
  if (delForm) {
    // htmx sends a form even after preventDefault, so stop the event before htmx sees it.
    delForm.addEventListener('submit', function(e){
      var n = devBoxes.filter(function(cb){ return cb.checked; }).length;
      if (n === 0 || !confirm('Delete ' + n + ' selected paired NSM device(s)? They will need to re-pair on next connect.')) {
        e.preventDefault();
        e.stopImmediatePropagation();
      }
    }, true);
  }
  document.querySelectorAll('[data-nsm-del-one]').forEach(function(b){
    b.addEventListener('click', function(){
      var id = b.getAttribute('data-nsm-del-one');
      if (!id || !delOneForm || !delOneId) return;
      if (!confirm('Delete paired NSM device ' + id + '? It will need to re-pair on next connect.')) return;
      delOneId.value = id;
      delOneForm.requestSubmit();
    });
  });

  syncURL();
  syncSelection();
  schedule();
})();`

	meta := fmt.Sprintf("%d paired &middot; <span id=nsm-events-count>%s</span> &middot; <span id=nsm-events-time>%s</span>", len(paired), countLabel, time.Now().Format("15:04:05"))
	return s.shell("NSM events", pairedCard+taskCard+s.hostIPsCard()+activityCard, "nsm", nsmScript+"\n"+taskJS, meta)
}
