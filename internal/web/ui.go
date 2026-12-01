// Package web is the HTTP firewall-manager UI, the Go port of web.py and the
// fw_* page modules. It serves the same routes and HTML as the Python version.
package web

import (
	_ "embed"
	"html"
	"net/http"
	"strings"
)

//go:embed style.css
var css string

//go:embed app.js
var appJS string

// htmx 2.0.4, embedded so the UI needs no internet access.
//
//go:embed htmx.min.js
var htmxJS []byte

const htmxPath = "/static/htmx-2.0.4.min.js"

// htmxConfig: no page copies in the browser's storage (they hold device configs
// and OTPs), show error responses like a normal page load would, no eval.
const htmxConfig = `{"historyCacheSize":0,"allowEval":false,"responseHandling":[{"code":"204","swap":false},{"code":"...","swap":true}]}`

// sendHTMX serves the embedded htmx; the version is in the path, so it can be
// cached for good.
func sendHTMX(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Write(htmxJS)
}

// nav is the top navigation, matching ui.NAV.
var nav = []struct{ Key, Href, Label string }{
	{"firewalls", "/", "Firewalls"},
	{"manage", "/manage", "Manage"},
	{"view", "/view", "Visualize"},
	{"find", "/find", "Find"},
	{"device", "/device", "Device"},
	{"history", "/history", "History"},
	{"jobs", "/jobs", "Scheduled"},
	{"tasks", "/tasks", "Tasks"},
	{"nsm", "/nsm", "NSM"},
	{"metrics", "/metrics", "Metrics"},
	{"help", "/help", "CLI help"},
	{"examples", "/examples", "Examples"},
}

// esc HTML-escapes text.
func esc(s string) string { return html.EscapeString(s) }

// Shell wraps a body in the full page: compact stylesheet, navigation with the
// active page highlighted.
func Shell(title, body, active, script, meta string) string {
	var links strings.Builder
	for _, n := range nav {
		cls := ""
		if n.Key == active {
			cls = " class=on"
		}
		links.WriteString("<a href='" + n.Href + "'" + cls + ">" + n.Label + "</a>")
	}
	scriptTag := ""
	if script != "" {
		scriptTag = "<script>" + script + "</script>"
	}
	return "<!doctype html><html lang=en><head><meta charset=utf-8>" +
		"<meta name=viewport content='width=device-width,initial-scale=1'>" +
		"<title>NSM &middot; " + esc(title) + "</title><meta name=htmx-config content='" + htmxConfig + "'><style>" + css + "</style>" +
		"<script>" + appJS + "</script><script src='" + htmxPath + "' defer></script></head>" +
		// hx-boost swaps links and forms in place; a new request replaces the one in flight.
		"<body hx-boost=true hx-sync='body:replace' hx-indicator='#loading'><script>page.start()</script>" +
		"<div id=loading></div><div id=net-error class=hidden role=alert>Server unreachable. The page shown may be out of date.</div>" +
		"<div class=topbar><div class=brand>NSM<small>firewall manager</small></div>" +
		"<nav class=nav>" + links.String() + "</nav><div class=meta>" + meta + "</div></div>" +
		"<main>" + body + "</main>" + scriptTag + "</body></html>"
}

const hostPickerJS = `(function(){
  function updateCount(formId){
    var cbs = document.querySelectorAll('input[type=checkbox][name=host][form="' + formId + '"]');
    var n = 0;
    cbs.forEach(function(cb){ if (cb.checked) n++; });
    var el = document.querySelector('[data-host-count="' + formId + '"]');
    if (el) el.textContent = n + ' / ' + cbs.length + ' selected';
  }
  document.addEventListener('click', function(e){
    var btn = e.target.closest('[data-host-toggle]');
    if (!btn) return;
    var formId = btn.getAttribute('data-host-toggle');
    var on = btn.getAttribute('data-checked') === '1';
    document.querySelectorAll('input[type=checkbox][name=host][form="' + formId + '"]').forEach(function(cb){
      cb.checked = on;
    });
    updateCount(formId);
  }, {signal: page.signal()});
  document.addEventListener('change', function(e){
    var cb = e.target;
    if (cb && cb.matches && cb.matches('input[type=checkbox][name=host][form]')) {
      updateCount(cb.getAttribute('form'));
    }
  }, {signal: page.signal()});
})();`

// shell wraps Shell and automatically injects the live topbar indicator when
// any background job is running so progress stays visible across all pages.
func (s *Server) shell(title, body, active, script, meta string) string {
	if s != nil {
		pill, extraJS := s.topbarTaskIndicator(active)
		if pill != "" {
			if meta != "" {
				meta = pill + " " + meta
			} else {
				meta = pill
			}
		}
		if extraJS != "" {
			if script != "" {
				script += "\n" + extraJS
			} else {
				script = extraJS
			}
		}
	}
	if strings.Contains(body, "data-host-toggle") {
		if script != "" {
			script += "\n" + hostPickerJS
		} else {
			script = hostPickerJS
		}
	}
	return Shell(title, body, active, script, meta)
}
