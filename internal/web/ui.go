// Package web is the HTTP firewall-manager UI, the Go port of web.py and the
// fw_* page modules. It serves the same routes and HTML as the Python version.
package web

import (
	_ "embed"
	"html"
	"strings"
)

//go:embed style.css
var css string

// nav is the top navigation, matching ui.NAV.
var nav = []struct{ Key, Href, Label string }{
	{"firewalls", "/", "Firewalls"},
	{"manage", "/manage", "Manage"},
	{"view", "/view", "Visualize"},
	{"find", "/find", "Find"},
	{"device", "/device", "Device"},
	{"history", "/history", "History"},
	{"jobs", "/jobs", "Scheduled"},
	{"nsm", "/nsm", "NSM"},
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
	return "<!doctype html><html lang=en><meta charset=utf-8>" +
		"<meta name=viewport content='width=device-width,initial-scale=1'>" +
		"<title>NSM &middot; " + esc(title) + "</title><style>" + css + "</style>" +
		"<div class=topbar><div class=brand>NSM<small>firewall manager</small></div>" +
		"<nav class=nav>" + links.String() + "</nav><div class=meta>" + meta + "</div></div>" +
		"<main>" + body + "</main>" + scriptTag + "</html>"
}

// shell wraps Shell and automatically injects the live topbar indicator when a
// background firewall load job is running so progress stays visible across all
// pages.
func (s *Server) shell(title, body, active, script, meta string) string {
	if s != nil && s.reg != nil {
		pill, extraJS := s.topbarLoadIndicator(active)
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
	return Shell(title, body, active, script, meta)
}
