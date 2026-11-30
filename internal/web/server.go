package web

import (
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"juniper/internal/fw"
)

// qesc escapes a value for use inside a URL query string (hrefs and redirects).
func qesc(s string) string { return url.QueryEscape(s) }

// Server is the firewall-manager HTTP UI.
type Server struct {
	reg   *fw.Registry
	db    *fw.DB
	ops   *fw.Ops
	mon   *fw.Monitor
	sched *fw.Scheduler
}

// New wires the UI to the manager components.
func New(reg *fw.Registry, db *fw.DB, ops *fw.Ops, mon *fw.Monitor, sched *fw.Scheduler) *Server {
	return &Server{reg: reg, db: db, ops: ops, mon: mon, sched: sched}
}

const tabJS = `
(function(){
  var DEFAULT = %q;
  function show(k){
    document.querySelectorAll('[data-panel]').forEach(function(p){ p.classList.toggle('hidden', p.dataset.panel !== k); });
    document.querySelectorAll('[data-tab]').forEach(function(b){ b.classList.toggle('on', b.dataset.tab === k); });
    try { history.replaceState(null, '', location.pathname + location.search + '#' + k); } catch (e) {}
  }
  var k = location.hash.slice(1);
  if (!document.querySelector('[data-panel="' + k + '"]')) k = DEFAULT;
  show(k);
  document.querySelectorAll('[data-tab]').forEach(function(b){
    b.addEventListener('click', function(){ show(b.dataset.tab); });
  });
})();`

// render builds the tabbed main page with no specific load job pinned.
func (s *Server) render() string { return s.renderHome("", false) }

// renderHome builds the tabbed main page, optionally highlighting a specific
// background firewall load job ID. When fromNav is true (GET /), an active
// background load job defaults the page to the Firewalls tab so navigating back
// shows live import progress immediately.
func (s *Server) renderHome(loadJobID string, fromNav bool) string {
	_, message, plan, results := s.ops.Snapshot()
	busy := plan != nil || len(results) > 0 || message != ""
	def := "firewalls"
	if busy && loadJobID == "" && !(fromNav && len(s.reg.ActiveLoadJobs()) > 0) {
		def = "operations"
	}
	panels := []struct{ Key, Label, Body string }{
		{"firewalls", "Firewalls", s.firewallsCard(loadJobID) + s.devicesCard()},
		{"operations", "Operations", s.opsCard() + s.opsSection() + s.alignCard()},
		{"script", "Script", s.scriptCard()},
		{"history", "History", s.historyCard()},
	}
	var tabs, body strings.Builder
	for _, p := range panels {
		tabs.WriteString(fmt.Sprintf("<button type=button data-tab='%s'>%s</button>", p.Key, p.Label))
	}
	body.WriteString("<nav class=tabs>" + tabs.String() + "</nav>")
	for _, p := range panels {
		body.WriteString(fmt.Sprintf("<div data-panel='%s' class=panel>%s</div>", p.Key, p.Body))
	}
	meta := fmt.Sprintf("<span id=loaded-count-meta>%d firewalls loaded</span>", len(s.reg.Hosts()))
	script := fmt.Sprintf(tabJS, def) + s.loadJobScript(loadJobID)
	return s.shell("devices", body.String(), "firewalls", script, meta)
}

// Handler returns the HTTP handler for all routes, wrapped in cross-origin
// protection so a POST from another site's page is rejected (same-origin browser
// requests and non-browser clients like curl are allowed).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.route)
	return http.NewCrossOriginProtection().Handler(mux)
}

func send(w http.ResponseWriter, code int, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	w.Write([]byte(body))
}

func sendText(w http.ResponseWriter, code int, body, filename string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if filename != "" {
		cd := mime.FormatMediaType("attachment", map[string]string{"filename": filename})
		if cd == "" {
			cd = "attachment"
		}
		w.Header().Set("Content-Disposition", cd)
	}
	w.WriteHeader(code)
	w.Write([]byte(body))
}

func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.doGet(w, r)
		return
	}
	if r.Method == http.MethodPost {
		s.doPost(w, r)
		return
	}
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func (s *Server) doGet(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	q := r.URL.Query()
	hosts := s.reg.Hosts()
	switch {
	case path == "/":
		send(w, 200, s.renderHome(strings.TrimSpace(q.Get("load_job")), true))
	case path == "/firewalls/load/status":
		s.handleFirewallsLoadStatus(w, r)
	case path == "/firewalls/load/job":
		id := strings.TrimSpace(q.Get("id"))
		if id == "" {
			http.Redirect(w, r, "/#firewalls", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/?load_job="+qesc(id)+"#firewalls", http.StatusSeeOther)
	case path == "/manage":
		host := q.Get("host")
		if host == "" && len(hosts) > 0 {
			host = hosts[0]
		}
		send(w, 200, s.managePage(host, hosts, q.Get("tab"), q.Get("msg"), q.Get("err"), q.Get("out")))
	case path == "/find":
		host := q.Get("host")
		if host == "" && len(hosts) > 0 {
			host = hosts[0]
		}
		send(w, 200, s.findPage(host, q.Get("src"), q.Get("dst"), q.Get("port"), hosts))
	case path == "/device":
		send(w, 200, s.devicePage(q.Get("host"), hosts, ""))
	case path == "/nsm":
		pauseParam := q.Get("pause")
		send(w, 200, s.nsmPage(q.Get("host"), q.Get("kind"), q.Get("q"), pauseParam))
	case path == "/help":
		send(w, 200, s.helpPage())
	case path == "/examples":
		send(w, 200, s.examplesPage())
	case path == "/history":
		send(w, 200, s.devicePageHistory(q.Get("host")))
	case path == "/view":
		send(w, 200, s.viewPage(q.Get("host"), hosts))
	case path == "/jobs":
		send(w, 200, s.jobsPage(atoi64(q.Get("job")), q.Get("host"), q.Get("err")))
	case path == "/jobs/diff":
		send(w, 200, s.diffPage(q.Get("host"), atoi64(q.Get("backup"))))
	case path == "/jobs/backup":
		host, cfg, _, ok := s.db.BackupConfig(atoi64(q.Get("id")))
		if !ok {
			sendText(w, 404, "no such backup", "")
			return
		}
		sendText(w, 200, cfg, host+"-backup.txt")
	case path == "/configcheck":
		send(w, 200, s.configCheckPage(q.Get("host")))
	default:
		sendText(w, 404, "not found", "")
	}
}

func (s *Server) doPost(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	path := r.URL.Path
	switch path {
	case "/firewalls/load":
		s.handleFirewallsLoad(w, r)
	case "/firewalls/remove":
		s.reg.Remove(r.FormValue("host"), s.db.MarkRemoved)
		send(w, 200, s.render())
	case "/ops/preview":
		fields := fw.Fields{}
		for k, v := range r.Form {
			if k != "host" && k != "action" && k != "save" && len(v) > 0 {
				fields[k] = v[0]
			}
		}
		if err := s.ops.MakePlan(r.FormValue("action"), fields, r.Form["host"], r.FormValue("save") != ""); err != nil {
			s.ops.SetMessage("not previewed: " + err.Error())
		}
		send(w, 200, s.render())
	case "/script/preview":
		if _, err := s.ops.MakeScriptPlan(r.FormValue("script"), r.Form["host"]); err != nil {
			s.ops.SetMessage("script not previewed: " + err.Error())
		}
		send(w, 200, s.render())
	case "/device/refresh":
		host := r.FormValue("host")
		banner := ""
		res, err := s.ops.RefreshDevice(s.mon, host)
		if err != nil {
			banner = "fetch failed: " + err.Error()
		} else if res.Refused != "" {
			banner = res.Refused
		}
		send(w, 200, s.devicePage(host, s.reg.Hosts(), banner))
	case "/ids/align":
		_, result, err := s.ops.PlanAlign(r.Form["host"])
		if err != nil {
			s.ops.SetMessage("alignment not planned: " + err.Error())
		} else {
			s.ops.SetPlanMessage(fw.AlignSummary(result)) // keep the plan preview to apply
		}
		send(w, 200, s.render())
	case "/policies/cleanup":
		if _, _, err := s.ops.PlanCleanup(r.FormValue("host")); err != nil {
			s.ops.SetMessage("cleanup not planned: " + err.Error())
		}
		send(w, 200, s.render())
	case "/ops/apply":
		if err := s.ops.Apply(r.FormValue("plan")); err != nil {
			s.ops.SetMessage(err.Error())
		}
		send(w, 200, s.render())
	case "/jobs/create":
		var hosts []string
		for _, h := range r.Form["host"] {
			if s.reg.Get(h) != nil {
				hosts = append(hosts, h)
			}
		}
		name := strings.TrimSpace(r.FormValue("name"))
		interval := atoi64(r.FormValue("interval"))
		if name == "" || len(hosts) == 0 || interval <= 0 {
			http.Redirect(w, r, "/jobs?err="+qesc("enter a job name, pick at least one loaded device, and a schedule"), http.StatusSeeOther)
			return
		}
		s.db.AddJob(name, hosts, int(interval), r.FormValue("kind"))
		http.Redirect(w, r, "/jobs", http.StatusSeeOther)
	case "/jobs/delete":
		s.db.DeleteJob(atoi64(r.FormValue("id")))
		http.Redirect(w, r, "/jobs", http.StatusSeeOther)
	case "/jobs/toggle":
		s.db.SetJobEnabled(atoi64(r.FormValue("id")), r.FormValue("enabled") == "1")
		http.Redirect(w, r, "/jobs", http.StatusSeeOther)
	case "/jobs/run":
		if err := s.sched.RunNow(atoi64(r.FormValue("id"))); err != nil {
			s.ops.SetMessage("run now: " + err.Error())
		}
		http.Redirect(w, r, "/jobs?job="+qesc(r.FormValue("id")), http.StatusSeeOther)
	case "/jobs/upload":
		if err := s.uploadBackupDiff(r.FormValue("host"), atoi64(r.FormValue("backup")), r.FormValue("save") != ""); err != nil {
			s.ops.SetMessage("upload: " + err.Error())
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	case "/configbackup":
		host := r.FormValue("host")
		if _, err := s.sched.BackupHost(host, nil); err != nil {
			s.ops.SetMessage("backup " + host + ": " + err.Error())
		}
		http.Redirect(w, r, "/configcheck?host="+qesc(host), http.StatusSeeOther)
	case "/manage/refresh":
		s.handleManageRefresh(w, r)
	case "/manage/stage":
		s.handleManageStage(w, r)
	case "/manage/unstage":
		s.handleManageUnstage(w, r)
	case "/manage/clear":
		s.handleManageClear(w, r)
	case "/manage/push":
		s.handleManagePush(w, r)
	default:
		sendText(w, 404, "not found", "")
	}
}

// atoi64 parses a decimal int64, returning 0 on error.
func atoi64(s string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return n
}
