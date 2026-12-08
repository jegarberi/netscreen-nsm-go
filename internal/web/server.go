package web

import (
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"juniper/internal/fw"
	"juniper/internal/nsp"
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
	tasks *fw.TaskManager
	retry *fw.Retrier

	resolving sync.Map // hostnames with a background DNS lookup in flight
	
	authConfig  *AuthConfig  // Authentication configuration (nil = disabled)
	authHandler *AuthHandler // Session management handler
}

// New wires the UI to the manager components.
func New(reg *fw.Registry, db *fw.DB, ops *fw.Ops, mon *fw.Monitor, sched *fw.Scheduler) *Server {
	tm := fw.NewTaskManager()
	if db != nil {
		tm.SetStore(db)
		tm.Restore(db.LoadTasks())
	}
	if sched != nil {
		sched.SetTaskManager(tm)
	}
	s := &Server{reg: reg, db: db, ops: ops, mon: mon, sched: sched, tasks: tm, retry: fw.NewRetrier(mon, db, nil)}
	if db != nil {
		s.retry.Restore(s.bindLaunch)
	}
	return s
}

// SetAuthConfig enables authentication for the web UI.
func (s *Server) SetAuthConfig(cfg *AuthConfig) error {
	if cfg != nil && cfg.Enabled {
		if cfg.SecretKey == "" {
			return errNoSecretKey
		}
		s.authConfig = cfg
		s.authHandler = &AuthHandler{}
		if err := s.authHandler.Init(); err != nil {
			return err
		}
	} else if cfg == nil || !cfg.Enabled {
		s.authConfig = nil // Disable auth
		s.authHandler = nil
	}
	return nil
}

// IsAuthEnabled returns whether authentication is enabled.
func (s *Server) IsAuthEnabled() bool {
	return s.authConfig != nil && s.authConfig.Enabled
}

// GetAuthConfig returns the current authentication configuration.
func (s *Server) GetAuthConfig() *AuthConfig {
	return s.authConfig
}

// Tasks returns the server's unified background task manager.
func (s *Server) Tasks() *fw.TaskManager { return s.tasks }

func wantsJSON(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "application/json")
}

const tabJS = `
(function(){
  var DEFAULT = %q;
  function show(k){
    document.querySelectorAll('[data-panel]').forEach(function(p){ p.classList.toggle('hidden', p.dataset.panel !== k); });
    document.querySelectorAll('[data-tab]').forEach(function(b){ b.classList.toggle('on', b.dataset.tab === k); });
    try { history.replaceState(history.state, '', location.pathname + location.search + '#' + k); } catch (e) {}
  }
  var k = location.hash.slice(1);
  if (!document.querySelector('[data-panel="' + k + '"]')) k = DEFAULT;
  show(k);
  document.querySelectorAll('[data-tab]').forEach(function(b){
    b.addEventListener('click', function(){ show(b.dataset.tab); });
  });
})();`

var opsTaskKinds = []string{
	"ops_apply", "ops_preview", "script_preview", "align_preview", "cleanup_preview", "backup_upload",
}

// render builds the tabbed main page with no specific job pinned.
func (s *Server) render() string { return s.renderHome("", "", false) }

// renderHome builds the tabbed main page, optionally highlighting a specific
// background firewall load job ID or operation task ID.
func (s *Server) renderHome(loadJobID, taskID string, fromNav bool) string {
	_, message, plan, results := s.ops.Snapshot()
	busy := plan != nil || len(results) > 0 || message != ""

	opsTaskHTML, opsTaskJS := s.inlineTaskSection(taskID, opsTaskKinds, "", "/#operations", true, false, 0)
	hasRunningOps := false
	for _, t := range s.tasksForScope(opsTaskKinds, "") {
		if t.Status == fw.TaskRunning {
			hasRunningOps = true
			break
		}
	}

	def := "firewalls"
	switch {
	case taskID != "":
		def = "operations"
	case loadJobID != "":
		def = "firewalls"
	case fromNav && len(s.reg.ActiveLoadJobs()) > 0:
		def = "firewalls"
	case busy || hasRunningOps:
		def = "operations"
	}

	panels := []struct{ Key, Label, Body string }{
		{"firewalls", "Firewalls", s.firewallsCard(loadJobID) + s.devicesCard()},
		{"operations", "Operations", s.opsCard() + opsTaskHTML + "<div id=ops-section-wrap>" + s.opsSection() + "</div>" + s.alignCard()},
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
	if opsTaskJS != "" {
		script += "\n" + opsTaskJS
	}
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

// checkAuth checks if the user is authenticated and handles login/logout.
func (s *Server) checkAuth(r *http.Request, w http.ResponseWriter) bool {
	// If auth is disabled or not configured, skip checking
	if s.authConfig == nil || !s.authConfig.Enabled {
		return false
	}
	
	// Check for session token in cookie
	for i := len(r.Cookies()) - 1; i >= 0; i-- {
		if r.Cookies()[i].Name == SessionCookieName && r.Cookies()[i].Value != "" {
			return false // Valid session found
		}
	}

	path := r.URL.Path
	
	// Not authenticated and not requesting login page
	if path == "/login" || strings.Contains(path, "login") {
		return false // This is the login page
	}

	// Redirect to login if not authenticated
	http.Redirect(w, r, "/login?redirect="+url.QueryEscape(path), http.StatusFound)
	return true // Request was handled (redirected)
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
	
	// Check authentication if enabled
	if s.checkAuth(r, w) {
		return
	}
	hosts := s.reg.Hosts()
	switch {
	case path == "/":
		send(w, 200, s.renderHome(strings.TrimSpace(q.Get("load_job")), strings.TrimSpace(q.Get("task")), true))
	case path == htmxPath:
		sendHTMX(w)
	case path == "/tasks":
		send(w, 200, s.tasksPage(strings.TrimSpace(q.Get("id"))))
	case path == "/tasks/status":
		s.handleTasksStatus(w, r)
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
		send(w, 200, s.managePage(host, hosts, q.Get("tab"), q.Get("msg"), q.Get("err"), q.Get("out"), strings.TrimSpace(q.Get("task"))))
	case path == "/find":
		host := q.Get("host")
		if host == "" && len(hosts) > 0 {
			host = hosts[0]
		}
		send(w, 200, s.findPage(host, q.Get("src"), q.Get("dst"), q.Get("port"), strings.TrimSpace(q.Get("task")), hosts))
	case path == "/device":
		send(w, 200, s.devicePage(q.Get("host"), hosts, "", strings.TrimSpace(q.Get("task")), q.Get("range"), q.Get("polled")))
	case path == "/nsm":
		pauseParam := q.Get("pause")
		send(w, 200, s.nsmPage(q.Get("host"), q.Get("kind"), q.Get("q"), pauseParam, strings.TrimSpace(q.Get("task"))))
	case path == "/nsm/events":
		s.handleNSMEvents(w, r)
	case path == "/metrics":
		send(w, 200, s.metricsPage(q.Get("host"), q.Get("kind"), q.Get("range"), pollFlash(q.Get("polled"))))
	case path == "/help":
		send(w, 200, s.helpPage())
	case path == "/examples":
		send(w, 200, s.examplesPage())
	case path == "/history":
		send(w, 200, s.devicePageHistory(q.Get("host")))
	case path == "/view":
		send(w, 200, s.viewPage(q.Get("host"), hosts))
	case path == "/jobs":
		send(w, 200, s.jobsPage(atoi64(q.Get("job")), q.Get("host"), q.Get("err"), strings.TrimSpace(q.Get("task"))))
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
		send(w, 200, s.configCheckPage(q.Get("host"), strings.TrimSpace(q.Get("task"))))
	case path == "/login" || path == "/auth/login":
		s.handleLoginPage(w, r)
	default:
		sendText(w, 404, "not found", "")
	}
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if s.authConfig == nil || !s.authConfig.Enabled {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	
	redirect := "/"
	if r.URL.RawQuery != "" {
		idx := strings.Index(r.URL.RawQuery, "redirect=")
		if idx >= 0 {
			redirect = r.URL.Query().Get("redirect")
		}
	}
	
	html := loginHTMLTemplate(redirect)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(html))
}
	
// handleLogout handles logout requests via POST or query param.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if s.authConfig == nil || !s.authConfig.Enabled {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	
	// Clear cookie to logout
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode, // CSRF protection
	})

	if s.authConfig != nil && s.authConfig.DefaultRedirect != "" {
		http.Redirect(w, r, s.authConfig.DefaultRedirect, http.StatusSeeOther)
	}
}

func (s *Server) doPost(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	path := r.URL.Path
	// A POST answered with a page (nearly always the home page) must not leave the
	// POST's URL in the address bar. Redirects push the URL they lead to.
	w.Header().Set("HX-Push-Url", "/")
	switch path {
	case "/firewalls/load":
		s.handleFirewallsLoad(w, r)
	case "/firewalls/remove":
		s.reg.Remove(r.FormValue("host"), s.db.MarkRemoved)
		send(w, 200, s.render())
	case "/ops/preview":
		fields := fw.Fields{}
		for k, v := range r.Form {
			if k != "host" && k != "action" && k != "save" && k != "retry_unreachable" && len(v) > 0 {
				fields[k] = v[0]
			}
		}
		action := r.FormValue("action")
		save := r.FormValue("save") != ""
		if s.ops.NeedsSSHForPlan(action, fields) {
			task, down, err := s.launchDeviceTask("Operations: "+action, kindOpsPreview,
				launchSpec{Action: action, Fields: fields, Save: save}, r.Form["host"],
				r.FormValue("retry_unreachable") != "")
			if err != nil {
				s.ops.SetMessage("not previewed: " + err.Error())
				if wantsJSON(r) {
					sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
					return
				}
				send(w, 200, s.render())
				return
			}
			if task == nil {
				s.respondWaiting(w, r, "Operations", down)
				return
			}
			if wantsJSON(r) {
				sendJSON(w, http.StatusAccepted, task)
				return
			}
			http.Redirect(w, r, "/?task="+qesc(task.ID)+"#operations", http.StatusSeeOther)
			return
		}
		if err := s.ops.MakePlan(action, fields, r.Form["host"], save); err != nil {
			s.ops.SetMessage("not previewed: " + err.Error())
		}
		send(w, 200, s.render())
	case "/retry/cancel":
		s.handleRetryCancel(w, r)
	case "/tasks/cancel":
		id := strings.TrimSpace(r.FormValue("id"))
		s.tasks.Cancel(id)
		http.Redirect(w, r, "/tasks?id="+qesc(id), http.StatusSeeOther)
	case "/script/preview":
		task, down, err := s.launchDeviceTask("Script preview", kindScriptPreview,
			launchSpec{Script: r.FormValue("script")}, r.Form["host"],
			r.FormValue("retry_unreachable") != "")
		if err != nil {
			s.ops.SetMessage("script not previewed: " + err.Error())
			if wantsJSON(r) {
				sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			send(w, 200, s.render())
			return
		}
		if task == nil {
			s.respondWaiting(w, r, "Script", down)
			return
		}
		if wantsJSON(r) {
			sendJSON(w, http.StatusAccepted, task)
			return
		}
		http.Redirect(w, r, "/?task="+qesc(task.ID)+"#operations", http.StatusSeeOther)
	case "/metrics/poll":
		host := r.FormValue("host")
		n := 0
		for _, ip := range s.firewallNSMIPs(host, s.pairedNSMDevices()) {
			if nsp.PollInterfacesNow(ip) {
				n++
			}
		}
		if n > 0 {
			// ponytail: a fixed wait for the reply (usually under a second, plus the
			// 1 s metric flush); a live update would need the page to poll.
			time.Sleep(2500 * time.Millisecond)
		}
		back := "/metrics?host=" + qesc(host) + "&kind=interface"
		if r.FormValue("from") == "device" {
			back = "/device?host=" + qesc(host)
		}
		http.Redirect(w, r, fmt.Sprintf("%s&range=%s&polled=%d", back, qesc(r.FormValue("range")), n), http.StatusSeeOther)
	case "/device/refresh":
		host := strings.TrimSpace(r.FormValue("host"))
		retURL, kind := "/device?host="+qesc(host), "device_refresh"
		switch r.FormValue("from") {
		case "nsm":
			retURL, kind = "/nsm", "nsm_snapshot"
		case "find":
			retURL = findURL(host, r.FormValue("src"), r.FormValue("dst"), r.FormValue("port"))
		}
		task, err := s.ops.StartRefreshDevice(s.tasks, s.mon, host, kind, retURL)
		if err != nil {
			if wantsJSON(r) {
				sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			w.Header().Set("HX-Push-Url", "/device?host="+qesc(host))
			send(w, 200, s.devicePage(host, s.reg.Hosts(), "fetch failed: "+err.Error(), "", "", ""))
			return
		}
		if wantsJSON(r) {
			sendJSON(w, http.StatusAccepted, task)
			return
		}
		http.Redirect(w, r, withTaskParam(retURL, task.ID), http.StatusSeeOther)
	case "/ids/align":
		task, down, err := s.launchDeviceTask("Align policy IDs", kindAlignPreview,
			launchSpec{}, r.Form["host"], r.FormValue("retry_unreachable") != "")
		if err != nil {
			s.ops.SetMessage("alignment not planned: " + err.Error())
			if wantsJSON(r) {
				sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			send(w, 200, s.render())
			return
		}
		if task == nil {
			s.respondWaiting(w, r, "Alignment", down)
			return
		}
		if wantsJSON(r) {
			sendJSON(w, http.StatusAccepted, task)
			return
		}
		http.Redirect(w, r, "/?task="+qesc(task.ID)+"#operations", http.StatusSeeOther)
	case "/policies/cleanup":
		task, err := s.ops.StartCleanupPlan(s.tasks, strings.TrimSpace(r.FormValue("host")))
		if err != nil {
			s.ops.SetMessage("cleanup not planned: " + err.Error())
			if wantsJSON(r) {
				sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			send(w, 200, s.render())
			return
		}
		if wantsJSON(r) {
			sendJSON(w, http.StatusAccepted, task)
			return
		}
		http.Redirect(w, r, "/?task="+qesc(task.ID)+"#operations", http.StatusSeeOther)
	case "/ops/apply":
		task, err := s.ops.StartApply(s.tasks, r.FormValue("plan"))
		if err != nil {
			s.ops.SetMessage(err.Error())
			if wantsJSON(r) {
				sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			send(w, 200, s.render())
			return
		}
		if wantsJSON(r) {
			sendJSON(w, http.StatusAccepted, task)
			return
		}
		http.Redirect(w, r, "/?task="+qesc(task.ID)+"#operations", http.StatusSeeOther)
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
		jid := atoi64(r.FormValue("id"))
		task, err := s.sched.StartRunNow(s.tasks, jid)
		if err != nil {
			if wantsJSON(r) {
				sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			http.Redirect(w, r, "/jobs?err="+qesc("run now: "+err.Error()), http.StatusSeeOther)
			return
		}
		if wantsJSON(r) {
			sendJSON(w, http.StatusAccepted, task)
			return
		}
		http.Redirect(w, r, "/jobs?job="+qesc(r.FormValue("id"))+"&task="+qesc(task.ID), http.StatusSeeOther)
	case "/jobs/upload":
		task, err := s.startUploadBackupDiff(strings.TrimSpace(r.FormValue("host")), atoi64(r.FormValue("backup")), r.FormValue("save") != "")
		if err != nil {
			s.ops.SetMessage("upload: " + err.Error())
			if wantsJSON(r) {
				sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			http.Redirect(w, r, "/#operations", http.StatusSeeOther)
			return
		}
		if wantsJSON(r) {
			sendJSON(w, http.StatusAccepted, task)
			return
		}
		http.Redirect(w, r, "/?task="+qesc(task.ID)+"#operations", http.StatusSeeOther)
	case "/configbackup":
		host := strings.TrimSpace(r.FormValue("host"))
		retURL := "/configcheck?host=" + qesc(host)
		task, err := s.sched.StartBackupHost(s.tasks, host, retURL)
		if err != nil {
			s.ops.SetMessage("backup " + host + ": " + err.Error())
			if wantsJSON(r) {
				sendJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			http.Redirect(w, r, retURL, http.StatusSeeOther)
			return
		}
		if wantsJSON(r) {
			sendJSON(w, http.StatusAccepted, task)
			return
		}
		http.Redirect(w, r, withTaskParam(retURL, task.ID), http.StatusSeeOther)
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
	case "/nsm/dns/refresh":
		s.handleNSMRefreshDNS(w, r)
	case "/nsm/devices/delete":
		s.handleNSMDeleteDevices(w, r)
	default:
		sendText(w, 404, "not found", "")
	}
}

// atoi64 parses a decimal int64, returning 0 on error.
func atoi64(s string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return n
}

// pollFlash is the notice after "Poll now"; polled is how many devices were asked.
func pollFlash(polled string) string {
	switch polled {
	case "":
		return ""
	case "0":
		return "<p><span class='badge warn'>This firewall is not connected to NSM right now, so it can't be polled.</span></p>"
	}
	return "<p><span class='badge ok'>Polled. A new point needs an earlier poll of the same interface; if the chart hasn't changed, reload in a few seconds.</span></p>"
}
