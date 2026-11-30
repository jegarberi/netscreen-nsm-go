package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"juniper/internal/fw"
)

func sendJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

type loadJobBrief struct {
	ID              string `json:"id"`
	Status          string `json:"status"`
	Total           int    `json:"total"`
	Done            int    `json:"done"`
	Succeeded       int    `json:"succeeded"`
	Failed          int    `json:"failed"`
	InProgress      int    `json:"in_progress"`
	Queued          int    `json:"queued"`
	Percent         int    `json:"percent"`
	LineErrorsCount int    `json:"line_errors_count"`
	CreatedAt       int64  `json:"created_at"`
	ElapsedSec      int64  `json:"elapsed_sec"`
}

type firewallTableRow struct {
	Host      string `json:"host"`
	User      string `json:"user"`
	Status    string `json:"status"`
	Detail    string `json:"detail"`
	Reachable string `json:"reachable"`
}

type deviceTableRow struct {
	Host       string `json:"host"`
	User       string `json:"user"`
	Product    string `json:"product"`
	Version    string `json:"version"`
	Status     string `json:"status"`
	LastSeen   string `json:"last_seen"`
	LastBackup string `json:"last_backup"`
}

type loadStatusResponse struct {
	Job         *fw.LoadJob        `json:"job,omitempty"`
	Jobs        []loadJobBrief     `json:"jobs"`
	ActiveCount int                `json:"active_count"`
	LoadedCount int                `json:"loaded_count"`
	Firewalls   []firewallTableRow `json:"firewalls,omitempty"`
	Devices     []deviceTableRow   `json:"devices,omitempty"`
}

func toJobBrief(j fw.LoadJob) loadJobBrief {
	return loadJobBrief{
		ID:              j.ID,
		Status:          j.Status,
		Total:           j.Total,
		Done:            j.Done,
		Succeeded:       j.Succeeded,
		Failed:          j.Failed,
		InProgress:      j.InProgress,
		Queued:          j.Queued,
		Percent:         j.Percent,
		LineErrorsCount: len(j.LineErrors),
		CreatedAt:       j.CreatedAt,
		ElapsedSec:      j.ElapsedSec,
	}
}

// handleFirewallsLoad parses the submitted CSV, creates a tracked background
// LoadJob with a unique ID, and returns immediately so navigating away never
// cancels the import.
func (s *Server) handleFirewallsLoad(w http.ResponseWriter, r *http.Request) {
	csvText := r.FormValue("csv")
	wantsJSON := strings.Contains(r.Header.Get("Accept"), "application/json")
	rows, errs := fw.ParseCSV(csvText)
	if len(rows) == 0 && len(errs) == 0 {
		s.reg.SetMessage("no firewalls in CSV", nil)
		if wantsJSON {
			sendJSON(w, http.StatusBadRequest, map[string]string{"error": "no firewalls in CSV"})
			return
		}
		http.Redirect(w, r, "/#firewalls", http.StatusSeeOther)
		return
	}
	var onLoad func(host, user, password, product, version, status, errMsg string)
	if s.db != nil {
		onLoad = s.db.UpsertDevice
	}
	job := s.reg.StartLoad(csvText, onLoad)
	if wantsJSON {
		sendJSON(w, http.StatusAccepted, job)
		return
	}
	http.Redirect(w, r, "/?load_job="+qesc(job.ID)+"#firewalls", http.StatusSeeOther)
}

// handleFirewallsLoadStatus serves live JSON status for background firewall
// load jobs. Query params:
//   - id: specific job ID (returns 404 if not found)
//   - brief=1: compact payload for cross-page topbar polling
//   - include=tables: also include current loaded firewalls and DB devices rows
func (s *Server) handleFirewallsLoadStatus(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	id := strings.TrimSpace(q.Get("id"))
	brief := q.Get("brief") == "1"
	includeTables := q.Get("include") == "tables"

	allJobs := s.reg.LoadJobs()
	briefs := make([]loadJobBrief, 0, len(allJobs))
	activeCount := 0
	for _, j := range allJobs {
		if j.Status == fw.LoadJobRunning {
			activeCount++
		}
		briefs = append(briefs, toJobBrief(j))
	}

	var selected *fw.LoadJob
	if id != "" {
		j, ok := s.reg.LoadJob(id)
		if !ok {
			sendJSON(w, http.StatusNotFound, map[string]string{"error": "job not found"})
			return
		}
		selected = j
	} else if !brief && len(allJobs) > 0 {
		selected = pickFeaturedJob(allJobs)
	}

	resp := loadStatusResponse{
		Job:         selected,
		Jobs:        briefs,
		ActiveCount: activeCount,
		LoadedCount: len(s.reg.Hosts()),
	}

	if includeTables {
		fws := make([]firewallTableRow, 0, resp.LoadedCount)
		s.reg.Each(func(host string, e *fw.Entry) {
			detail := e.Error
			if detail == "" {
				detail = strings.TrimSpace(e.Product + " " + e.Version)
			}
			reach := "not checked"
			if s.mon != nil {
				reach = s.mon.Label(host)
			}
			fws = append(fws, firewallTableRow{
				Host:      host,
				User:      e.User,
				Status:    e.Status,
				Detail:    detail,
				Reachable: reach,
			})
		})
		resp.Firewalls = fws

		if s.db != nil {
			devs := s.db.Devices(false)
			drows := make([]deviceTableRow, 0, len(devs))
			for _, d := range devs {
				backup := ""
				if t := s.db.LatestBackupTime(d.Host); t > 0 {
					backup = whenTime(t)
				}
				drows = append(drows, deviceTableRow{
					Host:       d.Host,
					User:       d.User,
					Product:    d.Product,
					Version:    d.Version,
					Status:     d.Status,
					LastSeen:   whenTime(d.LastSeen),
					LastBackup: backup,
				})
			}
			resp.Devices = drows
		}
	}

	sendJSON(w, http.StatusOK, resp)
}

func pickFeaturedJob(all []fw.LoadJob) *fw.LoadJob {
	if len(all) == 0 {
		return nil
	}
	for i := range all {
		if all[i].Status == fw.LoadJobRunning {
			j := all[i]
			return &j
		}
	}
	j := all[0]
	return &j
}

func loadJobBadge(j fw.LoadJob) (cls, label string) {
	switch j.Status {
	case fw.LoadJobRunning:
		return "pill running", "Running"
	case fw.LoadJobFailed:
		return "badge bad", "Failed"
	default:
		if j.Failed > 0 || len(j.LineErrors) > 0 {
			return "badge warn", "Completed with errors"
		}
		return "badge ok", "Completed"
	}
}

func loadItemBadge(status string) string {
	switch status {
	case fw.LoadItemConnected:
		return "<span class='badge ok'>connected</span>"
	case fw.LoadItemError:
		return "<span class='badge bad'>error</span>"
	case fw.LoadItemChecking:
		return "<span class='pill running'>checking</span>"
	default:
		return "<span class=pill>queued</span>"
	}
}

func fmtElapsed(sec int64) string {
	if sec < 60 {
		return fmt.Sprintf("%ds", sec)
	}
	m := sec / 60
	s := sec % 60
	return fmt.Sprintf("%dm %02ds", m, s)
}

func loadBarClass(j fw.LoadJob) string {
	switch j.Status {
	case fw.LoadJobRunning:
		return "prog-fill running"
	case fw.LoadJobFailed:
		return "prog-fill bad"
	default:
		if j.Failed > 0 || len(j.LineErrors) > 0 {
			return "prog-fill warn"
		}
		return "prog-fill ok"
	}
}

// loadProgressHTML renders the featured background load job progress box and
// recent jobs switcher inside the Firewalls card. Returns "" when there are no
// jobs and no requested job ID.
func (s *Server) loadProgressHTML(selectedID string) string {
	allJobs := s.reg.LoadJobs()
	if selectedID == "" && len(allJobs) == 0 {
		return ""
	}

	var featured *fw.LoadJob
	notFound := false
	if selectedID != "" {
		if j, ok := s.reg.LoadJob(selectedID); ok {
			featured = j
		} else {
			notFound = true
			featured = pickFeaturedJob(allJobs)
		}
	} else {
		featured = pickFeaturedJob(allJobs)
	}

	var out strings.Builder
	if notFound {
		out.WriteString("<p class=muted style='margin:8px 0'>Load job <code class=mono>" + esc(selectedID) + "</code> not found.</p>")
	}

	if featured != nil {
		j := *featured
		bCls, bLabel := loadJobBadge(j)

		var lineErrsHTML strings.Builder
		if len(j.LineErrors) > 0 {
			lineErrsHTML.WriteString("<ul id=load-job-line-errs class=errs>")
			for i, e := range j.LineErrors {
				if i >= 10 {
					lineErrsHTML.WriteString(fmt.Sprintf("<li>…and %d more CSV error(s)</li>", len(j.LineErrors)-10))
					break
				}
				lineErrsHTML.WriteString("<li>" + esc(e) + "</li>")
			}
			lineErrsHTML.WriteString("</ul>")
		} else {
			lineErrsHTML.WriteString("<ul id=load-job-line-errs class='errs hidden'></ul>")
		}

		var itemRows strings.Builder
		for _, it := range j.Items {
			detail := it.Error
			if detail == "" {
				detail = strings.TrimSpace(it.Product + " " + it.Version)
			}
			itemRows.WriteString(fmt.Sprintf(
				"<tr><td class=mono>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>",
				esc(it.Host), esc(it.User), loadItemBadge(it.Status), esc(detail),
			))
		}
		if len(j.Items) == 0 {
			itemRows.WriteString("<tr><td colspan=4 class=muted>No valid firewall rows in this job.</td></tr>")
		}

		openAttr := ""
		if j.Status == fw.LoadJobRunning || len(j.Items) <= 15 {
			openAttr = " open"
		}

		startedStr := time.Unix(j.CreatedAt, 0).Format("15:04:05")

		out.WriteString(fmt.Sprintf(
			"<div id=load-job-box class=load-box data-job-id='%s' data-job-status='%s'>"+
				"<div class='row load-head'>"+
				"<div><b>Import job</b> <a href='/?load_job=%s#firewalls' class=mono id=load-job-id>%s</a> "+
				"<span id=load-job-badge class='%s'>%s</span></div>"+
				"<div class='mono muted' id=load-job-counter style='margin-left:auto'>%d / %d (%d%%)</div>"+
				"</div>"+
				"<div class=prog-track role=progressbar aria-valuemin=0 aria-valuemax=100 aria-valuenow=%d id=load-job-track>"+
				"<div id=load-job-bar class='%s' style='width:%d%%'></div>"+
				"</div>"+
				"<div class='row load-stats' id=load-job-stats>"+
				"<span><b style='color:var(--ok)' id=load-stat-ok>%d</b> connected</span>"+
				"<span><b style='color:var(--bad)' id=load-stat-err>%d</b> error(s)</span>"+
				"<span><b style='color:var(--accent)' id=load-stat-run>%d</b> checking</span>"+
				"<span><b class=muted id=load-stat-q>%d</b> queued</span>"+
				"<span class=muted style='margin-left:auto'>started %s &middot; elapsed <span id=load-stat-elapsed>%s</span></span>"+
				"</div>"+
				"%s"+
				"<details%s style='margin-top:6px'><summary>Per-firewall progress (<span id=load-items-summary>%d / %d</span>)</summary>"+
				"<div class=load-items-wrap>"+
				"<table><thead><tr><th>Address</th><th>User</th><th>Status</th><th>Detail</th></tr></thead>"+
				"<tbody id=load-job-items>%s</tbody></table></div></details>"+
				"</div>",
			attrEsc(j.ID), attrEsc(j.Status),
			qesc(j.ID), esc(j.ID),
			bCls, esc(bLabel),
			j.Done, j.Total, j.Percent,
			j.Percent,
			loadBarClass(j), j.Percent,
			j.Succeeded, j.Failed, j.InProgress, j.Queued,
			esc(startedStr), esc(fmtElapsed(j.ElapsedSec)),
			lineErrsHTML.String(),
			openAttr, j.Done, j.Total,
			itemRows.String(),
		))
	}

	// Recent jobs switcher when multiple jobs exist (or kept as container for live updates).
	if len(allJobs) > 1 {
		var chips strings.Builder
		for i, j := range allJobs {
			if i >= 8 {
				break
			}
			activeCls := ""
			if featured != nil && j.ID == featured.ID {
				activeCls = " active"
			}
			stateTxt := fmt.Sprintf("%d/%d", j.Done, j.Total)
			if j.Status == fw.LoadJobRunning {
				stateTxt = fmt.Sprintf("running %d/%d", j.Done, j.Total)
			} else if j.Status == fw.LoadJobFailed {
				stateTxt = "failed"
			} else if j.Failed > 0 {
				stateTxt = fmt.Sprintf("%d ok, %d err", j.Succeeded, j.Failed)
			}
			chips.WriteString(fmt.Sprintf(
				"<a class='job-chip%s' href='/?load_job=%s#firewalls'><span class=mono>%s</span> <span class=muted>(%s)</span></a>",
				activeCls, qesc(j.ID), esc(j.ID), esc(stateTxt),
			))
		}
		out.WriteString("<div id=load-jobs-recent class='row load-recent'><span class=muted>Recent import jobs:</span>" + chips.String() + "</div>")
	}

	return out.String()
}

// loadJobsSummaryCard renders a summary of background firewall load jobs for
// the /jobs page when any exist, linking back to each job's live progress view.
func (s *Server) loadJobsSummaryCard() string {
	jobs := s.reg.LoadJobs()
	if len(jobs) == 0 {
		return ""
	}
	var rows strings.Builder
	for i, j := range jobs {
		if i >= 20 {
			break
		}
		bCls, bLabel := loadJobBadge(j)
		rows.WriteString(fmt.Sprintf(
			"<tr><td class=mono><a href='/?load_job=%s#firewalls'>%s</a></td>"+
				"<td><span class='%s'>%s</span></td>"+
				"<td style='min-width:140px'><div class=prog-track style='margin:2px 0'><div class='%s' style='width:%d%%'></div></div>"+
				"<span class='mono muted'>%d / %d (%d%%)</span></td>"+
				"<td><span style='color:var(--ok)'>%d ok</span> &middot; <span style='color:var(--bad)'>%d err</span></td>"+
				"<td>%s</td>"+
				"<td><a class=btn href='/?load_job=%s#firewalls'>View progress</a></td></tr>",
			qesc(j.ID), esc(j.ID),
			bCls, esc(bLabel),
			loadBarClass(j), j.Percent,
			j.Done, j.Total, j.Percent,
			j.Succeeded, j.Failed,
			esc(time.Unix(j.CreatedAt, 0).Format("2006-01-02 15:04:05")),
			qesc(j.ID),
		))
	}
	return "<section class=card><header><h2>Firewall import jobs (background)</h2>" +
		"<span class=muted>" + itoa(len(jobs)) + " job(s)</span></header><div class=body>" +
		"<table><thead><tr><th>Job ID</th><th>Status</th><th>Progress</th><th>Results</th><th>Started</th><th></th></tr></thead>" +
		"<tbody id=jobs-import-tbody>" + rows.String() + "</tbody></table></div></section>"
}

// topbarLoadIndicator returns a clickable status pill for the topbar and an
// optional lightweight polling script when any firewall load job is running.
func (s *Server) topbarLoadIndicator(activePage string) (pillHTML, script string) {
	active := s.reg.ActiveLoadJobs()
	if len(active) == 0 {
		return "", ""
	}
	j := active[0]
	extra := ""
	if len(active) > 1 {
		extra = fmt.Sprintf(" (+%d)", len(active)-1)
	}
	pillHTML = fmt.Sprintf(
		"<a id=topbar-load-job class='pill running topbar-job' href='/?load_job=%s#firewalls' "+
			"data-job-id='%s' title='Firewall import running in background — click to view progress'>"+
			"Loading %d/%d (%s)%s</a>",
		qesc(j.ID), attrEsc(j.ID), j.Done, j.Total, esc(j.ID), esc(extra),
	)
	if activePage != "firewalls" {
		script = topbarLoadPollerJS
	}
	return pillHTML, script
}

// loadJobScript returns the client-side live progress poller for the Firewalls
// page whenever at least one background load job is running.
func (s *Server) loadJobScript(selectedID string) string {
	if len(s.reg.ActiveLoadJobs()) == 0 {
		return ""
	}
	return fmt.Sprintf(firewallsLoadPollerJS, selectedID)
}

const topbarLoadPollerJS = `
(function(){
  var el = document.getElementById('topbar-load-job');
  if (!el) return;
  var trackedId = el.getAttribute('data-job-id') || '';
  var busy = false;
  function escH(s){
    return String(s == null ? '' : s)
      .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
      .replace(/"/g,'&quot;').replace(/'/g,'&#39;');
  }
  function updateJobsTable(jobs){
    var tb = document.getElementById('jobs-import-tbody');
    if (!tb || !Array.isArray(jobs)) return;
    var rows = [];
    for (var i = 0; i < Math.min(20, jobs.length); i++) {
      var j = jobs[i];
      var bCls = 'badge ok', bLbl = 'Completed', barCls = 'prog-fill ok';
      if (j.status === 'running') { bCls = 'pill running'; bLbl = 'Running'; barCls = 'prog-fill running'; }
      else if (j.status === 'failed') { bCls = 'badge bad'; bLbl = 'Failed'; barCls = 'prog-fill bad'; }
      else if ((j.failed || 0) > 0 || (j.line_errors_count || 0) > 0) { bCls = 'badge warn'; bLbl = 'Completed with errors'; barCls = 'prog-fill warn'; }
      var url = '/?load_job=' + encodeURIComponent(j.id) + '#firewalls';
      var dt = j.created_at ? new Date(j.created_at * 1000).toLocaleString() : '';
      rows.push('<tr><td class=mono><a href="' + url + '">' + escH(j.id) + '</a></td>' +
        '<td><span class="' + bCls + '">' + bLbl + '</span></td>' +
        '<td style="min-width:140px"><div class=prog-track style="margin:2px 0"><div class="' + barCls + '" style="width:' + j.percent + '%"></div></div>' +
        '<span class="mono muted">' + j.done + ' / ' + j.total + ' (' + j.percent + '%)</span></td>' +
        '<td><span style="color:var(--ok)">' + j.succeeded + ' ok</span> &middot; <span style="color:var(--bad)">' + j.failed + ' err</span></td>' +
        '<td>' + escH(dt) + '</td>' +
        '<td><a class=btn href="' + url + '">View progress</a></td></tr>');
    }
    tb.innerHTML = rows.join('');
  }
  var timer = setInterval(function(){
    if (busy) return;
    busy = true;
    fetch('/firewalls/load/status?brief=1', {cache:'no-store'})
      .then(function(r){ return r.ok ? r.json() : null; })
      .then(function(d){
        if (!d || !d.jobs) return;
        updateJobsTable(d.jobs);
        var running = d.jobs.filter(function(j){ return j.status === 'running'; });
        if (running.length > 0) {
          var j = running[0];
          trackedId = j.id;
          el.href = '/?load_job=' + encodeURIComponent(j.id) + '#firewalls';
          el.className = 'pill running topbar-job';
          var extra = running.length > 1 ? ' (+' + (running.length - 1) + ')' : '';
          el.textContent = 'Loading ' + j.done + '/' + j.total + ' (' + j.id + ')' + extra;
        } else {
          var match = d.jobs.find(function(j){ return j.id === trackedId; }) || d.jobs[0];
          if (match) {
            el.href = '/?load_job=' + encodeURIComponent(match.id) + '#firewalls';
            el.className = 'pill on topbar-job';
            el.textContent = 'Loaded ' + match.done + '/' + match.total + ' (' + match.id + ')';
          }
          clearInterval(timer);
        }
      })
      .catch(function(){})
      .finally(function(){ busy = false; });
  }, 2000);
})();`

const firewallsLoadPollerJS = `
(function(){
  var box = document.getElementById('load-job-box');
  if (!box) return;
  var jobId = %q || box.getAttribute('data-job-id') || '';
  var busy = false;

  function escH(s){
    return String(s == null ? '' : s)
      .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
      .replace(/"/g,'&quot;').replace(/'/g,'&#39;');
  }
  function fmtElapsed(sec){
    sec = Math.max(0, Number(sec) || 0);
    if (sec < 60) return sec + 's';
    var m = Math.floor(sec / 60), s = sec %% 60;
    return m + 'm ' + (s < 10 ? '0' : '') + s + 's';
  }
  function itemBadge(st){
    if (st === 'connected') return '<span class="badge ok">connected</span>';
    if (st === 'error') return '<span class="badge bad">error</span>';
    if (st === 'checking') return '<span class="pill running">checking</span>';
    return '<span class="pill">queued</span>';
  }
  function jobBadgeInfo(j){
    if (j.status === 'running') return ['pill running', 'Running'];
    if (j.status === 'failed') return ['badge bad', 'Failed'];
    if ((j.failed || 0) > 0 || (j.line_errors && j.line_errors.length > 0)) return ['badge warn', 'Completed with errors'];
    return ['badge ok', 'Completed'];
  }
  function barClass(j){
    if (j.status === 'running') return 'prog-fill running';
    if (j.status === 'failed') return 'prog-fill bad';
    if ((j.failed || 0) > 0 || (j.line_errors && j.line_errors.length > 0)) return 'prog-fill warn';
    return 'prog-fill ok';
  }

  function applyUpdate(d){
    if (!d) return;
    var j = d.job;
    if (j) {
      box.setAttribute('data-job-id', j.id);
      box.setAttribute('data-job-status', j.status);
      var idEl = document.getElementById('load-job-id');
      if (idEl) { idEl.textContent = j.id; idEl.href = '/?load_job=' + encodeURIComponent(j.id) + '#firewalls'; }
      var bi = jobBadgeInfo(j);
      var badgeEl = document.getElementById('load-job-badge');
      if (badgeEl) { badgeEl.className = bi[0]; badgeEl.textContent = bi[1]; }
      var cntEl = document.getElementById('load-job-counter');
      if (cntEl) cntEl.textContent = j.done + ' / ' + j.total + ' (' + j.percent + '%%)';
      var trackEl = document.getElementById('load-job-track');
      if (trackEl) trackEl.setAttribute('aria-valuenow', String(j.percent));
      var barEl = document.getElementById('load-job-bar');
      if (barEl) { barEl.className = barClass(j); barEl.style.width = j.percent + '%%'; }
      var okEl = document.getElementById('load-stat-ok'); if (okEl) okEl.textContent = String(j.succeeded);
      var errEl = document.getElementById('load-stat-err'); if (errEl) errEl.textContent = String(j.failed);
      var runEl = document.getElementById('load-stat-run'); if (runEl) runEl.textContent = String(j.in_progress);
      var qEl = document.getElementById('load-stat-q'); if (qEl) qEl.textContent = String(j.queued);
      var elapEl = document.getElementById('load-stat-elapsed'); if (elapEl) elapEl.textContent = fmtElapsed(j.elapsed_sec);
      var sumEl = document.getElementById('load-items-summary'); if (sumEl) sumEl.textContent = j.done + ' / ' + j.total;

      var tbody = document.getElementById('load-job-items');
      if (tbody && Array.isArray(j.items)) {
        if (j.items.length === 0) {
          tbody.innerHTML = '<tr><td colspan=4 class=muted>No valid firewall rows in this job.</td></tr>';
        } else {
          var rows = [];
          for (var i = 0; i < j.items.length; i++) {
            var it = j.items[i];
            var det = it.error || ((it.product || '') + (it.version ? ' ' + it.version : '')).trim();
            rows.push('<tr><td class=mono>' + escH(it.host) + '</td><td>' + escH(it.user) + '</td><td>' + itemBadge(it.status) + '</td><td>' + escH(det) + '</td></tr>');
          }
          tbody.innerHTML = rows.join('');
        }
      }
    }

    // Update recent jobs chips
    var recentEl = document.getElementById('load-jobs-recent');
    if (recentEl && Array.isArray(d.jobs) && d.jobs.length > 1) {
      var curId = j ? j.id : jobId;
      var html = '<span class=muted>Recent import jobs:</span>';
      for (var k = 0; k < Math.min(8, d.jobs.length); k++) {
        var rj = d.jobs[k];
        var cls = 'job-chip' + (rj.id === curId ? ' active' : '');
        var st = rj.done + '/' + rj.total;
        if (rj.status === 'running') st = 'running ' + rj.done + '/' + rj.total;
        else if (rj.status === 'failed') st = 'failed';
        else if (rj.failed > 0) st = rj.succeeded + ' ok, ' + rj.failed + ' err';
        html += '<a class="' + cls + '" href="/?load_job=' + encodeURIComponent(rj.id) + '#firewalls"><span class=mono>' + escH(rj.id) + '</span> <span class=muted>(' + escH(st) + ')</span></a>';
      }
      recentEl.innerHTML = html;
    }

    // Update loaded firewalls table live
    var fwTbody = document.getElementById('firewalls-tbody');
    if (fwTbody && Array.isArray(d.firewalls)) {
      if (d.firewalls.length === 0) {
        fwTbody.innerHTML = '<tr><td colspan=6 class=muted>No firewalls loaded.</td></tr>';
      } else {
        var frows = [];
        for (var f = 0; f < d.firewalls.length; f++) {
          var fw = d.firewalls[f];
          frows.push('<tr><td>' + escH(fw.host) + '</td><td>' + escH(fw.user) + '</td><td>' + escH(fw.status) + '</td><td>' + escH(fw.detail) + '</td><td>' + escH(fw.reachable) + '</td>' +
            '<td><form method=post action=/firewalls/remove style="margin:0"><input type=hidden name=host value="' + escH(fw.host) + '"><button class=btn type=submit>Remove</button></form></td></tr>');
        }
        fwTbody.innerHTML = frows.join('');
      }
    }

    // Update DB devices table live
    var devWrap = document.getElementById('devices-db-wrap');
    if (devWrap && Array.isArray(d.devices)) {
      if (d.devices.length === 0) {
        devWrap.innerHTML = '<p class=muted>No devices recorded yet.</p>';
      } else {
        var drows = [];
        for (var m = 0; m < d.devices.length; m++) {
          var dv = d.devices[m];
          var bkp = dv.last_backup ? escH(dv.last_backup) : '<span class=muted>none</span>';
          bkp += ' &middot; <a href="/configcheck?host=' + encodeURIComponent(dv.host) + '">check vs running</a>';
          drows.push('<tr><td>' + escH(dv.host) + '</td><td>' + escH(dv.user) + '</td><td>' + escH((dv.product || '') + ' ' + (dv.version || '')) + '</td><td>' + escH(dv.status) + '</td><td>' + escH(dv.last_seen) + '</td><td>' + bkp + '</td></tr>');
        }
        devWrap.innerHTML = '<table><thead><tr><th>Device</th><th>User</th><th>Product</th><th>Last status</th><th>Last seen</th><th>Last backup</th></tr></thead><tbody>' + drows.join('') + '</tbody></table>';
      }
    }

    // Update topbar loaded count & running pill
    var metaCnt = document.getElementById('loaded-count-meta');
    if (metaCnt && typeof d.loaded_count === 'number') {
      metaCnt.textContent = d.loaded_count + ' firewalls loaded';
    }
    var topPill = document.getElementById('topbar-load-job');
    if (topPill && Array.isArray(d.jobs)) {
      var active = d.jobs.filter(function(x){ return x.status === 'running'; });
      if (active.length > 0) {
        var a0 = active[0];
        topPill.href = '/?load_job=' + encodeURIComponent(a0.id) + '#firewalls';
        topPill.className = 'pill running topbar-job';
        var ex = active.length > 1 ? ' (+' + (active.length - 1) + ')' : '';
        topPill.textContent = 'Loading ' + a0.done + '/' + a0.total + ' (' + a0.id + ')' + ex;
      } else if (j) {
        topPill.href = '/?load_job=' + encodeURIComponent(j.id) + '#firewalls';
        topPill.className = 'pill on topbar-job';
        topPill.textContent = 'Loaded ' + j.done + '/' + j.total + ' (' + j.id + ')';
      }
    }
  }

  var url = '/firewalls/load/status?include=tables' + (jobId ? '&id=' + encodeURIComponent(jobId) : '');
  var timer = setInterval(function(){
    if (busy) return;
    busy = true;
    fetch(url, {cache:'no-store'})
      .then(function(r){ return r.ok ? r.json() : null; })
      .then(function(d){
        if (!d) return;
        applyUpdate(d);
        if (d.active_count === 0) {
          clearInterval(timer);
        }
      })
      .catch(function(){})
      .finally(function(){ busy = false; });
  }, 1000);
})();`
