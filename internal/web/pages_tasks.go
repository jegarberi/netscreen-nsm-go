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

type taskBrief struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Label      string `json:"label"`
	Status     string `json:"status"`
	Total      int    `json:"total"`
	Done       int    `json:"done"`
	Succeeded  int    `json:"succeeded"`
	Failed     int    `json:"failed"`
	InProgress int    `json:"in_progress"`
	Queued     int    `json:"queued"`
	Percent    int    `json:"percent"`
	ReturnURL  string `json:"return_url,omitempty"`
	PlanID     string `json:"plan_id,omitempty"`
	Host       string `json:"host,omitempty"`
	CreatedAt  int64  `json:"created_at"`
	ElapsedSec int64  `json:"elapsed_sec"`
}

type taskStatusResponse struct {
	Task        *fw.Task    `json:"task,omitempty"`
	Tasks       []taskBrief `json:"tasks"`
	ActiveCount int         `json:"active_count"`
	OpsHTML     string      `json:"ops_html,omitempty"`
}

func toTaskBrief(t fw.Task) taskBrief {
	return taskBrief{
		ID:         t.ID,
		Kind:       t.Kind,
		Label:      t.Label,
		Status:     t.Status,
		Total:      t.Total,
		Done:       t.Done,
		Succeeded:  t.Succeeded,
		Failed:     t.Failed,
		InProgress: t.InProgress,
		Queued:     t.Queued,
		Percent:    t.Percent,
		ReturnURL:  t.ReturnURL,
		PlanID:     t.PlanID,
		Host:       t.Host,
		CreatedAt:  t.CreatedAt,
		ElapsedSec: t.ElapsedSec,
	}
}

func (s *Server) allTasks() []fw.Task {
	var out []fw.Task
	if s.tasks != nil {
		out = append(out, s.tasks.List()...)
	}
	if s.reg != nil {
		for _, lj := range s.reg.LoadJobs() {
			out = append(out, fw.LoadJobToTask(lj))
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt > out[j].CreatedAt
		}
		return out[i].ID > out[j].ID
	})
	return out
}

func (s *Server) activeTasks() []fw.Task {
	var out []fw.Task
	if s.tasks != nil {
		out = append(out, s.tasks.Active()...)
	}
	if s.reg != nil {
		for _, lj := range s.reg.ActiveLoadJobs() {
			out = append(out, fw.LoadJobToTask(lj))
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt > out[j].CreatedAt
		}
		return out[i].ID > out[j].ID
	})
	return out
}

func (s *Server) findTask(id string) (*fw.Task, bool) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, false
	}
	if s.tasks != nil {
		if t, ok := s.tasks.Get(id); ok {
			return t, true
		}
	}
	if s.reg != nil {
		if lj, ok := s.reg.LoadJob(id); ok {
			t := fw.LoadJobToTask(*lj)
			return &t, true
		}
	}
	return nil, false
}

func (s *Server) tasksForScope(kinds []string, host string) []fw.Task {
	kindSet := map[string]bool{}
	for _, k := range kinds {
		kindSet[k] = true
	}
	all := s.allTasks()
	var out []fw.Task
	for _, t := range all {
		if len(kindSet) > 0 && !kindSet[t.Kind] {
			continue
		}
		if host != "" && t.Host != host {
			continue
		}
		out = append(out, t)
	}
	return out
}

func taskURL(t fw.Task) string {
	if t.Kind == "load" {
		return "/?load_job=" + qesc(t.ID) + "#firewalls"
	}
	if t.ReturnURL != "" {
		return withTaskParam(t.ReturnURL, t.ID)
	}
	return "/tasks?id=" + qesc(t.ID)
}

func withTaskParam(rawURL, taskID string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "/tasks?id=" + qesc(taskID)
	}
	q := u.Query()
	q.Set("task", taskID)
	u.RawQuery = q.Encode()
	return u.String()
}

func taskKindLabel(kind string) string {
	switch kind {
	case "load":
		return "CSV import"
	case "ops_apply":
		return "Apply operation"
	case "ops_preview":
		return "Preview operation"
	case "script_preview":
		return "Script preview"
	case "align_preview":
		return "Align policy IDs"
	case "cleanup_preview":
		return "Duplicate cleanup"
	case "device_refresh":
		return "Device fetch"
	case "nsm_snapshot":
		return "NSM link snapshot"
	case "manage_refresh":
		return "Manage fetch"
	case "manage_push":
		return "Manage push"
	case "sched_run":
		return "Scheduled run"
	case "config_backup":
		return "Config backup"
	case "backup_upload":
		return "Restore diff"
	default:
		return kind
	}
}

func taskBadge(t fw.Task) (cls, label string) {
	switch t.Status {
	case fw.TaskRunning:
		return "pill running", "Running"
	case fw.TaskFailed:
		return "badge bad", "Failed"
	default:
		if t.Failed > 0 || len(t.Errors) > 0 {
			return "badge warn", "Completed with errors"
		}
		return "badge ok", "Completed"
	}
}

func taskBarClass(t fw.Task) string {
	switch t.Status {
	case fw.TaskRunning:
		return "prog-fill running"
	case fw.TaskFailed:
		return "prog-fill bad"
	default:
		if t.Failed > 0 || len(t.Errors) > 0 {
			return "prog-fill warn"
		}
		return "prog-fill ok"
	}
}

func taskItemBadge(status string) string {
	switch status {
	case fw.TaskItemOK:
		return "<span class='badge ok'>ok</span>"
	case fw.TaskItemError:
		return "<span class='badge bad'>error</span>"
	case fw.TaskItemRunning:
		return "<span class='pill running'>running</span>"
	default:
		return "<span class=pill>queued</span>"
	}
}

// handleTasksStatus serves unified JSON status for any background task (CSV
// imports, operations, scripts, aligns, refreshes, pushes, backups, scheduled
// runs).
func (s *Server) handleTasksStatus(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	id := strings.TrimSpace(q.Get("id"))
	brief := q.Get("brief") == "1"
	includeOps := q.Get("include") == "ops"

	all := s.allTasks()
	briefs := make([]taskBrief, 0, len(all))
	activeCount := 0
	for _, t := range all {
		if t.Status == fw.TaskRunning {
			activeCount++
		}
		briefs = append(briefs, toTaskBrief(t))
	}

	var selected *fw.Task
	if id != "" {
		t, ok := s.findTask(id)
		if !ok {
			sendJSON(w, http.StatusNotFound, map[string]string{"error": "task not found"})
			return
		}
		selected = t
	} else if !brief && len(all) > 0 {
		for i := range all {
			if all[i].Status == fw.TaskRunning {
				t := all[i]
				selected = &t
				break
			}
		}
		if selected == nil {
			t := all[0]
			selected = &t
		}
	}

	resp := taskStatusResponse{
		Task:        selected,
		Tasks:       briefs,
		ActiveCount: activeCount,
	}
	if includeOps {
		resp.OpsHTML = s.opsSection()
	}
	sendJSON(w, http.StatusOK, resp)
}

func renderTaskItemDetail(it fw.TaskItem) string {
	var parts []string
	if it.Error != "" {
		parts = append(parts, "<span style='color:var(--bad)'>"+esc(it.Error)+"</span>")
	} else if it.Detail != "" {
		parts = append(parts, esc(it.Detail))
	}
	if it.BackupID != "" {
		parts = append(parts, fmt.Sprintf("<a hx-boost=false href='/jobs/backup?id=%s'>download backup</a>", qesc(it.BackupID)))
	}
	cell := strings.Join(parts, " &middot; ")
	if it.Output != "" {
		out := it.Output
		if len(out) > 2000 {
			out = out[:2000] + "\n…"
		}
		cell += "<details style='margin-top:4px'><summary class=muted>output</summary><pre>" + esc(out) + "</pre></details>"
	}
	return cell
}

// inlineTaskSection renders a reusable live progress card for a task (or the
// most recent matching running/recent task in scope).
//
// opts:
//   - includeOps: refresh #ops-section-wrap in place when task finishes
//   - reloadOnOK: reload page automatically when a running task finishes OK
//   - recentMaxAge: if > 0 and no explicit selectedID and no running task, only
//     auto-show a finished task newer than recentMaxAge (keeps /manage and
//     /device uncluttered hours later while still preserving back-navigation)
func (s *Server) inlineTaskSection(selectedID string, kinds []string, host, chipBaseURL string, includeOps, reloadOnOK bool, recentMaxAge time.Duration) (htmlOut, jsOut string) {
	scoped := s.tasksForScope(kinds, host)
	if selectedID == "" && len(scoped) == 0 {
		return "", ""
	}

	var featured *fw.Task
	notFound := false
	if selectedID != "" {
		if t, ok := s.findTask(selectedID); ok {
			featured = t
		} else {
			notFound = true
		}
	}
	if featured == nil && len(scoped) > 0 {
		for i := range scoped {
			if scoped[i].Status == fw.TaskRunning {
				t := scoped[i]
				featured = &t
				break
			}
		}
		if featured == nil {
			newest := scoped[0]
			if recentMaxAge == 0 || time.Since(time.Unix(newest.CreatedAt, 0)) <= recentMaxAge {
				featured = &newest
			}
		}
	}

	if !notFound && featured == nil {
		return "", ""
	}

	var b strings.Builder
	b.WriteString("<section class=card id=task-card>")
	if notFound {
		b.WriteString("<p class=muted style='margin:0'>Task <code class=mono>" + esc(selectedID) + "</code> not found. <a href='/tasks'>All tasks</a></p>")
	}

	if featured != nil {
		t := *featured
		bCls, bLabel := taskBadge(t)

		var rows strings.Builder
		for _, it := range t.Items {
			rows.WriteString(fmt.Sprintf(
				"<tr><td class=mono>%s</td><td>%s</td><td>%s</td></tr>",
				esc(it.Target), taskItemBadge(it.Status), renderTaskItemDetail(it),
			))
		}
		if len(t.Items) == 0 {
			rows.WriteString("<tr><td colspan=3 class=muted>No target items.</td></tr>")
		}

		msgHTML := ""
		if t.Error != "" {
			msgHTML = "<p id=task-box-msg style='margin:6px 0 0;color:var(--bad);font-weight:600'>" + esc(t.Error) + "</p>"
		} else if t.Message != "" {
			msgHTML = "<p id=task-box-msg style='margin:6px 0 0'>" + esc(t.Message) + "</p>"
		} else {
			msgHTML = "<p id=task-box-msg class=hidden style='margin:6px 0 0'></p>"
		}

		openAttr := ""
		if t.Status == fw.TaskRunning || len(t.Items) <= 12 {
			openAttr = " open"
		}

		startedStr := time.Unix(t.CreatedAt, 0).Format("15:04:05")
		actions := "<a class=btn href='/tasks?id=" + qesc(t.ID) + "'>Task details</a>"
		if chipBaseURL == "/tasks" && t.ReturnURL != "" {
			actions = "<a class='btn primary' href='" + attrEsc(t.ReturnURL) + "'>Open page</a>"
		}

		b.WriteString(fmt.Sprintf(
			"<div id=task-box class=load-box style='margin:0' data-task-id='%s' data-task-status='%s'>"+
				"<div class='row load-head'>"+
				"<div><b id=task-box-label>%s</b> <a href='/tasks?id=%s' class=mono id=task-box-id>%s</a> "+
				"<span id=task-box-badge class='%s'>%s</span></div>"+
				"<div class='row' style='margin-left:auto'>"+
				"<span class='mono muted' id=task-box-counter>%d / %d (%d%%)</span> %s</div>"+
				"</div>"+
				"<div class=prog-track role=progressbar aria-valuemin=0 aria-valuemax=100 aria-valuenow=%d id=task-box-track>"+
				"<div id=task-box-bar class='%s' style='width:%d%%'></div>"+
				"</div>"+
				"<div class='row load-stats'>"+
				"<span><b style='color:var(--ok)' id=task-stat-ok>%d</b> ok</span>"+
				"<span><b style='color:var(--bad)' id=task-stat-err>%d</b> error(s)</span>"+
				"<span><b style='color:var(--accent)' id=task-stat-run>%d</b> running</span>"+
				"<span><b class=muted id=task-stat-q>%d</b> queued</span>"+
				"<span class=muted style='margin-left:auto'>%s &middot; started %s &middot; elapsed <span id=task-stat-elapsed>%s</span></span>"+
				"</div>%s"+
				"<details%s style='margin-top:6px'><summary>Progress details (<span id=task-items-summary>%d / %d</span>)</summary>"+
				"<div class=load-items-wrap>"+
				"<table><thead><tr><th>Target</th><th>Status</th><th>Detail / Output</th></tr></thead>"+
				"<tbody id=task-box-items>%s</tbody></table></div></details>"+
				"</div>",
			attrEsc(t.ID), attrEsc(t.Status),
			esc(t.Label), qesc(t.ID), esc(t.ID),
			bCls, esc(bLabel),
			t.Done, t.Total, t.Percent, actions,
			t.Percent,
			taskBarClass(t), t.Percent,
			t.Succeeded, t.Failed, t.InProgress, t.Queued,
			esc(taskKindLabel(t.Kind)), esc(startedStr), esc(fmtElapsed(t.ElapsedSec)),
			msgHTML,
			openAttr, t.Done, t.Total,
			rows.String(),
		))

		if len(scoped) > 1 {
			var chips strings.Builder
			for i, rt := range scoped {
				if i >= 6 {
					break
				}
				act := ""
				if rt.ID == t.ID {
					act = " active"
				}
				stTxt := fmt.Sprintf("%d/%d", rt.Done, rt.Total)
				if rt.Status == fw.TaskRunning {
					stTxt = fmt.Sprintf("running %d/%d", rt.Done, rt.Total)
				} else if rt.Status == fw.TaskFailed {
					stTxt = "failed"
				}
				href := withTaskParam(chipBaseURL, rt.ID)
				if chipBaseURL == "/tasks" {
					href = "/tasks?id=" + qesc(rt.ID)
				}
				chips.WriteString(fmt.Sprintf(
					"<a class='job-chip%s' href='%s'><span class=mono>%s</span> <span class=muted>(%s)</span></a>",
					act, attrEsc(href), esc(rt.ID), esc(stTxt),
				))
			}
			b.WriteString("<div class='row load-recent' style='margin:8px 0 0'><span class=muted>Recent tasks:</span>" + chips.String() + "</div>")
		}

		if t.Status == fw.TaskRunning {
			jsOut = fmt.Sprintf(taskBoxPollerJS, t.ID, includeOps, reloadOnOK)
		}
	}

	b.WriteString("</section>")
	return b.String(), jsOut
}

// backgroundTasksSummaryCard renders a live-updating summary table of all
// background tasks (for /jobs and /tasks).
func (s *Server) backgroundTasksSummaryCard(title string, limit int, hideIfEmpty bool) string {
	tasks := s.allTasks()
	if hideIfEmpty && len(tasks) == 0 {
		return ""
	}
	var rows strings.Builder
	for i, t := range tasks {
		if i >= limit {
			break
		}
		bCls, bLabel := taskBadge(t)
		openHref := taskURL(t)
		rows.WriteString(fmt.Sprintf(
			"<tr><td class=mono><a href='/tasks?id=%s'>%s</a></td>"+
				"<td>%s</td>"+
				"<td>%s</td>"+
				"<td><span class='%s'>%s</span></td>"+
				"<td style='min-width:140px'><div class=prog-track style='margin:2px 0'><div class='%s' style='width:%d%%'></div></div>"+
				"<span class='mono muted'>%d / %d (%d%%)</span></td>"+
				"<td><span style='color:var(--ok)'>%d ok</span> &middot; <span style='color:var(--bad)'>%d err</span></td>"+
				"<td style='white-space:nowrap'>%s</td>"+
				"<td style='white-space:nowrap'><a class=btn href='/tasks?id=%s'>Inspect</a> <a class=btn href='%s'>Open</a>%s</td></tr>",
			qesc(t.ID), esc(t.ID),
			esc(taskKindLabel(t.Kind)),
			esc(t.Label),
			bCls, esc(bLabel),
			taskBarClass(t), t.Percent,
			t.Done, t.Total, t.Percent,
			t.Succeeded, t.Failed,
			esc(time.Unix(t.CreatedAt, 0).Format("2006-01-02 15:04:05")),
			qesc(t.ID), attrEsc(openHref), cancelButton(t),
		))
	}
	if len(tasks) == 0 {
		rows.WriteString("<tr><td colspan=8 class=muted>No background tasks yet. Bulk firewall imports, operations, scripts, policy alignment, config refreshes, pushes, and scheduled runs all appear here.</td></tr>")
	}
	return "<section class=card><header><h2>" + esc(title) + "</h2>" +
		"<span class=muted>" + itoa(len(tasks)) + " task(s)</span></header><div class=body>" +
		"<table><thead><tr><th>Job ID</th><th>Type</th><th>Description</th><th>Status</th><th>Progress</th><th>Results</th><th>Started</th><th></th></tr></thead>" +
		"<tbody id=tasks-summary-tbody>" + rows.String() + "</tbody></table></div></section>"
}

// tasksPage renders the dedicated /tasks background-job monitor page.
func (s *Server) tasksPage(selectedID string) string {
	var body strings.Builder
	var script string
	if selectedID != "" {
		body.WriteString("<p class=muted style='margin:0'><a href='/tasks'>← all background tasks</a></p>")
		card, js := s.inlineTaskSection(selectedID, nil, "", "/tasks", false, false, 0)
		body.WriteString(card)
		script = js
	}
	body.WriteString(s.waitingCard())
	if selectedID != "" {
		if t, ok := s.findTask(selectedID); ok {
			body.WriteString(cancelBanner(*t))
		}
	}
	body.WriteString(s.backgroundTasksSummaryCard("Background tasks", 50, false))
	active := len(s.activeTasks())
	meta := itoa(len(s.allTasks())) + " tasks"
	if active > 0 {
		meta = itoa(active) + " running &middot; " + meta
	}
	return s.shell("Tasks", body.String(), "tasks", script, meta)
}

// topbarTaskIndicator returns the live topbar pill and lightweight poller for
// ANY running background task (CSV loads + all other async tasks).
func (s *Server) topbarTaskIndicator(activePage string) (pillHTML, script string) {
	active := s.activeTasks()
	if len(active) == 0 {
		return "", ""
	}
	t := active[0]
	extra := ""
	if len(active) > 1 {
		extra = fmt.Sprintf(" (+%d)", len(active)-1)
	}
	href := taskURL(t)
	label := fmt.Sprintf("%s %d/%d (%s)%s", shortTaskPrefix(t), t.Done, t.Total, t.ID, extra)
	pillHTML = fmt.Sprintf(
		"<a id=topbar-load-job class='pill running topbar-job' href='%s' "+
			"data-job-id='%s' title='Background task running — click to view progress'>%s</a>",
		attrEsc(href), attrEsc(t.ID), esc(label),
	)
	return pillHTML, topbarTaskPollerJS
}

func shortTaskPrefix(t fw.Task) string {
	switch t.Kind {
	case "load":
		return "Loading"
	case "ops_apply":
		return "Applying"
	case "ops_preview":
		return "Previewing"
	case "script_preview":
		return "Script"
	case "align_preview":
		return "Aligning"
	case "cleanup_preview":
		return "Cleanup"
	case "device_refresh", "manage_refresh":
		return "Fetching"
	case "manage_push":
		return "Pushing"
	case "sched_run":
		return "Job"
	case "config_backup":
		return "Backup"
	case "backup_upload":
		return "Restore diff"
	default:
		return "Running"
	}
}

const topbarTaskPollerJS = `
(function(){
  var el = document.getElementById('topbar-load-job');
  var sumTb = document.getElementById('tasks-summary-tbody');
  var impTb = document.getElementById('jobs-import-tbody');
  if (!el && !sumTb && !impTb) return;
  var trackedId = el ? (el.getAttribute('data-job-id') || '') : '';
  var busy = false;

  function escH(s){
    return String(s == null ? '' : s)
      .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
      .replace(/"/g,'&quot;').replace(/'/g,'&#39;');
  }
  function kindLbl(k){
    var m = {load:'CSV import',ops_apply:'Apply operation',ops_preview:'Preview operation',
      script_preview:'Script preview',align_preview:'Align policy IDs',cleanup_preview:'Duplicate cleanup',
      device_refresh:'Device fetch',manage_refresh:'Manage fetch',manage_push:'Manage push',
      sched_run:'Scheduled run',config_backup:'Config backup',backup_upload:'Restore diff'};
    return m[k] || k;
  }
  function shortLbl(k){
    var m = {load:'Loading',ops_apply:'Applying',ops_preview:'Previewing',script_preview:'Script',
      align_preview:'Aligning',cleanup_preview:'Cleanup',device_refresh:'Fetching',
      manage_refresh:'Fetching',manage_push:'Pushing',sched_run:'Job',
      config_backup:'Backup',backup_upload:'Restore diff'};
    return m[k] || 'Running';
  }
  function openURL(t){
    if (t.kind === 'load') return '/?load_job=' + encodeURIComponent(t.id) + '#firewalls';
    if (t.return_url) {
      try {
        var u = new URL(t.return_url, location.origin);
        u.searchParams.set('task', t.id);
        return u.pathname + u.search + u.hash;
      } catch(e) {}
    }
    return '/tasks?id=' + encodeURIComponent(t.id);
  }
  function updateSummary(tasks){
    if (!sumTb || !Array.isArray(tasks)) return;
    var rows = [];
    for (var i = 0; i < Math.min(50, tasks.length); i++) {
      var t = tasks[i];
      var bCls = 'badge ok', bLbl = 'Completed', barCls = 'prog-fill ok';
      if (t.status === 'running') { bCls = 'pill running'; bLbl = 'Running'; barCls = 'prog-fill running'; }
      else if (t.status === 'failed') { bCls = 'badge bad'; bLbl = 'Failed'; barCls = 'prog-fill bad'; }
      else if ((t.failed || 0) > 0) { bCls = 'badge warn'; bLbl = 'Completed with errors'; barCls = 'prog-fill warn'; }
      var dt = t.created_at ? new Date(t.created_at * 1000).toLocaleString() : '';
      var insp = '/tasks?id=' + encodeURIComponent(t.id);
      var open = openURL(t);
      rows.push('<tr><td class=mono><a href="' + insp + '">' + escH(t.id) + '</a></td>' +
        '<td>' + escH(kindLbl(t.kind)) + '</td>' +
        '<td>' + escH(t.label) + '</td>' +
        '<td><span class="' + bCls + '">' + bLbl + '</span></td>' +
        '<td style="min-width:140px"><div class=prog-track style="margin:2px 0"><div class="' + barCls + '" style="width:' + t.percent + '%"></div></div>' +
        '<span class="mono muted">' + t.done + ' / ' + t.total + ' (' + t.percent + '%)</span></td>' +
        '<td><span style="color:var(--ok)">' + t.succeeded + ' ok</span> &middot; <span style="color:var(--bad)">' + t.failed + ' err</span></td>' +
        '<td style="white-space:nowrap">' + escH(dt) + '</td>' +
        '<td style="white-space:nowrap"><a class=btn href="' + insp + '">Inspect</a> <a class=btn href="' + open + '">Open</a></td></tr>');
    }
    if (rows.length > 0) page.html(sumTb, rows.join(''));
  }
  function updateImports(tasks){
    if (!impTb || !Array.isArray(tasks)) return;
    var loads = tasks.filter(function(t){ return t.kind === 'load'; });
    var rows = [];
    for (var i = 0; i < Math.min(20, loads.length); i++) {
      var t = loads[i];
      var bCls = 'badge ok', bLbl = 'Completed', barCls = 'prog-fill ok';
      if (t.status === 'running') { bCls = 'pill running'; bLbl = 'Running'; barCls = 'prog-fill running'; }
      else if (t.status === 'failed') { bCls = 'badge bad'; bLbl = 'Failed'; barCls = 'prog-fill bad'; }
      else if ((t.failed || 0) > 0) { bCls = 'badge warn'; bLbl = 'Completed with errors'; barCls = 'prog-fill warn'; }
      var url = '/?load_job=' + encodeURIComponent(t.id) + '#firewalls';
      var dt = t.created_at ? new Date(t.created_at * 1000).toLocaleString() : '';
      rows.push('<tr><td class=mono><a href="' + url + '">' + escH(t.id) + '</a></td>' +
        '<td><span class="' + bCls + '">' + bLbl + '</span></td>' +
        '<td style="min-width:140px"><div class=prog-track style="margin:2px 0"><div class="' + barCls + '" style="width:' + t.percent + '%"></div></div>' +
        '<span class="mono muted">' + t.done + ' / ' + t.total + ' (' + t.percent + '%)</span></td>' +
        '<td><span style="color:var(--ok)">' + t.succeeded + ' ok</span> &middot; <span style="color:var(--bad)">' + t.failed + ' err</span></td>' +
        '<td>' + escH(dt) + '</td>' +
        '<td><a class=btn href="' + url + '">View progress</a></td></tr>');
    }
    if (rows.length > 0) page.html(impTb, rows.join(''));
  }

  var timer = page.every(function(){
    if (busy) return;
    busy = true;
    fetch('/tasks/status?brief=1', {cache:'no-store', signal: page.signal()})
      .then(function(r){ return r.ok ? r.json() : null; })
      .then(function(d){
        if (!d || !d.tasks) return;
        updateSummary(d.tasks);
        updateImports(d.tasks);
        var running = d.tasks.filter(function(t){ return t.status === 'running'; });
        if (el) {
          if (running.length > 0) {
            var t0 = running[0];
            trackedId = t0.id;
            el.href = openURL(t0);
            el.className = 'pill running topbar-job';
            var extra = running.length > 1 ? ' (+' + (running.length - 1) + ')' : '';
            el.textContent = shortLbl(t0.kind) + ' ' + t0.done + '/' + t0.total + ' (' + t0.id + ')' + extra;
          } else {
            var match = d.tasks.find(function(t){ return t.id === trackedId; }) || d.tasks[0];
            if (match) {
              el.href = openURL(match);
              el.className = (match.status === 'failed' ? 'pill topbar-job' : 'pill on topbar-job');
              el.textContent = (match.status === 'failed' ? 'Failed ' : 'Done ') + match.done + '/' + match.total + ' (' + match.id + ')';
            }
          }
        }
        if (d.active_count === 0) clearInterval(timer);
      })
      .catch(function(){})
      .finally(function(){ busy = false; });
  }, 1500);
})();`

const taskBoxPollerJS = `
(function(){
  var box = document.getElementById('task-box');
  if (!box) return;
  var taskId = %q;
  var includeOps = %t;
  var reloadOnOK = %t;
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
    if (st === 'ok') return '<span class="badge ok">ok</span>';
    if (st === 'error') return '<span class="badge bad">error</span>';
    if (st === 'running') return '<span class="pill running">running</span>';
    return '<span class="pill">queued</span>';
  }
  function taskBadgeInfo(t){
    if (t.status === 'running') return ['pill running', 'Running'];
    if (t.status === 'failed') return ['badge bad', 'Failed'];
    if ((t.failed || 0) > 0 || (t.errors && t.errors.length > 0)) return ['badge warn', 'Completed with errors'];
    return ['badge ok', 'Completed'];
  }
  function barClass(t){
    if (t.status === 'running') return 'prog-fill running';
    if (t.status === 'failed') return 'prog-fill bad';
    if ((t.failed || 0) > 0 || (t.errors && t.errors.length > 0)) return 'prog-fill warn';
    return 'prog-fill ok';
  }
  function isTyping(){
    var ae = document.activeElement;
    if (!ae) return false;
    var tag = (ae.tagName || '').toUpperCase();
    return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';
  }

  var url = '/tasks/status?id=' + encodeURIComponent(taskId) + (includeOps ? '&include=ops' : '');
  var timer = page.every(function(){
    if (busy) return;
    busy = true;
    fetch(url, {cache:'no-store', signal: page.signal()})
      .then(function(r){ return r.ok ? r.json() : null; })
      .then(function(d){
        if (!d || !d.task) return;
        var t = d.task;
        box.setAttribute('data-task-status', t.status);
        var bi = taskBadgeInfo(t);
        var badgeEl = document.getElementById('task-box-badge');
        if (badgeEl) { badgeEl.className = bi[0]; badgeEl.textContent = bi[1]; }
        var cntEl = document.getElementById('task-box-counter');
        if (cntEl) cntEl.textContent = t.done + ' / ' + t.total + ' (' + t.percent + '%%)';
        var trackEl = document.getElementById('task-box-track');
        if (trackEl) trackEl.setAttribute('aria-valuenow', String(t.percent));
        var barEl = document.getElementById('task-box-bar');
        if (barEl) { barEl.className = barClass(t); barEl.style.width = t.percent + '%%'; }
        var okEl = document.getElementById('task-stat-ok'); if (okEl) okEl.textContent = String(t.succeeded);
        var errEl = document.getElementById('task-stat-err'); if (errEl) errEl.textContent = String(t.failed);
        var runEl = document.getElementById('task-stat-run'); if (runEl) runEl.textContent = String(t.in_progress);
        var qEl = document.getElementById('task-stat-q'); if (qEl) qEl.textContent = String(t.queued);
        var elapEl = document.getElementById('task-stat-elapsed'); if (elapEl) elapEl.textContent = fmtElapsed(t.elapsed_sec);
        var sumEl = document.getElementById('task-items-summary'); if (sumEl) sumEl.textContent = t.done + ' / ' + t.total;

        var msgEl = document.getElementById('task-box-msg');
        if (msgEl) {
          if (t.error) {
            msgEl.className = '';
            msgEl.style.color = 'var(--bad)';
            msgEl.style.fontWeight = '600';
            msgEl.textContent = t.error;
          } else if (t.message) {
            msgEl.className = '';
            msgEl.style.color = '';
            msgEl.style.fontWeight = '';
            msgEl.textContent = t.message;
          }
        }

        var tbody = document.getElementById('task-box-items');
        if (tbody && Array.isArray(t.items)) {
          var rows = [];
          for (var i = 0; i < t.items.length; i++) {
            var it = t.items[i];
            var parts = [];
            if (it.error) parts.push('<span style="color:var(--bad)">' + escH(it.error) + '</span>');
            else if (it.detail) parts.push(escH(it.detail));
            if (it.backup_id) parts.push('<a hx-boost="false" href="/jobs/backup?id=' + encodeURIComponent(it.backup_id) + '">download backup</a>');
            var cell = parts.join(' &middot; ');
            if (it.output) {
              cell += '<details style="margin-top:4px"><summary class=muted>output</summary><pre>' + escH(it.output) + '</pre></details>';
            }
            rows.push('<tr><td class=mono>' + escH(it.target) + '</td><td>' + itemBadge(it.status) + '</td><td>' + cell + '</td></tr>');
          }
          page.html(tbody, rows.join(''));
        }

        if (includeOps && typeof d.ops_html === 'string') {
          var opsWrap = document.getElementById('ops-section-wrap');
          if (opsWrap) page.html(opsWrap, d.ops_html);
        }

        if (t.status !== 'running') {
          clearInterval(timer);
          if (reloadOnOK && t.status === 'completed' && !isTyping()) {
            page.refresh();
          }
        }
      })
      .catch(function(){})
      .finally(function(){ busy = false; });
  }, 1000);
})();`

// cancelButton returns a Cancel form for a running task, or "" when it cannot be cancelled.
func cancelButton(t fw.Task) string {
	if t.Status != fw.TaskRunning {
		return ""
	}
	return fmt.Sprintf(" <form method=post action=/tasks/cancel style='display:inline;margin:0'>"+
		"<input type=hidden name=id value='%s'><button class='btn danger' type=submit title='Queued hosts will not run; hosts already running finish.'>Cancel</button></form>",
		attrEsc(t.ID))
}

// cancelBanner explains how cancellation works for a task selected on the Tasks page.
func cancelBanner(t fw.Task) string {
	if t.Status != fw.TaskRunning {
		return ""
	}
	return "<section class=card><div class=body><p class=muted style='margin:0'>" +
		cancelButton(t) + " Cancelling stops queued hosts from starting. Hosts already running finish, " +
		"so an apply that is in progress can be partly applied.</p></div></section>"
}
