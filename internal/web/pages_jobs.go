package web

import (
	"fmt"
	"strings"
	"time"

	"juniper/internal/fw"
)

// intervals are the schedule presets offered when creating a job.
var intervals = []struct {
	Min   int
	Label string
}{
	{60, "Hourly"},
	{360, "Every 6 hours"},
	{720, "Every 12 hours"},
	{1440, "Daily"},
	{10080, "Weekly"},
}

func intervalLabel(min int) string {
	for _, iv := range intervals {
		if iv.Min == min {
			return iv.Label
		}
	}
	if min%1440 == 0 {
		return fmt.Sprintf("every %d days", min/1440)
	}
	if min%60 == 0 {
		return fmt.Sprintf("every %d hours", min/60)
	}
	return fmt.Sprintf("every %d min", min)
}

// fmtTime renders a stored float-seconds timestamp, or "—" for zero.
func fmtTime(f float64) string {
	if f <= 0 {
		return "—"
	}
	return time.Unix(int64(f), 0).Format("2006-01-02 15:04")
}

// jobsPage dispatches to the three nested views: the job list, a job's devices,
// or a device's backups. errMsg, when set, shows a validation banner on the list.
func (s *Server) jobsPage(jobID int64, host, errMsg, taskID string) string {
	if host != "" {
		return s.backupsView(host, jobID)
	}
	if jobID != 0 {
		return s.jobDevicesView(jobID, taskID)
	}
	return s.jobsListView(errMsg, taskID)
}

// jobsListView: the create-job form and one row per scheduled job.
func (s *Server) jobsListView(errMsg, taskID string) string {
	var opts strings.Builder
	for _, iv := range intervals {
		sel := ""
		if iv.Min == 1440 {
			sel = " selected"
		}
		opts.WriteString(fmt.Sprintf("<option value=%d%s>%s</option>", iv.Min, sel, esc(iv.Label)))
	}
	cb := s.checkboxes("jobform")
	if len(s.reg.Hosts()) == 0 {
		cb = "<p class=muted>Load firewalls first (Firewalls tab).</p>"
	}
	create := "<section class=card><header><h2>New scheduled job</h2></header><div class=body>" +
		"<p class=muted><b>Backup</b> stores the running config on a schedule. " +
		"<b>Check</b> compares the running config to the device's saved (flash) config and to the last backup, " +
		"and records whether they match.</p>" +
		"<form id=jobform method=post action=/jobs/create>" +
		"<div class=row style='gap:8px;flex-wrap:wrap'>" +
		"<input name=name placeholder='job name (nightly-backup)' aria-label='job name' required>" +
		"<label>Type <select name=kind>" +
		"<option value=backup>Backup (store config)</option>" +
		"<option value=check>Check (running vs saved + last backup)</option></select></label>" +
		"<label>Schedule <select name=interval>" + opts.String() + "</select></label></div>" +
		"<div class=row style='margin-top:10px'>" + cb + "</div>" +
		"<div class=row style='margin-top:10px'><button class='btn primary' type=submit>Create job</button></div>" +
		"</form></div></section>"

	var rows strings.Builder
	jobs := s.db.Jobs()
	for _, j := range jobs {
		state := "<form method=post action=/jobs/toggle style='margin:0;display:inline'>" +
			"<input type=hidden name=id value='" + itoa64(j.ID) + "'>"
		if j.Enabled {
			state += "<input type=hidden name=enabled value='0'><button class=btn type=submit>enabled ✓</button>"
		} else {
			state += "<input type=hidden name=enabled value='1'><button class=btn type=submit>disabled</button>"
		}
		state += "</form>"
		kind := "backup"
		if j.Kind == "check" {
			kind = "check"
		}
		rows.WriteString(fmt.Sprintf("<tr><td><a href='/jobs?job=%d'>%s</a></td><td>%s</td><td>%s</td><td>%d</td>"+
			"<td>%s</td><td>%s</td><td>%s</td>"+
			"<td><form method=post action=/jobs/run style='margin:0;display:inline'><input type=hidden name=id value='%d'>"+
			"<button class=btn type=submit>Run now</button></form> "+
			"<form method=post action=/jobs/delete style='margin:0;display:inline' hx-confirm='Delete this job?'>"+
			"<input type=hidden name=id value='%d'><button class=btn type=submit>Delete</button></form></td></tr>",
			j.ID, esc(j.Name), esc(kind), esc(intervalLabel(j.IntervalMin)), len(j.Hosts),
			esc(fmtTime(j.LastRun)), esc(fmtTime(j.NextRun)), state, j.ID, j.ID))
	}
	if len(jobs) == 0 {
		rows.WriteString("<tr><td colspan=8 class=muted>No jobs yet.</td></tr>")
	}
	list := "<section class=card><header><h2>Scheduled jobs</h2></header><div class=body>" +
		"<table><thead><tr><th>Job</th><th>Type</th><th>Schedule</th><th>Devices</th><th>Last run</th><th>Next run</th>" +
		"<th>State</th><th></th></tr></thead><tbody>" + rows.String() + "</tbody></table></div></section>"
	banner := ""
	if errMsg != "" {
		banner = "<section class=card><p style='color:#b00'>" + esc(errMsg) + "</p></section>"
	}
	taskCard, taskJS := s.inlineTaskSection(taskID, []string{"sched_run"}, "", "/jobs", false, true, 2*time.Minute)
	extraTasks := ""
	if s.tasks != nil && len(s.tasks.List()) > 0 {
		extraTasks = s.backgroundTasksSummaryCard("Recent background tasks", 15, true)
	}
	return s.shell("Scheduled", banner+taskCard+s.loadJobsSummaryCard()+extraTasks+create+list, "jobs", taskJS, itoa(len(jobs))+" jobs")
}

// jobDevicesView: one row per device in a job, each linking to its backups.
func (s *Server) jobDevicesView(jobID int64, taskID string) string {
	j := s.db.Job(jobID)
	if j == nil {
		return s.shell("Scheduled", "<section class=card><div class=body><p>Job not found. <a href='/jobs'>Back</a></p></div></section>", "jobs", "", "")
	}
	var rows strings.Builder
	var header string
	if j.Kind == "check" {
		header = "<th>Device</th><th>Last check</th><th>Result</th><th></th>"
		for _, h := range j.Hosts {
			when, result := "—", "<span class=muted>not run yet</span>"
			if c := s.latestCheck(h); c != nil {
				when = fmtTime(c.Time)
				if c.OK {
					result = "<span style='color:#15803d'>in sync</span> &middot; " + esc(c.Output)
				} else if c.Error != "" {
					result = "<span style='color:#b00'>error</span> &middot; " + esc(c.Error)
				} else {
					result = "<span style='color:#b00'>drift</span> &middot; " + esc(c.Output)
				}
			}
			rows.WriteString(fmt.Sprintf("<tr><td>%s</td><td>%s</td><td>%s</td>"+
				"<td><a class=btn href='/history?host=%s'>History</a></td></tr>", esc(h), esc(when), result, qesc(h)))
		}
	} else {
		header = "<th>Device</th><th>Last backup</th><th>Backups</th><th></th>"
		for _, h := range j.Hosts {
			rows.WriteString(fmt.Sprintf("<tr><td><a href='/jobs?job=%d&host=%s'>%s</a></td><td>%s</td><td>%d</td>"+
				"<td><a class=btn href='/jobs?job=%d&host=%s'>Backups</a></td></tr>",
				j.ID, qesc(h), esc(h), esc(fmtTime(s.db.LatestBackupTime(h))), s.db.BackupCount(h), j.ID, qesc(h)))
		}
	}
	if len(j.Hosts) == 0 {
		rows.WriteString("<tr><td colspan=4 class=muted>No devices in this job.</td></tr>")
	}
	jobBase := fmt.Sprintf("/jobs?job=%d", j.ID)
	taskCard, taskJS := s.inlineTaskSection(taskID, []string{"sched_run"}, "", jobBase, false, true, 2*time.Minute)
	body := taskCard + "<section class=card><header><h2>" + esc(j.Name) + " <span class=muted>(" + esc(j.Kind) + ")</span></h2></header><div class=body>" +
		"<p class=muted><a href='/jobs'>← all jobs</a> &middot; " + esc(intervalLabel(j.IntervalMin)) +
		" &middot; last run " + esc(fmtTime(j.LastRun)) + " &middot; next " + esc(fmtTime(j.NextRun)) + "</p>" +
		"<table><thead><tr>" + header + "</tr></thead>" +
		"<tbody>" + rows.String() + "</tbody></table></div></section>"
	return s.shell("Scheduled", body, "jobs", taskJS, "")
}

// backupsView: one row per stored backup of a device, with download, diff and
// upload (send the diff) actions.
func (s *Server) backupsView(host string, jobID int64) string {
	back := "/jobs"
	if jobID != 0 {
		back = fmt.Sprintf("/jobs?job=%d", jobID)
	}
	var rows strings.Builder
	backups := s.db.BackupsFor(host, 200)
	for _, b := range backups {
		rows.WriteString(fmt.Sprintf("<tr><td>%s</td><td>%d bytes</td>"+
			"<td><a class=btn hx-boost=false href='/jobs/backup?id=%d'>Download</a> "+
			"<a class=btn href='/jobs/diff?host=%s&backup=%d'>Diff vs running</a> "+
			"<form method=post action=/jobs/upload style='margin:0;display:inline'>"+
			"<input type=hidden name=host value='%s'><input type=hidden name=backup value='%d'>"+
			"<button class=btn type=submit>Upload (send diff)</button></form></td></tr>",
			esc(fmtTime(b.TakenAt)), b.Size, b.ID, qesc(host), b.ID, esc(host), b.ID))
	}
	if len(backups) == 0 {
		rows.WriteString("<tr><td colspan=3 class=muted>No backups for this device yet. Run the job, or use Backup configuration in Operations.</td></tr>")
	}
	body := "<section class=card><header><h2>" + esc(host) + " backups</h2></header><div class=body>" +
		"<p class=muted><a href='" + back + "'>← back</a> &middot; newest first</p>" +
		"<table><thead><tr><th>Taken</th><th>Size</th><th>Actions</th></tr></thead>" +
		"<tbody>" + rows.String() + "</tbody></table></div></section>"
	return s.shell("Scheduled", body, "jobs", "", "")
}

// diffPage fetches the device's running config, compares it to a stored backup
// and lists the differing lines.
func (s *Server) diffPage(host string, backupID int64) string {
	bhost, backupCfg, takenAt, ok := s.db.BackupConfig(backupID)
	if !ok || bhost != host {
		return s.shell("Scheduled", "<section class=card><div class=body><p>Backup not found. <a href='/jobs?host=" + qesc(host)+"'>Back</a></p></div></section>", "jobs", "", "")
	}
	running, err := s.sched.RunningConfig(host)
	if err != nil {
		return s.shell("Scheduled", "<section class=card><div class=body><p>Could not read running config from "+esc(host)+
			": "+esc(err.Error())+"</p><p><a href='/jobs?host=" + qesc(host)+"'>Back</a></p></div></section>", "jobs", "", "")
	}
	d := fw.DiffConfigs(running, backupCfg)
	var body strings.Builder
	body.WriteString("<section class=card><header><h2>" + esc(host) + " &middot; diff vs backup " + esc(fmtTime(takenAt)) +
		"</h2></header><div class=body><p class=muted><a href='/jobs?host=" + qesc(host) + "'>← backups</a></p>")
	if !d.Differs() {
		body.WriteString("<p><b>No differences.</b> The running config matches this backup.</p></div></section>")
		return s.shell("Scheduled", body.String(), "jobs", "", "")
	}
	body.WriteString(fmt.Sprintf("<p><b>%d line(s) differ:</b> %d in the backup only, %d in the running config only.</p>",
		len(d.BackupOnly)+len(d.RunningOnly), len(d.BackupOnly), len(d.RunningOnly)))
	if len(d.BackupOnly) > 0 {
		body.WriteString("<h3 style='margin:10px 0 4px'>In the backup, not running — sent on upload (" + itoa(len(d.BackupOnly)) + ")</h3>" +
			"<pre>" + esc(strings.Join(d.BackupOnly, "\n")) + "</pre>" +
			"<form method=post action=/jobs/upload><input type=hidden name=host value='" + esc(host) + "'>" +
			"<input type=hidden name=backup value='" + itoa64(backupID) + "'>" +
			"<label style='margin-right:10px'><input type=checkbox name=save value=1> save config after restore</label>" +
			"<button class='btn primary' type=submit>Upload diff — preview these " + itoa(len(d.BackupOnly)) + " command(s)</button></form>")
	}
	if len(d.RunningOnly) > 0 {
		body.WriteString("<h3 style='margin:14px 0 4px'>In the running config, not in the backup — NOT removed (" + itoa(len(d.RunningOnly)) + ")</h3>" +
			"<p class=muted>These exist on the device now but not in the backup. Uploading does not remove them (auto-unset is unsafe); remove any by hand if needed.</p>" +
			"<pre>" + esc(strings.Join(d.RunningOnly, "\n")) + "</pre>")
	}
	body.WriteString("</div></section>")
	return s.shell("Scheduled", body.String(), "jobs", "", "")
}

// startUploadBackupDiff validates the backup and host synchronously, then
// fetches the running config over SSH in the background, computes the diff,
// and stages the restore plan in s.ops.
func (s *Server) startUploadBackupDiff(host string, backupID int64, save bool) (*fw.Task, error) {
	bhost, backupCfg, _, ok := s.db.BackupConfig(backupID)
	if !ok || bhost != host {
		return nil, fmt.Errorf("backup not found for %s", host)
	}
	if s.reg.Get(host) == nil {
		return nil, fmt.Errorf("not loaded: %s", host)
	}
	label := fmt.Sprintf("Diff & stage restore for %s (backup #%d)", host, backupID)
	h := s.tasks.Create("backup_upload", "upload", label, "/#operations", host, []string{host})
	s.ops.SetMessage(fmt.Sprintf("Comparing %s running config to backup #%d (job %s)…", host, backupID, h.ID()))

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				msg := fmt.Sprintf("upload diff panic: %v", rec)
				s.ops.SetMessage("upload: " + msg)
				h.SetItemError(0, msg, "")
				h.Complete(fw.TaskFailed, "", msg, "")
			}
		}()
		h.SetItemRunning(0)
		running, err := s.sched.RunningConfig(host)
		if err != nil {
			s.ops.SetMessage("upload: " + err.Error())
			h.SetItemError(0, err.Error(), "")
			h.Complete(fw.TaskFailed, "", err.Error(), "")
			return
		}
		d := fw.DiffConfigs(running, backupCfg)
		if len(d.BackupOnly) == 0 {
			msg := fmt.Sprintf("%s already matches backup #%d — nothing to send.", host, backupID)
			s.ops.SetMessage(msg)
			h.SetItemOK(0, "already in sync", "", "")
			h.Complete(fw.TaskCompleted, msg, "", "")
			return
		}
		planLabel := fmt.Sprintf("restore %s from backup #%d (%d diff line(s))", host, backupID, len(d.BackupOnly))
		pid, merr := s.ops.MakePlanItems(planLabel, []fw.PlanItem{{Host: host, Commands: d.BackupOnly}}, save)
		if merr != nil {
			s.ops.SetMessage("upload: " + merr.Error())
			h.SetItemError(0, merr.Error(), "")
			h.Complete(fw.TaskFailed, "", merr.Error(), "")
			return
		}
		h.SetItemOK(0, fmt.Sprintf("%d diff line(s) staged", len(d.BackupOnly)), "", "")
		h.Complete(fw.TaskCompleted, planLabel, "", pid)
	}()

	snap := h.Snapshot()
	return &snap, nil
}

func itoa64(n int64) string { return fmt.Sprintf("%d", n) }

// latestCheck returns a host's most recent "check" history row, or nil.
func (s *Server) latestCheck(host string) *fw.History {
	for _, h := range s.db.Histories(host, 50) {
		if h.Action == "check" {
			row := h
			return &row
		}
	}
	return nil
}

// backupNowForm is the "back up now" button (fetch the current config and store a
// fresh backup) for a device.
func backupNowForm(host, label string) string {
	return "<form method=post action=/configbackup style='display:inline;margin:0'>" +
		"<input type=hidden name=host value='" + esc(host) + "'>" +
		"<button class='btn primary' type=submit>" + esc(label) + "</button></form>"
}

// configCheckPage compares a device's running config to its most recent backup
// and, when they differ, offers the diff and a fresh backup. Reached from the
// Firewalls devices table ("check vs running").
func (s *Server) configCheckPage(host, taskID string) string {
	title := esc(host) + " — running config vs last backup"
	baseURL := "/configcheck"
	if host != "" {
		baseURL = "/configcheck?host=" + qesc(host)
	}
	taskCard, taskJS := s.inlineTaskSection(taskID, []string{"config_backup"}, host, baseURL, false, true, 2*time.Minute)
	head := func(inner string) string {
		return s.shell("config check", taskCard+"<section class=card><header><h2>"+title+
			"</h2></header><div class=body><p class=muted><a href='/#firewalls'>← firewalls</a></p>"+
			inner+"</div></section>", "firewalls", taskJS, "")
	}
	if host == "" {
		return head("<p>Choose a device from the Firewalls tab.</p>")
	}
	latest := s.db.BackupsFor(host, 1)
	if len(latest) == 0 {
		return head("<p>No backup stored for this device yet.</p>" + backupNowForm(host, "Back up now"))
	}
	bid := latest[0].ID
	_, backupCfg, takenAt, _ := s.db.BackupConfig(bid)
	running, err := s.sched.RunningConfig(host)
	if err != nil {
		return head("<p>Could not read the running config: " + esc(err.Error()) +
			"</p><p class=muted>The device must be loaded (Firewalls tab) and reachable over SSH.</p>")
	}
	d := fw.DiffConfigs(running, backupCfg)
	if !d.Differs() {
		return head("<p><b style='color:#15803d'>✓ Matches.</b> The running config is identical to the last backup (" +
			esc(fmtTime(takenAt)) + ").</p>")
	}
	inner := fmt.Sprintf("<p><b style='color:#b00'>✗ Differs</b> from the last backup (%s): "+
		"%d line(s) — %d in the backup only, %d in the running config only.</p>"+
		"<p><a class=btn href='/jobs/diff?host=%s&backup=%d'>See diff</a> "+
		"<a class=btn hx-boost=false href='/jobs/backup?id=%d'>Download stored backup</a> %s</p>",
		esc(fmtTime(takenAt)), len(d.BackupOnly)+len(d.RunningOnly), len(d.BackupOnly), len(d.RunningOnly),
		qesc(host), bid, bid, backupNowForm(host, "Download backup again (new backup)"))
	return head(inner)
}
