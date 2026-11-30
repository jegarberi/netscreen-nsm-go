package fw

import (
	"fmt"
	"strconv"
	"sync"
	"time"

	"juniper/internal/screenos"
)

// Scheduler runs the database's scheduled backup/check jobs.
type Scheduler struct {
	reg *Registry
	db  *DB
	log func(string, ...any)

	mu       sync.Mutex
	tm       *TaskManager
	inflight map[int64]bool // job IDs currently running, to prevent overlap
	stop     chan struct{}
	stopOnce sync.Once

	// Optional test hooks (nil uses real SSH operations).
	backupHostHook    func(host string, jobID *int64) (int64, error)
	runningConfigHook func(host string) (string, error)
	runHostHook       func(j Job, host string) (ok bool, detail, errMsg, backupID string)
}

// SetTaskManager attaches a TaskManager so due scheduled jobs are also tracked
// with live progress.
func (s *Scheduler) SetTaskManager(tm *TaskManager) {
	s.mu.Lock()
	s.tm = tm
	s.mu.Unlock()
}

// SetBackupHostHook overrides BackupHost for tests.
func (s *Scheduler) SetBackupHostHook(fn func(host string, jobID *int64) (int64, error)) {
	s.mu.Lock()
	s.backupHostHook = fn
	s.mu.Unlock()
}

// SetRunningConfigHook overrides RunningConfig for tests.
func (s *Scheduler) SetRunningConfigHook(fn func(host string) (string, error)) {
	s.mu.Lock()
	s.runningConfigHook = fn
	s.mu.Unlock()
}

// SetRunHostHook overrides per-host execution in scheduled jobs for tests.
func (s *Scheduler) SetRunHostHook(fn func(j Job, host string) (ok bool, detail, errMsg, backupID string)) {
	s.mu.Lock()
	s.runHostHook = fn
	s.mu.Unlock()
}

// NewScheduler binds a scheduler to the registry and database.
func NewScheduler(reg *Registry, db *DB, log func(string, ...any)) *Scheduler {
	if log == nil {
		log = func(string, ...any) {}
	}
	return &Scheduler{reg: reg, db: db, log: log, inflight: map[int64]bool{}, stop: make(chan struct{})}
}

// Start runs the scheduler loop, checking for due jobs every 30 s until Stop.
func (s *Scheduler) Start() {
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-s.stop:
				return
			case <-t.C:
				s.tick()
			}
		}
	}()
}

// Stop ends the scheduler loop. In-flight runs finish on their own.
func (s *Scheduler) Stop() { s.stopOnce.Do(func() { close(s.stop) }) }

func (s *Scheduler) tick() {
	defer func() {
		if r := recover(); r != nil {
			s.log("[sched] tick panic: %v", r)
		}
	}()
	for _, j := range s.db.DueJobs() {
		s.runJob(j)
	}
}

// tryAcquire marks a job in-flight; it returns false if already running.
func (s *Scheduler) tryAcquire(id int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inflight[id] {
		return false
	}
	s.inflight[id] = true
	return true
}

func (s *Scheduler) release(id int64) {
	s.mu.Lock()
	delete(s.inflight, id)
	s.mu.Unlock()
}

// RunNow runs a job in the background so a multi-device job does not block the
// HTTP request. The in-flight guard stops it racing the 30 s ticker.
func (s *Scheduler) RunNow(id int64) error {
	j := s.db.Job(id)
	if j == nil {
		return verr("job %d not found", id)
	}
	go s.runJob(*j)
	return nil
}

// StartRunNow validates the scheduled job, acquires the in-flight lock, creates
// a tracked background Task with per-host progress, and runs the job across its
// devices concurrently in the background.
func (s *Scheduler) StartRunNow(tm *TaskManager, id int64) (*Task, error) {
	j := s.db.Job(id)
	if j == nil {
		return nil, verr("job %d not found", id)
	}
	if !s.tryAcquire(j.ID) {
		return nil, verr("job %q is already running", j.Name)
	}
	kindLabel := "backup"
	if j.Kind == "check" {
		kindLabel = "check"
	}
	label := fmt.Sprintf("Scheduled %s: %s (%d)", kindLabel, j.Name, len(j.Hosts))
	retURL := fmt.Sprintf("/jobs?job=%d", j.ID)
	h := tm.Create("sched_run", "sched", label, retURL, "", j.Hosts)

	go s.runJobWithHandle(*j, tm, h)

	snap := h.Snapshot()
	return &snap, nil
}

// StartBackupHost validates that host is loaded and runs BackupHost in the
// background as a tracked Task.
func (s *Scheduler) StartBackupHost(tm *TaskManager, host, returnURL string) (*Task, error) {
	if host == "" || s.reg.Get(host) == nil {
		return nil, verr("not loaded: %s", host)
	}
	h := tm.Create("config_backup", "backup", "Backup config: "+host, returnURL, host, []string{host})

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				msg := fmt.Sprintf("backup panic: %v", rec)
				h.SetItemError(0, msg, "")
				h.Complete(TaskFailed, "", msg, "")
			}
		}()
		h.SetItemRunning(0)
		bid, err := s.BackupHost(host, nil)
		if err != nil {
			h.SetItemError(0, err.Error(), "")
			h.Complete(TaskFailed, "", err.Error(), "")
			return
		}
		bidStr := strconv.FormatInt(bid, 10)
		h.SetItemOK(0, "backup #"+bidStr, "", bidStr)
		h.Complete(TaskCompleted, fmt.Sprintf("Backup #%d stored for %s", bid, host), "", "")
	}()

	snap := h.Snapshot()
	return &snap, nil
}

func (s *Scheduler) runJob(j Job) {
	if !s.tryAcquire(j.ID) {
		s.log("[sched] job %d (%q) already running; skipped", j.ID, j.Name)
		return
	}
	s.mu.Lock()
	tm := s.tm
	s.mu.Unlock()
	if tm != nil {
		kindLabel := "backup"
		if j.Kind == "check" {
			kindLabel = "check"
		}
		label := fmt.Sprintf("Scheduled %s: %s (%d)", kindLabel, j.Name, len(j.Hosts))
		h := tm.Create("sched_run", "sched", label, fmt.Sprintf("/jobs?job=%d", j.ID), "", j.Hosts)
		s.runJobWithHandle(j, tm, h)
		return
	}
	defer s.release(j.ID)
	defer func() {
		if r := recover(); r != nil {
			s.log("[sched] job %d (%q) panic: %v", j.ID, j.Name, r)
		}
	}()
	for _, h := range j.Hosts {
		s.runHost(j, h)
	}
	t := now()
	s.db.SetJobRun(j.ID, t, t+float64(j.IntervalMin*60))
}

// runJobWithHandle assumes caller already acquired inflight for j.ID.
func (s *Scheduler) runJobWithHandle(j Job, tm *TaskManager, h *TaskHandle) {
	defer s.release(j.ID)
	defer func() {
		if r := recover(); r != nil {
			msg := fmt.Sprintf("job %d panic: %v", j.ID, r)
			s.log("[sched] job %d (%q) panic: %v", j.ID, j.Name, r)
			h.Complete(TaskFailed, "", msg, "")
		}
	}()
	tm.RunParallel(h, func(idx int) {
		host := j.Hosts[idx]
		ok, detail, errMsg, backupID := s.runHost(j, host)
		if ok {
			h.SetItemOK(idx, detail, "", backupID)
		} else {
			if errMsg == "" {
				errMsg = detail
			}
			h.SetItemError(idx, errMsg, "")
		}
	})
	t := now()
	s.db.SetJobRun(j.ID, t, t+float64(j.IntervalMin*60))
	snap := h.Snapshot()
	h.Complete(TaskCompleted, fmt.Sprintf("%s: %d/%d ok", j.Name, snap.Succeeded, snap.Total), "", "")
}

func (s *Scheduler) runHost(j Job, host string) (ok bool, detail, errMsg, backupID string) {
	s.mu.Lock()
	hook := s.runHostHook
	s.mu.Unlock()
	if hook != nil {
		return hook(j, host)
	}
	if j.Kind == "check" {
		ok, detail, errMsg = s.runCheck(j, host)
		return ok, detail, errMsg, ""
	}
	return s.runBackup(j, host)
}

func (s *Scheduler) runBackup(j Job, host string) (ok bool, detail, errMsg, backupID string) {
	bid, err := s.BackupHost(host, &j.ID)
	ok, out, errMsg := true, "backup stored", ""
	if err != nil {
		ok, out, errMsg = false, "", truncate(err.Error(), 300)
		s.log("[sched] backup %q %s: %v", j.Name, host, err)
	} else if bid > 0 {
		backupID = strconv.FormatInt(bid, 10)
	}
	if s.db != nil {
		s.db.Record(host, "backup", "scheduled: "+j.Name, []string{"get config"}, ok, out, errMsg)
	}
	return ok, out, errMsg, backupID
}

// runCheck compares the running config to the saved (flash) config and to the
// last stored backup, and records the result. ok=true means in sync with both.
func (s *Scheduler) runCheck(j Job, host string) (ok bool, detail, errMsg string) {
	running, saved, err := s.RunningAndSaved(host)
	if err != nil {
		errMsg = truncate(err.Error(), 300)
		if s.db != nil {
			s.db.Record(host, "check", "check: "+j.Name, []string{"get config", "get config saved"}, false, "", errMsg)
		}
		s.log("[sched] check %q %s: %v", j.Name, host, err)
		return false, "", errMsg
	}
	savedDiff := DiffConfigs(running, saved)
	savedPart := diffSummary("saved config", savedDiff)
	inSync := !savedDiff.Differs()

	backupPart := "no backup stored yet to compare"
	if last := s.db.BackupsFor(host, 1); len(last) > 0 {
		if _, bcfg, _, ok := s.db.BackupConfig(last[0].ID); ok {
			bd := DiffConfigs(running, bcfg)
			backupPart = diffSummary("last backup", bd)
			inSync = inSync && !bd.Differs()
		} else {
			backupPart = "last backup unreadable"
			inSync = false
		}
	}
	out := savedPart + "; " + backupPart
	if s.db != nil {
		s.db.Record(host, "check", "check: "+j.Name, []string{"get config", "get config saved"}, inSync, out, "")
	}
	if !inSync {
		return false, out, out
	}
	return true, out, ""
}

// diffSummary renders a one-line summary of a diff against a named reference.
func diffSummary(name string, d ConfigDiff) string {
	if !d.Differs() {
		return "running matches " + name
	}
	return "running vs " + name + ": " +
		strconv.Itoa(len(d.BackupOnly)+len(d.RunningOnly)) + " line(s) differ (" +
		strconv.Itoa(len(d.RunningOnly)) + " only in running, " + strconv.Itoa(len(d.BackupOnly)) + " only in " + name + ")"
}

// RunningAndSaved reads both the running and saved configs over one SSH session.
func (s *Scheduler) RunningAndSaved(host string) (running, saved string, err error) {
	e := s.reg.Get(host)
	if e == nil {
		return "", "", verr("not loaded: %s", host)
	}
	dev, err := screenos.Open(host, e.User, e.Password, 22)
	if err != nil {
		return "", "", err
	}
	defer dev.Close()
	if running, err = dev.Config(); err != nil {
		return "", "", err
	}
	saved, err = dev.SavedConfig()
	return running, saved, err
}

// RunningConfig connects over SSH and returns the device's current 'get config'.
func (s *Scheduler) RunningConfig(host string) (string, error) {
	s.mu.Lock()
	hook := s.runningConfigHook
	s.mu.Unlock()
	if hook != nil {
		return hook(host)
	}
	e := s.reg.Get(host)
	if e == nil {
		return "", verr("not loaded: %s", host)
	}
	dev, err := screenos.Open(host, e.User, e.Password, 22)
	if err != nil {
		return "", err
	}
	defer dev.Close()
	return dev.Config()
}

// BackupHost reads the running config and stores it as a backup. jobID is nil for
// a manual backup. It returns the new backup's ID.
func (s *Scheduler) BackupHost(host string, jobID *int64) (int64, error) {
	s.mu.Lock()
	hook := s.backupHostHook
	s.mu.Unlock()
	if hook != nil {
		return hook(host, jobID)
	}
	text, err := s.RunningConfig(host)
	if err != nil {
		return 0, err
	}
	return s.db.SaveBackup(host, jobID, text), nil
}
