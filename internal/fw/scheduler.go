package fw

import (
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
	inflight map[int64]bool // job IDs currently running, to prevent overlap
	stop     chan struct{}
	stopOnce sync.Once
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

func (s *Scheduler) runJob(j Job) {
	if !s.tryAcquire(j.ID) {
		s.log("[sched] job %d (%q) already running; skipped", j.ID, j.Name)
		return
	}
	defer s.release(j.ID)
	defer func() {
		if r := recover(); r != nil {
			s.log("[sched] job %d (%q) panic: %v", j.ID, j.Name, r)
		}
	}()
	for _, h := range j.Hosts {
		if j.Kind == "check" {
			s.runCheck(j, h)
		} else {
			s.runBackup(j, h)
		}
	}
	t := now()
	s.db.SetJobRun(j.ID, t, t+float64(j.IntervalMin*60))
}

func (s *Scheduler) runBackup(j Job, host string) {
	_, err := s.BackupHost(host, &j.ID)
	ok, out, errMsg := true, "backup stored", ""
	if err != nil {
		ok, out, errMsg = false, "", truncate(err.Error(), 300)
		s.log("[sched] backup %q %s: %v", j.Name, host, err)
	}
	if s.db != nil {
		s.db.Record(host, "backup", "scheduled: "+j.Name, []string{"get config"}, ok, out, errMsg)
	}
}

// runCheck compares the running config to the saved (flash) config and to the
// last stored backup, and records the result. ok=true means in sync with both.
func (s *Scheduler) runCheck(j Job, host string) {
	running, saved, err := s.RunningAndSaved(host)
	if err != nil {
		if s.db != nil {
			s.db.Record(host, "check", "check: "+j.Name, []string{"get config", "get config saved"}, false, "", truncate(err.Error(), 300))
		}
		s.log("[sched] check %q %s: %v", j.Name, host, err)
		return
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
	text, err := s.RunningConfig(host)
	if err != nil {
		return 0, err
	}
	return s.db.SaveBackup(host, jobID, text), nil
}
