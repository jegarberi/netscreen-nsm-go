package fw

import (
	"fmt"
	"sync"
	"time"
)

// Load job and item lifecycle states.
const (
	LoadJobRunning   = "running"
	LoadJobCompleted = "completed"
	LoadJobFailed    = "failed"

	LoadItemQueued    = "queued"
	LoadItemChecking  = "checking"
	LoadItemConnected = "connected"
	LoadItemError     = "error"
)

const (
	defaultLoadConcurrency = 8
	maxRetainedLoadJobs    = 50
)

// LoadItem is a point-in-time snapshot of one firewall inside a LoadJob.
type LoadItem struct {
	Host       string `json:"host"`
	User       string `json:"user"`
	Status     string `json:"status"` // queued | checking | connected | error
	Product    string `json:"product,omitempty"`
	Version    string `json:"version,omitempty"`
	Error      string `json:"error,omitempty"`
	StartedAt  int64  `json:"started_at,omitempty"`
	FinishedAt int64  `json:"finished_at,omitempty"`
}

// LoadJob is a point-in-time snapshot of a background CSV firewall load job.
type LoadJob struct {
	ID         string     `json:"id"`
	Status     string     `json:"status"` // running | completed | failed
	Total      int        `json:"total"`
	Done       int        `json:"done"`
	Succeeded  int        `json:"succeeded"`
	Failed     int        `json:"failed"`
	InProgress int        `json:"in_progress"`
	Queued     int        `json:"queued"`
	Percent    int        `json:"percent"`
	LineErrors []string   `json:"line_errors,omitempty"`
	Items      []LoadItem `json:"items"`
	CreatedAt  int64      `json:"created_at"`
	FinishedAt int64      `json:"finished_at,omitempty"`
	ElapsedSec int64      `json:"elapsed_sec"`
}

type loadJobState struct {
	id         string
	status     string
	lineErrors []string
	items      []LoadItem
	createdAt  time.Time
	finishedAt time.Time
	done       chan struct{}
}

// snapshot builds a deep copy of the job state. Caller must hold r.jobsMu.
func (st *loadJobState) snapshot() LoadJob {
	total := len(st.items)
	var succeeded, failed, inProgress, queued int
	items := make([]LoadItem, total)
	for i, it := range st.items {
		items[i] = it
		switch it.Status {
		case LoadItemConnected:
			succeeded++
		case LoadItemError:
			failed++
		case LoadItemChecking:
			inProgress++
		default:
			queued++
		}
	}
	done := succeeded + failed
	percent := 100
	if total > 0 {
		percent = (done * 100) / total
	}
	var lineErrs []string
	if len(st.lineErrors) > 0 {
		lineErrs = make([]string, len(st.lineErrors))
		copy(lineErrs, st.lineErrors)
	}
	endRef := st.finishedAt
	if endRef.IsZero() {
		endRef = time.Now()
	}
	elapsed := int64(endRef.Sub(st.createdAt).Seconds())
	if elapsed < 0 {
		elapsed = 0
	}
	var finishedUnix int64
	if !st.finishedAt.IsZero() {
		finishedUnix = st.finishedAt.Unix()
	}
	return LoadJob{
		ID:         st.id,
		Status:     st.status,
		Total:      total,
		Done:       done,
		Succeeded:  succeeded,
		Failed:     failed,
		InProgress: inProgress,
		Queued:     queued,
		Percent:    percent,
		LineErrors: lineErrs,
		Items:      items,
		CreatedAt:  st.createdAt.Unix(),
		FinishedAt: finishedUnix,
		ElapsedSec: elapsed,
	}
}

// SetProbe overrides the SSH probe function used by Load and StartLoad (for tests).
// Passing nil restores the default Probe function.
func (r *Registry) SetProbe(fn func(host, user, password string) ProbeResult) {
	r.mu.Lock()
	r.probeFn = fn
	r.mu.Unlock()
}

// SetLoadConcurrency sets the max concurrent probes per background load job.
// Values <= 0 reset to the default concurrency.
func (r *Registry) SetLoadConcurrency(n int) {
	r.mu.Lock()
	r.loadConcurrency = n
	r.mu.Unlock()
}

func (r *Registry) probeConfig() (func(host, user, password string) ProbeResult, int) {
	r.mu.Lock()
	fn := r.probeFn
	conc := r.loadConcurrency
	r.mu.Unlock()
	if fn == nil {
		fn = Probe
	}
	if conc <= 0 {
		conc = defaultLoadConcurrency
	}
	return fn, conc
}

// SetMessage sets the registry's last load message and errors directly.
func (r *Registry) SetMessage(msg string, errs []string) {
	var cp []string
	if len(errs) > 0 {
		cp = make([]string, len(errs))
		copy(cp, errs)
	}
	r.mu.Lock()
	r.last = loadResult{Message: msg, Errors: cp}
	r.mu.Unlock()
}

// dedupCSVRows deduplicates rows by host while preserving the order of first
// appearance and keeping the latest credentials for duplicate hosts.
func dedupCSVRows(rows [][3]string) [][3]string {
	idxByHost := make(map[string]int, len(rows))
	out := make([][3]string, 0, len(rows))
	for _, row := range rows {
		if idx, ok := idxByHost[row[0]]; ok {
			out[idx] = row
			continue
		}
		idxByHost[row[0]] = len(out)
		out = append(out, row)
	}
	return out
}

// StartLoad parses the CSV, creates a tracked LoadJob with a unique ID, and
// probes all valid firewalls in a background worker pool decoupled from any
// HTTP request. It returns the initial job snapshot immediately.
func (r *Registry) StartLoad(text string, onLoad func(host, user, password, product, version, status, errMsg string)) *LoadJob {
	rawRows, errs := ParseCSV(text)
	rows := dedupCSVRows(rawRows)

	nowTime := time.Now()
	items := make([]LoadItem, len(rows))
	for i, row := range rows {
		items[i] = LoadItem{
			Host:   row[0],
			User:   row[1],
			Status: LoadItemQueued,
		}
	}

	status := LoadJobRunning
	var finishedAt time.Time
	if len(rows) == 0 {
		finishedAt = nowTime
		if len(errs) > 0 {
			status = LoadJobFailed
		} else {
			status = LoadJobCompleted
		}
	}

	st := &loadJobState{
		status:     status,
		lineErrors: errs,
		items:      items,
		createdAt:  nowTime,
		finishedAt: finishedAt,
		done:       make(chan struct{}),
	}

	r.jobsMu.Lock()
	if r.jobs == nil {
		r.jobs = make(map[string]*loadJobState)
	}
	for {
		id := "load-" + randShort()[:8]
		if _, exists := r.jobs[id]; !exists {
			st.id = id
			break
		}
	}
	r.jobs[st.id] = st
	r.jobOrder = append([]string{st.id}, r.jobOrder...)
	r.pruneJobsLocked()
	snap := st.snapshot()
	r.jobsMu.Unlock()

	if len(rows) == 0 {
		msg := "loaded 0 firewall(s)"
		if len(errs) > 0 {
			msg += fmt.Sprintf(", %d line error(s)", len(errs))
		}
		r.SetMessage(msg, errs)
		close(st.done)
		return &snap
	}

	startMsg := fmt.Sprintf("job %s: loading %d firewall(s) in background", st.id, len(rows))
	if len(errs) > 0 {
		startMsg += fmt.Sprintf(", %d line error(s)", len(errs))
	}
	r.SetMessage(startMsg, errs)

	go r.runLoadJob(st, rows, onLoad)
	return &snap
}

// pruneJobsLocked keeps memory bounded by dropping the oldest finished jobs
// beyond maxRetainedLoadJobs. Running jobs are never pruned.
func (r *Registry) pruneJobsLocked() {
	if len(r.jobOrder) <= maxRetainedLoadJobs {
		return
	}
	kept := make([]string, 0, len(r.jobOrder))
	finishedSeen := 0
	for _, id := range r.jobOrder {
		st := r.jobs[id]
		if st == nil {
			continue
		}
		if st.status == LoadJobRunning {
			kept = append(kept, id)
			continue
		}
		finishedSeen++
		if finishedSeen <= maxRetainedLoadJobs {
			kept = append(kept, id)
		} else {
			delete(r.jobs, id)
		}
	}
	r.jobOrder = kept
}

func (r *Registry) runLoadJob(st *loadJobState, rows [][3]string, onLoad func(host, user, password, product, version, status, errMsg string)) {
	defer close(st.done)

	probeFn, conc := r.probeConfig()
	workers := conc
	if len(rows) < workers {
		workers = len(rows)
	}
	if workers < 1 {
		workers = 1
	}

	workCh := make(chan int, len(rows))
	for i := range rows {
		workCh <- i
	}
	close(workCh)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range workCh {
				r.processLoadRow(st, idx, rows[idx], probeFn, onLoad)
			}
		}()
	}
	wg.Wait()

	r.jobsMu.Lock()
	st.status = LoadJobCompleted
	st.finishedAt = time.Now()
	snap := st.snapshot()
	r.pruneJobsLocked()
	r.jobsMu.Unlock()

	msg := fmt.Sprintf("job %s: loaded %d firewall(s) (%d connected, %d error(s))",
		snap.ID, snap.Total, snap.Succeeded, snap.Failed)
	if len(snap.LineErrors) > 0 {
		msg += fmt.Sprintf(", %d line error(s)", len(snap.LineErrors))
	}
	r.SetMessage(msg, snap.LineErrors)
}

func (r *Registry) processLoadRow(
	st *loadJobState,
	idx int,
	row [3]string,
	probeFn func(host, user, password string) ProbeResult,
	onLoad func(host, user, password, product, version, status, errMsg string),
) {
	host, user, password := row[0], row[1], row[2]

	r.jobsMu.Lock()
	st.items[idx].Status = LoadItemChecking
	st.items[idx].StartedAt = time.Now().Unix()
	r.jobsMu.Unlock()

	var res ProbeResult
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				res = ProbeResult{Host: host, Error: truncate(fmt.Sprintf("probe panic: %v", rec), 200)}
			}
		}()
		res = probeFn(host, user, password)
	}()

	status := LoadItemConnected
	if !res.OK {
		status = LoadItemError
	}

	r.mu.Lock()
	r.m[host] = &Entry{
		User:     user,
		Password: password,
		Status:   status,
		Product:  res.Product,
		Version:  res.Version,
		Error:    res.Error,
	}
	r.mu.Unlock()

	if onLoad != nil {
		func() {
			defer func() { recover() }()
			onLoad(host, user, password, res.Product, res.Version, status, res.Error)
		}()
	}

	r.jobsMu.Lock()
	st.items[idx].Status = status
	st.items[idx].Product = res.Product
	st.items[idx].Version = res.Version
	st.items[idx].Error = res.Error
	st.items[idx].FinishedAt = time.Now().Unix()
	r.jobsMu.Unlock()
}

// LoadJob returns a snapshot of a single load job by ID.
func (r *Registry) LoadJob(id string) (*LoadJob, bool) {
	r.jobsMu.Lock()
	defer r.jobsMu.Unlock()
	st, ok := r.jobs[id]
	if !ok {
		return nil, false
	}
	snap := st.snapshot()
	return &snap, true
}

// LoadJobs returns snapshots of all retained load jobs, newest first.
func (r *Registry) LoadJobs() []LoadJob {
	r.jobsMu.Lock()
	defer r.jobsMu.Unlock()
	out := make([]LoadJob, 0, len(r.jobOrder))
	for _, id := range r.jobOrder {
		if st := r.jobs[id]; st != nil {
			out = append(out, st.snapshot())
		}
	}
	return out
}

// ActiveLoadJobs returns snapshots of all currently running load jobs, newest first.
func (r *Registry) ActiveLoadJobs() []LoadJob {
	r.jobsMu.Lock()
	defer r.jobsMu.Unlock()
	var out []LoadJob
	for _, id := range r.jobOrder {
		if st := r.jobs[id]; st != nil && st.status == LoadJobRunning {
			out = append(out, st.snapshot())
		}
	}
	return out
}

// WaitLoadJob blocks until the given load job completes (or returns immediately
// if the job does not exist or is already done).
func (r *Registry) WaitLoadJob(id string) (*LoadJob, bool) {
	r.jobsMu.Lock()
	st, ok := r.jobs[id]
	r.jobsMu.Unlock()
	if !ok {
		return nil, false
	}
	<-st.done
	return r.LoadJob(id)
}
