package fw

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// Task and item lifecycle states for tracked background jobs.
const (
	TaskRunning   = "running"
	TaskCompleted = "completed"
	TaskFailed    = "failed"

	TaskItemQueued  = "queued"
	TaskItemRunning = "running"
	TaskItemOK      = "ok"
	TaskItemError   = "error"

	defaultTaskConcurrency = 8
	maxRetainedTasks       = 100
)

// TaskItem tracks one target (typically a firewall host) inside a background Task.
type TaskItem struct {
	Target     string `json:"target"`
	Detail     string `json:"detail,omitempty"`
	Status     string `json:"status"` // queued | running | ok | error
	Output     string `json:"output,omitempty"`
	Error      string `json:"error,omitempty"`
	BackupID   string `json:"backup_id,omitempty"`
	StartedAt  int64  `json:"started_at,omitempty"`
	FinishedAt int64  `json:"finished_at,omitempty"`
}

// Task is a point-in-time snapshot of any tracked background job.
type Task struct {
	ID         string     `json:"id"`
	Kind       string     `json:"kind"`
	Label      string     `json:"label"`
	Status     string     `json:"status"` // running | completed | failed
	Total      int        `json:"total"`
	Done       int        `json:"done"`
	Succeeded  int        `json:"succeeded"`
	Failed     int        `json:"failed"`
	InProgress int        `json:"in_progress"`
	Queued     int        `json:"queued"`
	Percent    int        `json:"percent"`
	Message    string     `json:"message,omitempty"`
	Error      string     `json:"error,omitempty"`
	Errors     []string   `json:"errors,omitempty"`
	ReturnURL  string     `json:"return_url,omitempty"`
	PlanID     string     `json:"plan_id,omitempty"`
	Host       string     `json:"host,omitempty"` // set for single-host tasks (manage/device/backup)
	Items      []TaskItem `json:"items"`
	CreatedAt  int64      `json:"created_at"`
	FinishedAt int64      `json:"finished_at,omitempty"`
	ElapsedSec int64      `json:"elapsed_sec"`
}

type taskState struct {
	id         string
	kind       string
	label      string
	status     string
	message    string
	errMsg     string
	errors     []string
	returnURL  string
	planID     string
	host       string
	items      []TaskItem
	createdAt  time.Time
	finishedAt time.Time
	done       chan struct{}
	closeOnce  sync.Once
}

func (st *taskState) snapshot() Task {
	total := len(st.items)
	var succeeded, failed, inProgress, queued int
	items := make([]TaskItem, total)
	for i, it := range st.items {
		items[i] = it
		switch it.Status {
		case TaskItemOK:
			succeeded++
		case TaskItemError:
			failed++
		case TaskItemRunning:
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
	var errs []string
	if len(st.errors) > 0 {
		errs = make([]string, len(st.errors))
		copy(errs, st.errors)
	}
	endRef := st.finishedAt
	if endRef.IsZero() {
		endRef = time.Now()
	}
	elapsed := int64(endRef.Sub(st.createdAt).Seconds())
	if elapsed < 0 {
		elapsed = 0
	}
	var finUnix int64
	if !st.finishedAt.IsZero() {
		finUnix = st.finishedAt.Unix()
	}
	return Task{
		ID:         st.id,
		Kind:       st.kind,
		Label:      st.label,
		Status:     st.status,
		Total:      total,
		Done:       done,
		Succeeded:  succeeded,
		Failed:     failed,
		InProgress: inProgress,
		Queued:     queued,
		Percent:    percent,
		Message:    st.message,
		Error:      st.errMsg,
		Errors:     errs,
		ReturnURL:  st.returnURL,
		PlanID:     st.planID,
		Host:       st.host,
		Items:      items,
		CreatedAt:  st.createdAt.Unix(),
		FinishedAt: finUnix,
		ElapsedSec: elapsed,
	}
}

// TaskManager tracks all running and recent background jobs in memory with
// race-free snapshots and bounded retention.
type TaskManager struct {
	mu          sync.Mutex
	tasks       map[string]*taskState
	order       []string // newest first
	concurrency int
}

// NewTaskManager creates an empty background task manager.
func NewTaskManager() *TaskManager {
	return &TaskManager{
		tasks:       map[string]*taskState{},
		concurrency: defaultTaskConcurrency,
	}
}

// SetConcurrency overrides the default per-task parallel worker cap (<=0 resets to default).
func (m *TaskManager) SetConcurrency(n int) {
	m.mu.Lock()
	if n <= 0 {
		m.concurrency = defaultTaskConcurrency
	} else {
		m.concurrency = n
	}
	m.mu.Unlock()
}

// Concurrency returns the configured default per-task worker limit.
func (m *TaskManager) Concurrency() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.concurrency <= 0 {
		return defaultTaskConcurrency
	}
	return m.concurrency
}

// TaskHandle lets a background worker safely report incremental progress and
// final completion for one Task.
type TaskHandle struct {
	mgr *TaskManager
	st  *taskState
}

// Create registers a new running background task with a unique ID and initial
// queued items.
func (m *TaskManager) Create(kind, prefix, label, returnURL, host string, targets []string) *TaskHandle {
	if prefix == "" {
		prefix = "job"
	}
	items := make([]TaskItem, len(targets))
	for i, t := range targets {
		items[i] = TaskItem{
			Target: t,
			Status: TaskItemQueued,
		}
	}
	st := &taskState{
		kind:      kind,
		label:     label,
		status:    TaskRunning,
		returnURL: returnURL,
		host:      host,
		items:     items,
		createdAt: time.Now(),
		done:      make(chan struct{}),
	}

	m.mu.Lock()
	if m.tasks == nil {
		m.tasks = map[string]*taskState{}
	}
	for {
		id := prefix + "-" + randShort()[:8]
		if _, exists := m.tasks[id]; !exists {
			st.id = id
			break
		}
	}
	m.tasks[st.id] = st
	m.order = append([]string{st.id}, m.order...)
	m.pruneLocked()
	m.mu.Unlock()

	return &TaskHandle{mgr: m, st: st}
}

func (m *TaskManager) pruneLocked() {
	if len(m.order) <= maxRetainedTasks {
		return
	}
	kept := make([]string, 0, len(m.order))
	finishedSeen := 0
	for _, id := range m.order {
		st := m.tasks[id]
		if st == nil {
			continue
		}
		if st.status == TaskRunning {
			kept = append(kept, id)
			continue
		}
		finishedSeen++
		if finishedSeen <= maxRetainedTasks {
			kept = append(kept, id)
		} else {
			delete(m.tasks, id)
		}
	}
	m.order = kept
}

// ID returns the unique job ID.
func (h *TaskHandle) ID() string { return h.st.id }

// Snapshot returns a race-free copy of the task's current state.
func (h *TaskHandle) Snapshot() Task {
	h.mgr.mu.Lock()
	defer h.mgr.mu.Unlock()
	return h.st.snapshot()
}

// SetItemRunning marks item idx as currently executing.
func (h *TaskHandle) SetItemRunning(idx int) {
	h.mgr.mu.Lock()
	if idx >= 0 && idx < len(h.st.items) {
		h.st.items[idx].Status = TaskItemRunning
		h.st.items[idx].StartedAt = time.Now().Unix()
	}
	h.mgr.mu.Unlock()
}

// SetItemOK marks item idx as succeeded with optional detail, CLI output, and backup ID.
func (h *TaskHandle) SetItemOK(idx int, detail, output, backupID string) {
	h.mgr.mu.Lock()
	if idx >= 0 && idx < len(h.st.items) {
		h.st.items[idx].Status = TaskItemOK
		h.st.items[idx].Detail = detail
		h.st.items[idx].Output = output
		h.st.items[idx].BackupID = backupID
		h.st.items[idx].Error = ""
		h.st.items[idx].FinishedAt = time.Now().Unix()
	}
	h.mgr.mu.Unlock()
}

// SetItemError marks item idx as failed with an error message and optional output.
func (h *TaskHandle) SetItemError(idx int, errMsg, output string) {
	h.mgr.mu.Lock()
	if idx >= 0 && idx < len(h.st.items) {
		h.st.items[idx].Status = TaskItemError
		h.st.items[idx].Error = errMsg
		if output != "" {
			h.st.items[idx].Output = output
		}
		h.st.items[idx].FinishedAt = time.Now().Unix()
	}
	h.mgr.mu.Unlock()
}

// Complete marks the task completed or failed, updates its summary/plan metadata,
// and closes its done channel. Safe to call once; extra calls are ignored.
func (h *TaskHandle) Complete(status, message, errMsg, planID string) {
	h.st.closeOnce.Do(func() {
		if status != TaskFailed {
			status = TaskCompleted
		}
		h.mgr.mu.Lock()
		h.st.status = status
		h.st.message = message
		h.st.errMsg = errMsg
		h.st.planID = planID
		h.st.finishedAt = time.Now()
		h.mgr.pruneLocked()
		h.mgr.mu.Unlock()
		close(h.st.done)
	})
}

// RunParallel executes fn(idx) for every item in the task using a bounded
// panic-safe worker pool. Any panic in fn marks that item as errored without
// crashing the process or hanging the task.
func (m *TaskManager) RunParallel(h *TaskHandle, fn func(idx int)) {
	n := len(h.st.items)
	if n == 0 {
		return
	}
	workers := m.Concurrency()
	if n < workers {
		workers = n
	}
	if workers < 1 {
		workers = 1
	}
	workCh := make(chan int, n)
	for i := 0; i < n; i++ {
		workCh <- i
	}
	close(workCh)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range workCh {
				h.SetItemRunning(idx)
				func() {
					defer func() {
						if rec := recover(); rec != nil {
							h.SetItemError(idx, truncate(fmt.Sprintf("worker panic: %v", rec), 200), "")
						}
					}()
					fn(idx)
				}()
			}
		}()
	}
	wg.Wait()
}

// Get returns a snapshot of one task by ID.
func (m *TaskManager) Get(id string) (*Task, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.tasks[id]
	if !ok {
		return nil, false
	}
	snap := st.snapshot()
	return &snap, true
}

// List returns snapshots of all retained tasks, newest first.
func (m *TaskManager) List() []Task {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Task, 0, len(m.order))
	for _, id := range m.order {
		if st := m.tasks[id]; st != nil {
			out = append(out, st.snapshot())
		}
	}
	return out
}

// Active returns snapshots of all currently running tasks, newest first.
func (m *TaskManager) Active() []Task {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Task
	for _, id := range m.order {
		if st := m.tasks[id]; st != nil && st.status == TaskRunning {
			out = append(out, st.snapshot())
		}
	}
	return out
}

// Wait blocks until the task finishes (or returns immediately if unknown or done).
func (m *TaskManager) Wait(id string) (*Task, bool) {
	m.mu.Lock()
	st, ok := m.tasks[id]
	m.mu.Unlock()
	if !ok {
		return nil, false
	}
	<-st.done
	return m.Get(id)
}

// LoadJobToTask converts a Registry LoadJob snapshot into the unified Task
// representation so CSV imports and all other background tasks share one UI
// and status API.
func LoadJobToTask(j LoadJob) Task {
	items := make([]TaskItem, len(j.Items))
	for i, it := range j.Items {
		st := TaskItemQueued
		switch it.Status {
		case LoadItemChecking:
			st = TaskItemRunning
		case LoadItemConnected:
			st = TaskItemOK
		case LoadItemError:
			st = TaskItemError
		}
		det := strings.TrimSpace(it.Product + " " + it.Version)
		if it.User != "" {
			if det != "" {
				det = it.User + " · " + det
			} else {
				det = it.User
			}
		}
		items[i] = TaskItem{
			Target:     it.Host,
			Detail:     det,
			Status:     st,
			Error:      it.Error,
			StartedAt:  it.StartedAt,
			FinishedAt: it.FinishedAt,
		}
	}
	status := TaskRunning
	switch j.Status {
	case LoadJobCompleted:
		status = TaskCompleted
	case LoadJobFailed:
		status = TaskFailed
	}
	var errs []string
	if len(j.LineErrors) > 0 {
		errs = make([]string, len(j.LineErrors))
		copy(errs, j.LineErrors)
	}
	return Task{
		ID:         j.ID,
		Kind:       "load",
		Label:      fmt.Sprintf("Import firewalls (%d)", j.Total),
		Status:     status,
		Total:      j.Total,
		Done:       j.Done,
		Succeeded:  j.Succeeded,
		Failed:     j.Failed,
		InProgress: j.InProgress,
		Queued:     j.Queued,
		Percent:    j.Percent,
		Errors:     errs,
		ReturnURL:  "/?load_job=" + j.ID + "#firewalls",
		Items:      items,
		CreatedAt:  j.CreatedAt,
		FinishedAt: j.FinishedAt,
		ElapsedSec: j.ElapsedSec,
	}
}
