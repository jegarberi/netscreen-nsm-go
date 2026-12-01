package fw

import (
	"sync"
	"time"
)

// RetryInterval is how often hosts that were unreachable at launch are probed again.
const RetryInterval = 30 * time.Minute

// RetryWatch is a launch waiting for some of its hosts to become reachable.
type RetryWatch struct {
	ID        string
	Label     string
	Hosts     []string // still unreachable
	Since     time.Time
	LastCheck time.Time
}

type retryEntry struct {
	RetryWatch
	kind     string
	spec     []byte
	relaunch func(hosts []string) error
}

// Retrier holds launches that were deferred because some hosts were unreachable.
// Every RetryInterval it probes those hosts and relaunches the same work for the
// ones that answer over SSH. Watches are kept in memory only.
type Retrier struct {
	mon      *Monitor
	store    *DB // optional: watches are written here so they survive a restart
	probe    func(host string) bool
	logf     func(string, ...any)
	interval time.Duration

	mu       sync.Mutex
	entries  []*retryEntry
	seq      int
	stop     chan struct{}
	stopOnce sync.Once
}

// NewRetrier returns a retrier that uses mon for reachability and, when db is
// non-nil, persists its watches there. Call Start to run it.
func NewRetrier(mon *Monitor, db *DB, logf func(string, ...any)) *Retrier {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	r := &Retrier{mon: mon, store: db, logf: logf, interval: RetryInterval, stop: make(chan struct{})}
	r.probe = r.probeMonitor
	return r
}

// probeMonitor checks a host now and reports whether its SSH port is open.
func (r *Retrier) probeMonitor(host string) bool {
	if r.mon == nil {
		return false
	}
	reach := r.mon.CheckHost(host)
	return reach.SSH != nil && *reach.SSH
}

// Split divides hosts into those reachable over SSH and those that are not. A host
// the monitor last saw answering is trusted; any other host is probed now.
func (r *Retrier) Split(hosts []string) (up, down []string) {
	for _, h := range hosts {
		if r.reachable(h) {
			up = append(up, h)
		} else {
			down = append(down, h)
		}
	}
	return up, down
}

func (r *Retrier) reachable(host string) bool {
	if r.mon != nil {
		if st, ok := r.mon.Status(host); ok && st.SSH != nil && *st.SSH {
			return true
		}
	}
	return r.probe(host)
}

// Add watches hosts that could not be reached at launch. kind and spec describe
// the launch so it can be rebuilt after a restart; relaunch is called with the
// subset that becomes reachable. It returns the watch ID.
func (r *Retrier) Add(label, kind string, spec []byte, hosts []string, relaunch func(hosts []string) error) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := "wait-" + randShort()[:8]
	e := &retryEntry{
		RetryWatch: RetryWatch{ID: id, Label: label, Hosts: append([]string(nil), hosts...), Since: time.Now()},
		kind:       kind,
		spec:       append([]byte(nil), spec...),
		relaunch:   relaunch,
	}
	r.entries = append(r.entries, e)
	r.saveLocked(e)
	return id
}

// Restore reloads watches saved by an earlier run. bind rebuilds the relaunch
// function from a watch's kind and spec; watches that cannot be rebuilt are dropped.
func (r *Retrier) Restore(bind func(kind string, spec []byte) (func(hosts []string) error, error)) {
	if r.store == nil {
		return
	}
	for _, w := range r.store.LoadRetryWatches() {
		relaunch, err := bind(w.Kind, w.Spec)
		if err != nil {
			r.logf("retry %s (%s): dropped on restore: %v", w.ID, w.Label, err)
			r.store.DeleteRetryWatch(w.ID)
			continue
		}
		r.mu.Lock()
		r.entries = append(r.entries, &retryEntry{
			RetryWatch: RetryWatch{ID: w.ID, Label: w.Label, Hosts: w.Hosts, Since: w.Since, LastCheck: w.LastCheck},
			kind:       w.Kind,
			spec:       w.Spec,
			relaunch:   relaunch,
		})
		r.mu.Unlock()
	}
}

// saveLocked writes one watch to the store. Caller holds r.mu.
func (r *Retrier) saveLocked(e *retryEntry) {
	if r.store == nil {
		return
	}
	r.store.SaveRetryWatch(StoredWatch{ID: e.ID, Label: e.Label, Kind: e.kind, Spec: e.spec,
		Hosts: e.Hosts, Since: e.Since, LastCheck: e.LastCheck})
}

// List returns a copy of every active watch, oldest first.
func (r *Retrier) List() []RetryWatch {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]RetryWatch, 0, len(r.entries))
	for _, e := range r.entries {
		w := e.RetryWatch
		w.Hosts = append([]string(nil), e.Hosts...)
		out = append(out, w)
	}
	return out
}

// Cancel removes a watch so its hosts are no longer checked. It reports whether the watch existed.
func (r *Retrier) Cancel(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.removeLocked(id)
}

func (r *Retrier) removeLocked(id string) bool {
	for i, e := range r.entries {
		if e.ID == id {
			r.entries = append(r.entries[:i], r.entries[i+1:]...)
			if r.store != nil {
				r.store.DeleteRetryWatch(id)
			}
			return true
		}
	}
	return false
}

func (r *Retrier) hasLocked(id string) bool {
	for _, e := range r.entries {
		if e.ID == id {
			return true
		}
	}
	return false
}

// Check probes the waiting hosts of every watch once and relaunches the work for
// those that answer. A watch with no hosts left is removed. A relaunch error
// ends the watch and is logged.
func (r *Retrier) Check() {
	r.mu.Lock()
	pending := append([]*retryEntry(nil), r.entries...)
	r.mu.Unlock()

	for _, e := range pending {
		r.mu.Lock()
		hosts := append([]string(nil), e.Hosts...)
		r.mu.Unlock()

		var up, down []string
		for _, h := range hosts {
			if r.probe(h) {
				up = append(up, h)
			} else {
				down = append(down, h)
			}
		}

		r.mu.Lock()
		if !r.hasLocked(e.ID) { // canceled while probing
			r.mu.Unlock()
			continue
		}
		e.LastCheck = time.Now()
		e.Hosts = down
		r.saveLocked(e)
		r.mu.Unlock()

		if len(up) > 0 {
			if err := e.relaunch(up); err != nil {
				r.logf("retry %s (%s): relaunch for %v failed: %v", e.ID, e.Label, up, err)
				r.Cancel(e.ID)
				continue
			}
			r.logf("retry %s (%s): started for reachable hosts %v", e.ID, e.Label, up)
		}

		if len(down) == 0 {
			r.Cancel(e.ID)
		}
	}
}

// Start runs Check every RetryInterval until Stop is called.
func (r *Retrier) Start() {
	go func() {
		t := time.NewTicker(r.interval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				r.Check()
			case <-r.stop:
				return
			}
		}
	}()
}

// Stop ends the background loop started by Start.
func (r *Retrier) Stop() { r.stopOnce.Do(func() { close(r.stop) }) }
