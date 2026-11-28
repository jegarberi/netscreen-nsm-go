package fw

import (
	"context"
	"net"
	"os/exec"
	"strconv"
	"sync"
	"time"
)

// Reach is one reachability result. SSH/Telnet are nil when the ping failed.
type Reach struct {
	Ping        bool
	SSH, Telnet *bool
	Checked     time.Time
}

// Monitor pings loaded firewalls and checks SSH/telnet ports.
type Monitor struct {
	reg      *Registry
	log      func(string, ...any)
	mu       sync.Mutex
	status   map[string]Reach
	stop     chan struct{}
	stopOnce sync.Once
}

// NewMonitor returns a monitor bound to a registry.
func NewMonitor(reg *Registry, log func(string, ...any)) *Monitor {
	if log == nil {
		log = func(string, ...any) {}
	}
	return &Monitor{reg: reg, log: log, status: map[string]Reach{}, stop: make(chan struct{})}
}

func ping(host string) bool {
	// Bound execution time, and "--" so a host that looks like a flag cannot be
	// interpreted as a ping option.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "ping", "-c", "1", "-W", "2", "--", host).Run() == nil
}

func portOpen(host string, port int) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 3*time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// CheckHost polls one host now and stores the result.
func (m *Monitor) CheckHost(host string) Reach {
	up := ping(host)
	r := Reach{Ping: up, Checked: time.Now()}
	if up {
		s := portOpen(host, 22)
		t := portOpen(host, 23)
		r.SSH, r.Telnet = &s, &t
	}
	m.mu.Lock()
	m.status[host] = r
	m.mu.Unlock()
	return r
}

func (m *Monitor) checkAll() {
	defer func() {
		if r := recover(); r != nil {
			m.log("[monitor] panic: %v", r)
		}
	}()
	hosts := m.reg.Hosts()
	set := map[string]bool{}
	for _, h := range hosts {
		set[h] = true
	}
	m.mu.Lock()
	for h := range m.status {
		if !set[h] {
			delete(m.status, h)
		}
	}
	m.mu.Unlock()
	// Poll hosts concurrently but bounded, so a large fleet does not spawn one
	// ping+dial goroutine per host all at once.
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, h := range hosts {
		wg.Add(1)
		sem <- struct{}{}
		go func(host string) {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if r := recover(); r != nil {
					m.log("[monitor] %s panic: %v", host, r)
				}
			}()
			m.CheckHost(host)
		}(h)
	}
	wg.Wait()
}

// Status returns the cached reachability for a host; ok is false if it has never
// been checked. It never blocks (no probe).
func (m *Monitor) Status(host string) (Reach, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.status[host]
	return r, ok
}

// Label returns the firewall-table reachability text.
func (m *Monitor) Label(host string) string {
	m.mu.Lock()
	r, ok := m.status[host]
	m.mu.Unlock()
	if !ok {
		return "not checked"
	}
	if !r.Ping {
		return "offline"
	}
	if r.SSH != nil && *r.SSH {
		return "ssh open"
	}
	return "ping only (ssh closed)"
}

// Start runs the monitor loop every 60 s until Stop.
func (m *Monitor) Start() {
	go func() {
		m.checkAll() // one pass right away so the table is not blank for 60 s
		t := time.NewTicker(60 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-m.stop:
				return
			case <-t.C:
				m.checkAll()
			}
		}
	}()
}

// Stop ends the monitor loop.
func (m *Monitor) Stop() { m.stopOnce.Do(func() { close(m.stop) }) }
