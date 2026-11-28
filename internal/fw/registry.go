// Package fw is the firewall manager: an in-memory registry of SSH-reachable
// ScreenOS devices, the operations run against them, and the analyses over their
// policies. It is the Go port of the Python fw_* modules.
package fw

import (
	"encoding/csv"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"

	"juniper/internal/screenos"
)

// Entry is one loaded firewall. The password is kept only in memory.
type Entry struct {
	User, Password   string
	Status           string // connected | error | not checked
	Product, Version string
	Error            string
}

// Registry holds the loaded firewalls.
type Registry struct {
	mu   sync.Mutex
	m    map[string]*Entry
	last loadResult
}

type loadResult struct {
	Message string
	Errors  []string
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{m: map[string]*Entry{}} }

// Get returns the entry for a host, or nil.
func (r *Registry) Get(host string) *Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.m[host]
}

// Hosts returns the loaded hosts, sorted.
func (r *Registry) Hosts() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	hs := make([]string, 0, len(r.m))
	for h := range r.m {
		hs = append(hs, h)
	}
	sort.Strings(hs)
	return hs
}

// Each calls fn for every entry, sorted by host, under the lock.
func (r *Registry) Each(fn func(host string, e *Entry)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	hs := make([]string, 0, len(r.m))
	for h := range r.m {
		hs = append(hs, h)
	}
	sort.Strings(hs)
	for _, h := range hs {
		fn(h, r.m[h])
	}
}

var headerNames = map[string]bool{"ip_or_hostname": true, "host": true, "hostname": true, "ip": true}

// ParseCSV returns rows of (host, user, password) and per-line errors. A header
// line is skipped.
func ParseCSV(text string) (rows [][3]string, errs []string) {
	rd := csv.NewReader(strings.NewReader(text))
	rd.FieldsPerRecord = -1
	n := 0
	for {
		rec, err := rd.Read()
		if err != nil {
			break
		}
		n++
		blank := true
		for _, c := range rec {
			if strings.TrimSpace(c) != "" {
				blank = false
			}
		}
		if blank {
			continue
		}
		cells := make([]string, len(rec))
		for i, c := range rec {
			cells[i] = strings.TrimSpace(c)
		}
		if n == 1 && headerNames[strings.ToLower(cells[0])] {
			continue
		}
		if len(cells) != 3 {
			errs = append(errs, fmt.Sprintf("line %d: expected 3 fields (ip_or_hostname,user,password), got %d", n, len(cells)))
			continue
		}
		if cells[0] == "" || cells[1] == "" || cells[2] == "" {
			errs = append(errs, fmt.Sprintf("line %d: host, user and password are all required", n))
			continue
		}
		rows = append(rows, [3]string{cells[0], cells[1], cells[2]})
	}
	return rows, errs
}

var fieldRe = func(label string) *regexp.Regexp { return regexp.MustCompile(label + `: (\S+)`) }

func field(text, label string) string {
	m := fieldRe(label).FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	return strings.TrimRight(m[1], ",")
}

// ProbeResult is the outcome of a connection check.
type ProbeResult struct {
	Host, Product, Version, Error string
	OK                            bool
}

// Probe connects over SSH and reads the system info. It never returns an error;
// failures are in the result.
func Probe(host, user, password string) ProbeResult {
	fw, err := screenos.Open(host, user, password, 22)
	if err != nil {
		return ProbeResult{Host: host, Error: truncate(err.Error(), 200)}
	}
	defer fw.Close()
	info, err := fw.System()
	if err != nil {
		return ProbeResult{Host: host, Error: truncate(err.Error(), 200)}
	}
	return ProbeResult{Host: host, OK: true, Product: field(info, "Product Name"), Version: field(info, "Software Version")}
}

// Load parses the CSV, stores and probes each firewall, and records them in the
// database via onLoad (host, user, password, product, version, status, error).
func (r *Registry) Load(text string, onLoad func(host, user, password, product, version, status, errMsg string)) []ProbeResult {
	rows, errs := ParseCSV(text)
	var results []ProbeResult
	for _, row := range rows {
		host, user, password := row[0], row[1], row[2]
		res := Probe(host, user, password)
		status := "connected"
		if !res.OK {
			status = "error"
		}
		r.mu.Lock()
		r.m[host] = &Entry{User: user, Password: password, Status: status,
			Product: res.Product, Version: res.Version, Error: res.Error}
		r.mu.Unlock()
		if onLoad != nil {
			onLoad(host, user, password, res.Product, res.Version, status, res.Error)
		}
		results = append(results, res)
	}
	msg := fmt.Sprintf("loaded %d firewall(s)", len(results))
	if len(errs) > 0 {
		msg += fmt.Sprintf(", %d line error(s)", len(errs))
	}
	r.mu.Lock()
	r.last = loadResult{Message: msg, Errors: errs}
	r.mu.Unlock()
	return results
}

// Restore puts a stored device back into the registry at startup (no probe), so a
// firewall loaded in an earlier run is usable again with its saved password. It
// does not overwrite an entry already present.
func (r *Registry) Restore(host, user, password, status, product, version string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.m[host]; ok {
		return
	}
	if status == "" {
		status = "not checked"
	}
	r.m[host] = &Entry{User: user, Password: password, Status: status, Product: product, Version: version}
}

// Remove drops a firewall; onRemove marks it removed in the database.
func (r *Registry) Remove(host string, onRemove func(string)) {
	r.mu.Lock()
	delete(r.m, host)
	r.mu.Unlock()
	if onRemove != nil {
		onRemove(host)
	}
}

// LastMessage returns the last load message and errors.
func (r *Registry) LastMessage() (string, []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last.Message, r.last.Errors
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
