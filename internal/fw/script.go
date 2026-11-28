package fw

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"juniper/internal/screenos"
)

// stepKind is a script statement type.
type stepKind int

const (
	stepFind stepKind = iota
	stepGet
	stepDelete
	stepRun
	stepEcho
)

type step struct {
	line    int
	kind    stepKind
	name    string            // for find/get
	findArg map[string]string // for find
	text    string            // for get (command), run, echo, delete (var name)
}

var (
	reLet    = regexp.MustCompile(`^let\s+(\w+)\s*=\s*(.+)$`)
	reDelete = regexp.MustCompile(`^delete\s+\$(\w+)$`)
	reRun    = regexp.MustCompile(`^run\s+(.+)$`)
	reEcho   = regexp.MustCompile(`^echo\s+(.+)$`)
	reVar    = regexp.MustCompile(`\$\{(\w+)\}|\$(\w+)`)
)

var findKeys = map[string]bool{"src": true, "dst": true, "port": true}

// parseScript parses the script text into steps.
func parseScript(text string) ([]step, error) {
	var steps []step
	for n, raw := range strings.Split(text, "\n") {
		lineNo := n + 1
		var line string
		if strings.HasPrefix(strings.TrimLeft(raw, " \t"), "#") {
			line = ""
		} else {
			line = strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		}
		if line == "" {
			continue
		}
		if m := reLet.FindStringSubmatch(line); m != nil {
			name, rest := m[1], strings.TrimSpace(m[2])
			switch {
			case strings.HasPrefix(rest, "find"):
				args := map[string]string{}
				for _, tok := range strings.Fields(rest[4:]) {
					k, v, ok := strings.Cut(tok, "=")
					if !ok || !findKeys[k] || v == "" {
						return nil, verr("line %d: find takes src=, dst= or port=, got %q", lineNo, tok)
					}
					args[k] = v
				}
				if len(args) == 0 {
					return nil, verr("line %d: find needs at least one of src=, dst=, port=", lineNo)
				}
				steps = append(steps, step{line: lineNo, kind: stepFind, name: name, findArg: args})
			case strings.HasPrefix(rest, "get ") || strings.HasPrefix(rest, "show "):
				steps = append(steps, step{line: lineNo, kind: stepGet, name: name, text: rest})
			default:
				return nil, verr("line %d: let takes 'find ...' or 'get ...'", lineNo)
			}
			continue
		}
		if m := reDelete.FindStringSubmatch(line); m != nil {
			steps = append(steps, step{line: lineNo, kind: stepDelete, text: m[1]})
			continue
		}
		if m := reRun.FindStringSubmatch(line); m != nil {
			steps = append(steps, step{line: lineNo, kind: stepRun, text: m[1]})
			continue
		}
		if m := reEcho.FindStringSubmatch(line); m != nil {
			steps = append(steps, step{line: lineNo, kind: stepEcho, text: m[1]})
			continue
		}
		return nil, verr("line %d: unknown statement %q", lineNo, strings.Fields(line)[0])
	}
	return steps, nil
}

// scriptVar is either a list of IDs or a string.
type scriptVar struct {
	ids  []int
	str  string
	list bool
}

func subst(text string, vars map[string]scriptVar, line int) (string, error) {
	var missing string
	out := reVar.ReplaceAllStringFunc(text, func(m string) string {
		sm := reVar.FindStringSubmatch(m)
		name := sm[1]
		if name == "" {
			name = sm[2]
		}
		v, ok := vars[name]
		if !ok {
			if missing == "" {
				missing = name
			}
			return m
		}
		if v.list {
			parts := make([]string, len(v.ids))
			for i, id := range v.ids {
				parts[i] = strconv.Itoa(id)
			}
			return strings.Join(parts, ", ")
		}
		return v.str
	})
	if missing != "" {
		return "", verr("line %d: variable %q is not set", line, missing)
	}
	return out, nil
}

// runScriptHost runs the parsed steps against one open firewall.
func runScriptHost(steps []step, fw *screenos.Firewall, host string) (commands, log []string, err error) {
	vars := map[string]scriptVar{}
	var pols []screenos.Policy
	var svcs []screenos.Service
	var addrs []screenos.Address
	loaded := false
	for _, s := range steps {
		switch s.kind {
		case stepFind:
			if !loaded {
				if pols, err = fw.Policies(); err != nil {
					return nil, nil, verr("%s line %d: %s", host, s.line, truncate(err.Error(), 150))
				}
				svcs, _ = fw.Services()
				addrs, _ = fw.Addresses()
				loaded = true
			}
			rows, ferr := Find(pols, svcs, addrs, s.findArg["src"], s.findArg["dst"], s.findArg["port"])
			if ferr != nil {
				return nil, nil, verr("line %d: %s", s.line, ferr.Error())
			}
			ids := make([]int, len(rows))
			for i, p := range rows {
				ids[i] = p.ID
			}
			vars[s.name] = scriptVar{ids: ids, list: true}
		case stepGet:
			cmd, serr := subst(s.text, vars, s.line)
			if serr != nil {
				return nil, nil, serr
			}
			out, rerr := fw.Run(cmd)
			if rerr != nil {
				return nil, nil, verr("%s line %d: %s", host, s.line, truncate(rerr.Error(), 150))
			}
			vars[s.name] = scriptVar{str: strings.TrimSpace(out)}
		case stepDelete:
			v, ok := vars[s.text]
			if !ok || !v.list {
				return nil, nil, verr("line %d: $%s is not a list of IDs", s.line, s.text)
			}
			for _, id := range v.ids {
				commands = append(commands, screenos.DeletePolicy(id)...)
			}
		case stepRun:
			cmd, serr := subst(s.text, vars, s.line)
			if serr != nil {
				return nil, nil, serr
			}
			commands = append(commands, cmd)
		case stepEcho:
			t, serr := subst(s.text, vars, s.line)
			if serr != nil {
				return nil, nil, serr
			}
			log = append(log, t)
		}
	}
	return commands, log, nil
}

// PlanScript runs the script on each host (reads now, writes queued) and returns
// the plan items and echo lines.
func (o *Ops) PlanScript(text string, hosts []string) ([]PlanItem, []string, error) {
	steps, err := parseScript(text)
	if err != nil {
		return nil, nil, err
	}
	if len(steps) == 0 {
		return nil, nil, verr("script is empty")
	}
	var items []PlanItem
	var logs []string
	for _, h := range hosts {
		e := o.reg.Get(h)
		if e == nil {
			return nil, nil, verr("not loaded: %s", h)
		}
		fw, oerr := screenos.Open(h, e.User, e.Password, 22)
		if oerr != nil {
			return nil, nil, verr("%s: %s", h, truncate(oerr.Error(), 150))
		}
		commands, log, rerr := runScriptHost(steps, fw, h)
		fw.Close()
		if rerr != nil {
			return nil, nil, rerr
		}
		for _, line := range log {
			logs = append(logs, fmt.Sprintf("%s: %s", h, line))
		}
		if len(commands) > 0 {
			items = append(items, PlanItem{Host: h, Commands: commands})
		}
	}
	return items, logs, nil
}

// MakeScriptPlan runs a script and stores a plan; returns "" if nothing queued.
func (o *Ops) MakeScriptPlan(text string, hosts []string) (string, error) {
	if len(hosts) == 0 {
		return "", verr("select at least one firewall")
	}
	items, logs, err := o.PlanScript(text, hosts)
	if err != nil {
		return "", err
	}
	if len(items) == 0 {
		msg := strings.Join(logs, "\n")
		if msg == "" {
			msg = "script queued no commands"
		}
		o.SetMessage(msg)
		return "", nil
	}
	id, err := o.MakePlanItems("Script", items, false)
	if err != nil {
		return "", err
	}
	o.mu.Lock()
	o.CurMessage = strings.Join(logs, "\n")
	o.mu.Unlock()
	return id, nil
}
