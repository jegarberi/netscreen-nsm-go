package fw

import (
	"crypto/rand"
	"encoding/hex"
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
	stepRandomDeviceID
	stepDelete
	stepRun
	stepEcho
	stepIf
	stepForeach
)

// condition is an `if` test: a variable, optionally negated, optionally compared.
type condition struct {
	varName string
	negate  bool
	op      string // "" (truthy), "contains", "==", "!="
	operand string
}

type step struct {
	line     int
	kind     stepKind
	name     string            // for find/get (let target)
	findArg  map[string]string // for find
	text     string            // for get (command), run, echo, delete (var name)
	cond     condition         // for if
	loopVar  string            // for foreach (loop variable)
	listVar  string            // for foreach (source list variable)
	body     []step            // for if/foreach
	elseBody []step            // for if
}

var (
	reLet     = regexp.MustCompile(`^let\s+(\w+)\s*=\s*(.+)$`)
	reDelete  = regexp.MustCompile(`^delete\s+\$(\w+)$`)
	reRun     = regexp.MustCompile(`^run\s+(.+)$`)
	reEcho    = regexp.MustCompile(`^echo\s+(.+)$`)
	reForeach = regexp.MustCompile(`^foreach\s+(\w+)\s+in\s+\$\{?(\w+)\}?$`)
	reVar     = regexp.MustCompile(`\$\{(\w+)\}|\$(\w+)`)
)

var findKeys = map[string]bool{"src": true, "dst": true, "port": true}

// cleanLine strips a comment and surrounding whitespace, matching the original
// (naive) behaviour: a '#' anywhere starts a comment.
func cleanLine(raw string) string {
	if strings.HasPrefix(strings.TrimLeft(raw, " \t"), "#") {
		return ""
	}
	return strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
}

// parseScript parses the script text into a tree of steps.
func parseScript(text string) ([]step, error) {
	lines := strings.Split(text, "\n")
	steps, at, term, err := parseBlock(lines, 0)
	if err != nil {
		return nil, err
	}
	if term != "" {
		return nil, verr("line %d: '%s' without matching if/foreach", at+1, term)
	}
	return steps, nil
}

// parseBlock parses statements from line index i until a bare 'end'/'else' or
// EOF. It returns the steps, the terminator line index (len(lines) at EOF), the
// terminator word ("" at EOF), and any error.
func parseBlock(lines []string, i int) ([]step, int, string, error) {
	var steps []step
	for i < len(lines) {
		lineNo := i + 1
		line := cleanLine(lines[i])
		if line == "" {
			i++
			continue
		}
		if line == "end" || line == "else" {
			return steps, i, line, nil
		}
		switch {
		case strings.HasPrefix(line, "if "):
			cond, err := parseCond(strings.TrimSpace(line[3:]), lineNo)
			if err != nil {
				return nil, 0, "", err
			}
			body, j, term, err := parseBlock(lines, i+1)
			if err != nil {
				return nil, 0, "", err
			}
			st := step{line: lineNo, kind: stepIf, cond: cond, body: body}
			switch term {
			case "else":
				elseBody, k, term2, err := parseBlock(lines, j+1)
				if err != nil {
					return nil, 0, "", err
				}
				if term2 != "end" {
					return nil, 0, "", verr("line %d: 'if' without 'end'", lineNo)
				}
				st.elseBody, i = elseBody, k+1
			case "end":
				i = j + 1
			default:
				return nil, 0, "", verr("line %d: 'if' without 'end'", lineNo)
			}
			steps = append(steps, st)
		case strings.HasPrefix(line, "foreach"):
			m := reForeach.FindStringSubmatch(line)
			if m == nil {
				return nil, 0, "", verr("line %d: foreach syntax is: foreach VAR in $LIST", lineNo)
			}
			body, j, term, err := parseBlock(lines, i+1)
			if err != nil {
				return nil, 0, "", err
			}
			if term != "end" {
				return nil, 0, "", verr("line %d: 'foreach' without 'end'", lineNo)
			}
			steps = append(steps, step{line: lineNo, kind: stepForeach, loopVar: m[1], listVar: m[2], body: body})
			i = j + 1
		default:
			st, err := parseSimple(line, lineNo)
			if err != nil {
				return nil, 0, "", err
			}
			steps = append(steps, st)
			i++
		}
	}
	return steps, len(lines), "", nil
}

// parseSimple parses a non-block statement (let/delete/run/echo).
func parseSimple(line string, lineNo int) (step, error) {
	if m := reLet.FindStringSubmatch(line); m != nil {
		name, rest := m[1], strings.TrimSpace(m[2])
		switch {
		case strings.HasPrefix(rest, "find"):
			args := map[string]string{}
			for _, tok := range strings.Fields(rest[4:]) {
				k, v, ok := strings.Cut(tok, "=")
				if !ok || !findKeys[k] || v == "" {
					return step{}, verr("line %d: find takes src=, dst= or port=, got %q", lineNo, tok)
				}
				args[k] = v
			}
			if len(args) == 0 {
				return step{}, verr("line %d: find needs at least one of src=, dst=, port=", lineNo)
			}
			return step{line: lineNo, kind: stepFind, name: name, findArg: args}, nil
		case strings.HasPrefix(rest, "get ") || strings.HasPrefix(rest, "show "):
			return step{line: lineNo, kind: stepGet, name: name, text: rest}, nil
		case rest == "random_device_id" || strings.HasPrefix(rest, "random_device_id(") || strings.HasPrefix(rest, "random_device_id "):
			arg := strings.TrimSpace(strings.TrimPrefix(rest, "random_device_id"))
			if arg == "" || (strings.HasPrefix(arg, "(") && strings.HasSuffix(arg, ")") && strings.TrimSpace(arg[1:len(arg)-1]) == "") {
				return step{line: lineNo, kind: stepRandomDeviceID, name: name}, nil
			}
			return step{}, verr("line %d: random_device_id() takes no arguments", lineNo)
		default:
			return step{}, verr("line %d: let takes 'find ...', 'get ...' or 'random_device_id()'", lineNo)
		}
	}
	if m := reDelete.FindStringSubmatch(line); m != nil {
		return step{line: lineNo, kind: stepDelete, text: m[1]}, nil
	}
	if m := reRun.FindStringSubmatch(line); m != nil {
		return step{line: lineNo, kind: stepRun, text: m[1]}, nil
	}
	if m := reEcho.FindStringSubmatch(line); m != nil {
		return step{line: lineNo, kind: stepEcho, text: m[1]}, nil
	}
	return step{}, verr("line %d: unknown statement %q", lineNo, strings.Fields(line)[0])
}

// parseCond parses an `if` condition: [not] $var [contains TEXT | == TEXT | != TEXT].
func parseCond(s string, lineNo int) (condition, error) {
	var c condition
	if rest, ok := strings.CutPrefix(s, "not "); ok {
		c.negate = true
		s = strings.TrimSpace(rest)
	}
	if !strings.HasPrefix(s, "$") {
		return condition{}, verr("line %d: if condition must start with $var", lineNo)
	}
	m := reVar.FindStringSubmatch(s)
	if m == nil {
		return condition{}, verr("line %d: if condition must start with $var", lineNo)
	}
	if c.varName = m[1]; c.varName == "" {
		c.varName = m[2]
	}
	rest := strings.TrimSpace(s[len(m[0]):])
	if rest == "" {
		return c, nil // truthiness test
	}
	for _, op := range []string{"contains", "==", "!="} {
		if r, ok := strings.CutPrefix(rest, op); ok {
			c.op = op
			c.operand = strings.Trim(strings.TrimSpace(r), `"`)
			return c, nil
		}
	}
	return condition{}, verr("line %d: if operator must be contains, == or !=", lineNo)
}

// scriptVar is either a list of IDs or a string.
type scriptVar struct {
	ids  []int
	str  string
	list bool
}

// varString renders a variable as text (a list becomes "1, 2, 3").
func varString(v scriptVar) string {
	if !v.list {
		return v.str
	}
	parts := make([]string, len(v.ids))
	for i, id := range v.ids {
		parts[i] = strconv.Itoa(id)
	}
	return strings.Join(parts, ", ")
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
		return varString(v)
	})
	if missing != "" {
		return "", verr("line %d: variable %q is not set", line, missing)
	}
	return out, nil
}

// scriptExec runs parsed steps against one open firewall, accumulating the
// commands to queue and the echo log. find/get/echo and if/foreach conditions
// run now (during preview); delete/run only append to commands.
type scriptExec struct {
	fw       *screenos.Firewall
	host     string
	vars     map[string]scriptVar
	pols     []screenos.Policy
	svcs     []screenos.Service
	addrs    []screenos.Address
	loaded   bool
	commands []string
	log      []string
}

func (ex *scriptExec) ensureLoaded(line int) error {
	if ex.loaded {
		return nil
	}
	var err error
	if ex.pols, err = ex.fw.Policies(); err != nil {
		return verr("%s line %d: %s", ex.host, line, truncate(err.Error(), 150))
	}
	ex.svcs, _ = ex.fw.Services()
	ex.addrs, _ = ex.fw.Addresses()
	ex.loaded = true
	return nil
}

func (ex *scriptExec) eval(c condition, line int) (bool, error) {
	v, ok := ex.vars[c.varName]
	if !ok {
		return false, verr("line %d: variable %q is not set", line, c.varName)
	}
	var res bool
	switch c.op {
	case "":
		res = v.list && len(v.ids) > 0 || !v.list && v.str != ""
	case "contains":
		res = strings.Contains(varString(v), c.operand)
	case "==":
		res = varString(v) == c.operand
	case "!=":
		res = varString(v) != c.operand
	}
	return res != c.negate, nil
}

// randomDeviceID generates a cryptographically random 42-character lowercase
// hex device ID: 20 random bytes (40 hex chars) followed by the trailing 0x00
// byte expected by ScreenOS `set nsm init id` (21 bytes total).
func randomDeviceID() (string, error) {
	b := make([]byte, 21)
	if _, err := rand.Read(b[:20]); err != nil {
		return "", err
	}
	b[20] = 0x00
	return hex.EncodeToString(b), nil
}

// stepsNeedSSH reports whether any step in the script reads live state over SSH.
func stepsNeedSSH(steps []step) bool {
	for _, s := range steps {
		switch s.kind {
		case stepFind, stepGet:
			return true
		case stepIf:
			if stepsNeedSSH(s.body) || stepsNeedSSH(s.elseBody) {
				return true
			}
		case stepForeach:
			if stepsNeedSSH(s.body) {
				return true
			}
		}
	}
	return false
}

func (ex *scriptExec) run(steps []step) error {
	for _, s := range steps {
		switch s.kind {
		case stepFind:
			if err := ex.ensureLoaded(s.line); err != nil {
				return err
			}
			rows, ferr := Find(ex.pols, ex.svcs, ex.addrs, s.findArg["src"], s.findArg["dst"], s.findArg["port"])
			if ferr != nil {
				return verr("line %d: %s", s.line, ferr.Error())
			}
			ids := make([]int, len(rows))
			for i, p := range rows {
				ids[i] = p.ID
			}
			ex.vars[s.name] = scriptVar{ids: ids, list: true}
		case stepGet:
			cmd, err := subst(s.text, ex.vars, s.line)
			if err != nil {
				return err
			}
			out, rerr := ex.fw.Run(cmd)
			if rerr != nil {
				return verr("%s line %d: %s", ex.host, s.line, truncate(rerr.Error(), 150))
			}
			ex.vars[s.name] = scriptVar{str: strings.TrimSpace(out)}
		case stepRandomDeviceID:
			id, err := randomDeviceID()
			if err != nil {
				return verr("line %d: random_device_id: %s", s.line, err.Error())
			}
			ex.vars[s.name] = scriptVar{str: id}
		case stepDelete:
			v, ok := ex.vars[s.text]
			if !ok || !v.list {
				return verr("line %d: $%s is not a list of IDs", s.line, s.text)
			}
			for _, id := range v.ids {
				ex.commands = append(ex.commands, screenos.DeletePolicy(id)...)
			}
		case stepRun:
			cmd, err := subst(s.text, ex.vars, s.line)
			if err != nil {
				return err
			}
			ex.commands = append(ex.commands, cmd)
		case stepEcho:
			t, err := subst(s.text, ex.vars, s.line)
			if err != nil {
				return err
			}
			ex.log = append(ex.log, t)
		case stepIf:
			ok, err := ex.eval(s.cond, s.line)
			if err != nil {
				return err
			}
			body := s.body
			if !ok {
				body = s.elseBody
			}
			if err := ex.run(body); err != nil {
				return err
			}
		case stepForeach:
			v, ok := ex.vars[s.listVar]
			if !ok || !v.list {
				return verr("line %d: $%s is not a list to iterate", s.line, s.listVar)
			}
			for _, id := range v.ids {
				ex.vars[s.loopVar] = scriptVar{str: strconv.Itoa(id)}
				if err := ex.run(s.body); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// runScriptHost runs the parsed steps against one open firewall.
func runScriptHost(steps []step, fw *screenos.Firewall, host string) (commands, log []string, err error) {
	ex := &scriptExec{fw: fw, host: host, vars: map[string]scriptVar{}}
	if err := ex.run(steps); err != nil {
		return nil, nil, err
	}
	return ex.commands, ex.log, nil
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
	needSSH := stepsNeedSSH(steps)
	for _, h := range hosts {
		e := o.reg.Get(h)
		if e == nil {
			return nil, nil, verr("not loaded: %s", h)
		}
		var dev *screenos.Firewall
		if needSSH {
			var oerr error
			dev, oerr = screenos.Open(h, e.User, e.Password, 22)
			if oerr != nil {
				return nil, nil, verr("%s: %s", h, truncate(oerr.Error(), 150))
			}
		}
		commands, log, rerr := runScriptHost(steps, dev, h)
		if dev != nil {
			dev.Close()
		}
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
