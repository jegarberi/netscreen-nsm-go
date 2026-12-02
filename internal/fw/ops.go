package fw

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"juniper/internal/screenos"
)

// ValidationError marks bad user input.
type ValidationError struct{ msg string }

func (e ValidationError) Error() string { return e.msg }

func verr(format string, a ...any) error { return ValidationError{fmt.Sprintf(format, a...)} }

// Actions maps an action key to its label, in display order.
var Actions = []struct{ Key, Label string }{
	{"backup", "Backup configuration (get config)"},
	{"address_add", "Address: create"},
	{"address_modify", "Address: modify (replace IP/mask)"},
	{"address_delete", "Address: delete"},
	{"service_add", "Service object: create"},
	{"service_modify", "Service object: modify"},
	{"service_delete", "Service object: delete"},
	{"addrgroup_add", "Address group: create"},
	{"addrgroup_modify", "Address group: modify"},
	{"addrgroup_delete", "Address group: delete"},
	{"svcgroup_add", "Service group: create"},
	{"svcgroup_modify", "Service group: modify"},
	{"svcgroup_delete", "Service group: delete"},
	{"policy_add", "Policy: create"},
	{"policy_modify", "Policy: modify (preserve ID)"},
	{"policy_enable", "Policy: enable by ID"},
	{"policy_disable", "Policy: disable by ID"},
	{"policy_delete", "Policy: delete by ID"},
	{"policy_select_delete", "Policy: delete all matching filters (zone, action, text)"},
	{"raw", "Raw CLI commands (one per line)"},
}

func actionLabel(key string) string {
	for _, a := range Actions {
		if a.Key == key {
			return a.Label
		}
	}
	return ""
}

func isAction(key string) bool { return actionLabel(key) != "" }

// Fields is the operations form input.
type Fields map[string]string

func (f Fields) get(k string) string { return strings.TrimSpace(f[k]) }

func (f Fields) need(names ...string) error {
	for _, n := range names {
		if strings.TrimSpace(f[n]) == "" {
			return verr("'%s' is required", n)
		}
	}
	return nil
}

// validateSafe rejects characters that could inject extra CLI commands or break
// quoting (newlines and double quotes) in every field except "raw" (one command
// per line) and "members" (split on commas/newlines).
func (f Fields) validateSafe() error {
	for k, v := range f {
		if k == "raw" {
			continue
		}
		if k != "members" && strings.ContainsAny(v, "\r\n") {
			return verr("field %q must not contain a newline", k)
		}
		if strings.Contains(v, `"`) {
			return verr("field %q must not contain a double quote", k)
		}
	}
	return nil
}

func validIPv4(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4()
}

func atoiField(v, label string) (int, error) {
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, verr("%s must be a number: %q", label, v)
	}
	return n, nil
}

// policyCommands creates a policy with every given object: the first of each on
// the 'set policy' line, the rest in its sub-context, then the disable if asked.
func policyCommands(id int, name, fz, tz string, srcs, dsts, svcs []string, action string, log, top, disabled bool) []string {
	cmds := screenos.AddPolicyFull(id, name, fz, tz, srcs[0], dsts[0], svcs[0], action, log, top, false)
	cmds = append(cmds, screenos.PolicyMembers(id, srcs[1:], dsts[1:], svcs[1:])...)
	if disabled && id > 0 {
		cmds = append(cmds, screenos.SetPolicyEnabled(id, false)...)
	}
	return cmds
}

// policyArgs reads the policy fields. Source, destination and service may each
// list several objects separated by commas.
func (f Fields) policyArgs() (fromZone, toZone string, srcs, dsts, services []string, action string, log, top bool, err error) {
	if err = f.need("from_zone", "to_zone", "src", "dst", "service", "pol_action"); err != nil {
		return
	}
	action = strings.ToLower(f.get("pol_action"))
	switch action {
	case "permit", "deny", "reject", "tunnel":
	default:
		err = verr("policy action must be permit, deny, reject or tunnel")
		return
	}
	srcs, dsts, services = splitMembers(f["src"]), splitMembers(f["dst"]), splitMembers(f["service"])
	if len(srcs) == 0 || len(dsts) == 0 || len(services) == 0 {
		err = verr("source, destination and service each need at least one name")
		return
	}
	return f.get("from_zone"), f.get("to_zone"), srcs, dsts, services,
		action, f["log"] != "", f.get("position") == "top", nil
}

func resolveIPAndMask(rawIP, rawMask string) (ip, mask string, err error) {
	rawIP = strings.TrimSpace(rawIP)
	rawMask = strings.TrimSpace(rawMask)
	if strings.Contains(rawIP, "/") {
		pfx, perr := netip.ParsePrefix(rawIP)
		if perr != nil || !pfx.Addr().Is4() {
			return "", "", verr("address must be a valid IPv4 address or CIDR: %q", rawIP)
		}
		return pfx.Addr().String(), prefixToMask(pfx.Bits()), nil
	}
	if !validIPv4(rawIP) {
		return "", "", verr("address must be an IPv4 address: %q", rawIP)
	}
	if rawMask == "" {
		return "", "", verr("'mask' is required (or use CIDR like %s/24)", rawIP)
	}
	if strings.HasPrefix(rawMask, "/") {
		bits, berr := strconv.Atoi(strings.TrimPrefix(rawMask, "/"))
		if berr != nil || bits < 0 || bits > 32 {
			return "", "", verr("invalid prefix length: %q", rawMask)
		}
		return rawIP, prefixToMask(bits), nil
	}
	if !validIPv4(rawMask) {
		return "", "", verr("mask must be dotted form like 255.255.255.0: %q", rawMask)
	}
	return rawIP, rawMask, nil
}

func normalizePortRange(raw, defaultRange, label string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return defaultRange, nil
	}
	loStr, hiStr := s, s
	if a, b, ok := strings.Cut(s, "-"); ok {
		loStr, hiStr = strings.TrimSpace(a), strings.TrimSpace(b)
	} else if a, b, ok := strings.Cut(s, "/"); ok {
		loStr, hiStr = strings.TrimSpace(a), strings.TrimSpace(b)
	}
	lo, err := strconv.Atoi(loStr)
	if err != nil || lo < 0 || lo > 65535 {
		return "", verr("%s port must be 0-65535: %q", label, raw)
	}
	hi, err := strconv.Atoi(hiStr)
	if err != nil || hi < 0 || hi > 65535 || hi < lo {
		return "", verr("%s port range invalid: %q", label, raw)
	}
	return fmt.Sprintf("%d-%d", lo, hi), nil
}

func validateProto(raw string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	switch p {
	case "tcp", "udp", "icmp":
		return p, nil
	}
	n, err := strconv.Atoi(p)
	if err == nil && n >= 1 && n <= 255 {
		return strconv.Itoa(n), nil
	}
	return "", verr("protocol must be tcp, udp, icmp, or IP protocol number 1-255: %q", raw)
}

func splitMembers(raw string) []string {
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' || r == ';' }) {
		m := strings.TrimSpace(part)
		if m != "" && !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

// BuildCommands returns the CLI commands for one device for a non-placeholder,
// non-filtered action.
func BuildCommands(action string, f Fields) ([]string, error) {
	switch action {
	case "backup":
		return []string{"get config"}, nil
	case "address_add", "address_modify":
		if err := f.need("zone", "name", "ip"); err != nil {
			return nil, err
		}
		ip, mask, err := resolveIPAndMask(f.get("ip"), f.get("mask"))
		if err != nil {
			return nil, err
		}
		add := screenos.AddAddressWithComment(f.get("zone"), f.get("name"), ip, mask, f.get("comment"))
		if action == "address_modify" {
			return append(screenos.DeleteAddress(f.get("zone"), f.get("name")), add...), nil
		}
		return add, nil
	case "address_delete":
		if err := f.need("zone", "name"); err != nil {
			return nil, err
		}
		return screenos.DeleteAddress(f.get("zone"), f.get("name")), nil
	case "service_add", "service_modify":
		if err := f.need("name", "proto"); err != nil {
			return nil, err
		}
		proto, err := validateProto(f.get("proto"))
		if err != nil {
			return nil, err
		}
		srcPort, dstPort := "", ""
		if proto == "tcp" || proto == "udp" {
			if srcPort, err = normalizePortRange(f.get("src_port"), "0-65535", "src"); err != nil {
				return nil, err
			}
			if dstPort, err = normalizePortRange(f.get("dst_port"), "0-65535", "dst"); err != nil {
				return nil, err
			}
		}
		add := screenos.AddService(f.get("name"), proto, srcPort, dstPort)
		if action == "service_modify" {
			return append(screenos.DeleteService(f.get("name")), add...), nil
		}
		return add, nil
	case "service_delete":
		if err := f.need("name"); err != nil {
			return nil, err
		}
		return screenos.DeleteService(f.get("name")), nil
	case "addrgroup_add", "addrgroup_modify":
		if err := f.need("zone", "name"); err != nil {
			return nil, err
		}
		members := splitMembers(f["members"])
		add := screenos.AddAddressGroup(f.get("zone"), f.get("name"), members, f.get("comment"))
		if action == "addrgroup_modify" {
			return append(screenos.DeleteAddressGroup(f.get("zone"), f.get("name")), add...), nil
		}
		return add, nil
	case "addrgroup_delete":
		if err := f.need("zone", "name"); err != nil {
			return nil, err
		}
		return screenos.DeleteAddressGroup(f.get("zone"), f.get("name")), nil
	case "svcgroup_add", "svcgroup_modify":
		if err := f.need("name"); err != nil {
			return nil, err
		}
		members := splitMembers(f["members"])
		add := screenos.AddServiceGroup(f.get("name"), members, f.get("comment"))
		if action == "svcgroup_modify" {
			return append(screenos.DeleteServiceGroup(f.get("name")), add...), nil
		}
		return add, nil
	case "svcgroup_delete":
		if err := f.need("name"); err != nil {
			return nil, err
		}
		return screenos.DeleteServiceGroup(f.get("name")), nil
	case "policy_add":
		fz, tz, srcs, dsts, svcs, act, log, top, err := f.policyArgs()
		if err != nil {
			return nil, err
		}
		pid := 0
		if rawID := f.get("policy_id"); rawID != "" {
			if pid, err = atoiField(rawID, "policy_id"); err != nil || pid <= 0 {
				if err == nil {
					err = verr("policy_id must be a positive number")
				}
				return nil, err
			}
		}
		if f["disabled"] != "" && pid == 0 {
			return nil, verr("specify a policy ID to create a policy in disabled state (or disable it after creation)")
		}
		if pid == 0 && (len(srcs) > 1 || len(dsts) > 1 || len(svcs) > 1) {
			return nil, verr("specify a policy ID to create a policy with several sources, destinations or services")
		}
		return policyCommands(pid, f.get("pol_name"), fz, tz, srcs, dsts, svcs, act, log, top, f["disabled"] != ""), nil
	case "policy_modify":
		if err := f.need("policy_id"); err != nil {
			return nil, err
		}
		pid, err := atoiField(f.get("policy_id"), "policy_id")
		if err != nil || pid <= 0 {
			if err == nil {
				err = verr("policy_id must be a positive number")
			}
			return nil, err
		}
		fz, tz, srcs, dsts, svcs, act, log, _, err := f.policyArgs()
		if err != nil {
			return nil, err
		}
		return append(screenos.DeletePolicy(pid),
			policyCommands(pid, f.get("pol_name"), fz, tz, srcs, dsts, svcs, act, log, false, f["disabled"] != "")...), nil
	case "policy_enable", "policy_disable":
		if err := f.need("policy_id"); err != nil {
			return nil, err
		}
		pid, err := atoiField(f.get("policy_id"), "policy_id")
		if err != nil || pid <= 0 {
			if err == nil {
				err = verr("policy_id must be a positive number")
			}
			return nil, err
		}
		return screenos.SetPolicyEnabled(pid, action == "policy_enable"), nil
	case "policy_delete":
		if err := f.need("policy_id"); err != nil {
			return nil, err
		}
		pid, err := atoiField(f.get("policy_id"), "policy_id")
		if err != nil {
			return nil, err
		}
		return screenos.DeletePolicy(pid), nil
	case "raw":
		var cmds []string
		for _, ln := range strings.Split(f["raw"], "\n") {
			ln = strings.TrimSpace(ln)
			if ln != "" && !strings.HasPrefix(ln, "#") {
				cmds = append(cmds, ln)
			}
		}
		if len(cmds) == 0 {
			return nil, verr("raw commands are empty")
		}
		return cmds, nil
	}
	return nil, verr("unknown action %q", action)
}

var placeholderRe = regexp.MustCompile(`\{(ip|net|mask|cidr):([^{}]+)\}`)

// hasPlaceholder reports whether any field uses a local-network placeholder.
func hasPlaceholder(f Fields) bool {
	for _, v := range f {
		if placeholderRe.MatchString(v) {
			return true
		}
	}
	return false
}

func localIface(ifaces []screenos.Interface, key, host string) (screenos.Interface, error) {
	var addressed, zoned []screenos.Interface
	for _, i := range ifaces {
		if i.IP == "0.0.0.0/0" {
			continue
		}
		addressed = append(addressed, i)
		if strings.EqualFold(i.Name, key) {
			return i, nil
		}
		if strings.EqualFold(i.Zone, key) {
			zoned = append(zoned, i)
		}
	}
	if len(zoned) == 1 {
		return zoned[0], nil
	}
	if len(zoned) == 0 {
		return screenos.Interface{}, verr("%s: no addressed interface or zone named %q", host, key)
	}
	names := make([]string, len(zoned))
	for i, z := range zoned {
		names[i] = z.Name
	}
	return screenos.Interface{}, verr("%s: zone %q has %d addressed interfaces (%s); use an interface name",
		host, key, len(zoned), strings.Join(names, ", "))
}

// expandPlaceholders replaces every placeholder in the fields with this device's
// own interface values.
func expandPlaceholders(f Fields, ifaces []screenos.Interface, host string) (Fields, error) {
	out := Fields{}
	var firstErr error
	for k, v := range f {
		if v == "" {
			out[k] = v
			continue
		}
		out[k] = placeholderRe.ReplaceAllStringFunc(v, func(m string) string {
			sub := placeholderRe.FindStringSubmatch(m)
			kind, key := sub[1], strings.TrimSpace(sub[2])
			iface, err := localIface(ifaces, key, host)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return m
			}
			pfx, err := netip.ParsePrefix(iface.IP)
			if err != nil || !pfx.Addr().Is4() || pfx.Bits() < 0 || pfx.Bits() > 32 {
				if firstErr == nil {
					firstErr = verr("%s: interface %q is not an IPv4 network", host, iface.IP)
				}
				return m
			}
			switch kind {
			case "ip":
				return pfx.Addr().String()
			case "net":
				return pfx.Masked().Addr().String()
			case "mask":
				return prefixToMask(pfx.Bits())
			case "cidr":
				return pfx.Masked().String()
			}
			return m
		})
	}
	return out, firstErr
}

func prefixToMask(bits int) string {
	if bits < 0 || bits > 32 {
		return "" // guarded: avoids a negative/oversized shift panic
	}
	var m uint32 = 0xFFFFFFFF << (32 - bits)
	return fmt.Sprintf("%d.%d.%d.%d", byte(m>>24), byte(m>>16), byte(m>>8), byte(m))
}

// MatchPolicies returns the policies matching every non-empty filter. At least
// one filter is required.
func MatchPolicies(pols []screenos.Policy, fromZone, toZone, action, text string) ([]screenos.Policy, error) {
	if strings.TrimSpace(fromZone) == "" && strings.TrimSpace(toZone) == "" &&
		strings.TrimSpace(action) == "" && strings.TrimSpace(text) == "" {
		return nil, verr("give at least one filter: from zone, to zone, policy action or text")
	}
	var out []screenos.Policy
	for _, p := range pols {
		if fz := strings.TrimSpace(fromZone); fz != "" && !strings.EqualFold(p.From, fz) {
			continue
		}
		if tz := strings.TrimSpace(toZone); tz != "" && !strings.EqualFold(p.To, tz) {
			continue
		}
		if a := strings.TrimSpace(action); a != "" && !strings.EqualFold(p.Action, a) {
			continue
		}
		if t := strings.TrimSpace(text); t != "" &&
			!strings.Contains(strings.ToLower(p.SrcText()+" "+p.DstText()+" "+p.ServiceText()), strings.ToLower(t)) {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

// PlanItem is the commands for one device within a plan.
type PlanItem struct {
	Host     string
	Commands []string
}

// Plan is a stored, one-time set of commands to apply.
type Plan struct {
	ID      string
	Created time.Time
	Action  string
	Label   string
	Items   []PlanItem
	Save    bool
}

// Result is the outcome of applying a plan to one device.
type Result struct {
	Host, Output, Error, Backup string
	OK                          bool
}

// Ops holds the operations state: plans, per-firewall staged changes, and the
// current preview/results. Backups live in the database, not in memory.
type Ops struct {
	mu     sync.Mutex
	reg    *Registry
	db     *DB
	plans  map[string]*Plan
	staged map[string][]StagedChange
	// Current preview/results shown on the page.
	CurPlan    string
	CurMessage string
	CurResults []Result

	// Optional hooks for offline unit tests (nil uses real SSH operations).
	applyItemHook     func(plan *Plan, item PlanItem) Result
	refreshDeviceHook func(mon *Monitor, host string) (RefreshResult, error)
	pushStagedHook    func(mon *Monitor, host string, save bool) (*Result, error)
	pushActionHook    func(mon *Monitor, host, action string, f Fields, save bool) (*Result, error)
	runScriptHostHook func(host string) (commands, log []string, err error)
	readAlignHostHook func(host string) (DeviceAlign, error)
}

const planTTL = 900 * time.Second

// NewOps returns an operations manager bound to a registry and database.
func NewOps(reg *Registry, db *DB) *Ops {
	return &Ops{
		reg:    reg,
		db:     db,
		plans:  map[string]*Plan{},
		staged: map[string][]StagedChange{},
	}
}

func (o *Ops) expire() {
	now := time.Now()
	for k, p := range o.plans {
		if now.Sub(p.Created) > planTTL {
			delete(o.plans, k)
		}
	}
}

func planID() string { return strconv.FormatInt(time.Now().UnixNano(), 36) + randShort() }

// MakePlan validates and stores a plan for the given action, fields and hosts.
func (o *Ops) MakePlan(action string, f Fields, hosts []string, save bool) error {
	if !isAction(action) {
		return verr("unknown action %q", action)
	}
	if len(hosts) == 0 {
		return verr("select at least one firewall")
	}
	if err := f.validateSafe(); err != nil {
		return err
	}
	for _, h := range hosts {
		if o.reg.Get(h) == nil {
			return verr("not loaded: %s", h)
		}
	}
	var items []PlanItem
	switch {
	case action == "policy_select_delete":
		it, err := o.filteredDeleteItems(f, hosts)
		if err != nil {
			return err
		}
		items = it
	case hasPlaceholder(f):
		for _, h := range hosts {
			ifaces, err := o.deviceInterfaces(h)
			if err != nil {
				return err
			}
			ef, err := expandPlaceholders(f, ifaces, h)
			if err != nil {
				return err
			}
			cmds, err := BuildCommands(action, ef)
			if err != nil {
				return err
			}
			items = append(items, PlanItem{Host: h, Commands: cmds})
		}
	default:
		cmds, err := BuildCommands(action, f)
		if err != nil {
			return err
		}
		for _, h := range hosts {
			items = append(items, PlanItem{Host: h, Commands: append([]string{}, cmds...)})
		}
	}
	o.store(action, actionLabel(action), items, save && action != "backup")
	return nil
}

// MakePlanItems stores a plan with per-device commands (cleanup, alignment, script).
func (o *Ops) MakePlanItems(label string, items []PlanItem, save bool) (string, error) {
	for _, it := range items {
		if o.reg.Get(it.Host) == nil {
			return "", verr("not loaded: %s", it.Host)
		}
		if len(it.Commands) == 0 {
			return "", verr("nothing to do")
		}
	}
	if len(items) == 0 {
		return "", verr("nothing to do")
	}
	return o.store("custom", label, items, save), nil
}

func (o *Ops) store(action, label string, items []PlanItem, save bool) string {
	id := planID()
	o.mu.Lock()
	defer o.mu.Unlock()
	o.expire()
	o.plans[id] = &Plan{ID: id, Created: time.Now(), Action: action, Label: label, Items: items, Save: save}
	o.CurPlan, o.CurMessage, o.CurResults = id, "", nil
	return id
}

func (o *Ops) deviceInterfaces(host string) ([]screenos.Interface, error) {
	e := o.reg.Get(host)
	if e == nil {
		return nil, verr("not loaded: %s", host)
	}
	fw, err := screenos.Open(host, e.User, e.Password, 22)
	if err != nil {
		return nil, verr("%s: could not read interfaces for placeholders: %s", host, truncate(err.Error(), 150))
	}
	defer fw.Close()
	ifaces, err := fw.Interfaces()
	if err != nil {
		return nil, verr("%s: could not read interfaces for placeholders: %s", host, truncate(err.Error(), 150))
	}
	return ifaces, nil
}

func (o *Ops) filteredDeleteItems(f Fields, hosts []string) ([]PlanItem, error) {
	var items []PlanItem
	for _, h := range hosts {
		e := o.reg.Get(h)
		if e == nil {
			return nil, verr("not loaded: %s", h)
		}
		fw, err := screenos.Open(h, e.User, e.Password, 22)
		if err != nil {
			return nil, verr("%s: could not read policies: %s", h, truncate(err.Error(), 150))
		}
		pols, perr := fw.Policies()
		fw.Close()
		if perr != nil {
			return nil, verr("%s: could not read policies: %s", h, truncate(perr.Error(), 150))
		}
		matches, err := MatchPolicies(pols, f.get("from_zone"), f.get("to_zone"), f.get("pol_action"), f.get("match_text"))
		if err != nil {
			return nil, err
		}
		if len(matches) > 0 {
			var cmds []string
			for _, p := range matches {
				cmds = append(cmds, screenos.DeletePolicy(p.ID)...)
			}
			items = append(items, PlanItem{Host: h, Commands: cmds})
		}
	}
	if len(items) == 0 {
		return nil, verr("no policy matches the filter on the selected firewalls")
	}
	return items, nil
}

// takePlan atomically validates and consumes a stored plan by ID.
func (o *Ops) takePlan(id string) (*Plan, error) {
	o.mu.Lock()
	o.expire()
	plan := o.plans[id]
	delete(o.plans, id)
	o.mu.Unlock()
	if plan == nil {
		return nil, verr("plan not found or expired; make a new preview")
	}
	return plan, nil
}

// applyPlanItem executes one PlanItem over SSH (or via test hook) and records
// the outcome in history.
func (o *Ops) applyPlanItem(plan *Plan, item PlanItem) Result {
	o.mu.Lock()
	hook := o.applyItemHook
	o.mu.Unlock()
	if hook != nil {
		return hook(plan, item)
	}
	res := Result{Host: item.Host, OK: true}
	e := o.reg.Get(item.Host)
	if e == nil {
		res.OK, res.Error = false, "firewall no longer loaded"
		return res
	}
	fw, err := screenos.Open(item.Host, e.User, e.Password, 22)
	if err != nil {
		res.OK, res.Error = false, truncate(err.Error(), 300)
	} else {
		if plan.Action == "backup" {
			text, cerr := fw.Config()
			if cerr != nil {
				res.OK, res.Error = false, truncate(cerr.Error(), 300)
			} else if o.db != nil {
				// Stored in SQLite; the download link uses the row ID, so there is
				// no unbounded in-memory backup map.
				res.Backup = strconv.FormatInt(o.db.SaveBackup(item.Host, nil, text), 10)
				res.Output = fmt.Sprintf("%d characters", len(text))
			} else {
				res.Output = fmt.Sprintf("%d characters (not stored: no database)", len(text))
			}
		} else {
			out, aerr := fw.Apply(item.Commands)
			var lines []string
			for _, r := range out {
				if r.Output != "" {
					lines = append(lines, r.Output)
				}
			}
			res.Output = strings.Join(lines, "\n")
			if aerr != nil {
				res.OK, res.Error = false, truncate(aerr.Error(), 300)
			} else if plan.Save {
				if _, serr := fw.SaveConfig(); serr != nil {
					res.OK, res.Error = false, "commands applied but save failed: "+truncate(serr.Error(), 250)
				} else {
					res.Output += "\n(saved)"
				}
			}
		}
		fw.Close()
	}
	output := res.Output
	if res.Backup != "" {
		output += "\nbackup id " + res.Backup
	}
	if o.db != nil {
		o.db.Record(res.Host, plan.Action, plan.Label, item.Commands, res.OK, output, res.Error)
	}
	return res
}

func (o *Ops) finishApply(plan *Plan, results []Result) string {
	okCount := 0
	for _, r := range results {
		if r.OK {
			okCount++
		}
	}
	msg := fmt.Sprintf("%s: %d/%d ok", plan.Label, okCount, len(results))
	o.mu.Lock()
	o.CurPlan = ""
	o.CurMessage = msg
	o.CurResults = results
	o.mu.Unlock()
	return msg
}

// Apply runs the stored plan once and records each result in the database.
func (o *Ops) Apply(id string) error {
	plan, err := o.takePlan(id)
	if err != nil {
		return err
	}
	results := make([]Result, len(plan.Items))
	for i, item := range plan.Items {
		results[i] = o.applyPlanItem(plan, item)
	}
	o.finishApply(plan, results)
	return nil
}

// Plan returns the stored plan by ID (for rendering a preview).
func (o *Ops) Plan(id string) *Plan {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.plans[id]
}

// SetMessage sets the current status message and clears any plan/results.
func (o *Ops) SetMessage(msg string) {
	o.mu.Lock()
	o.CurPlan, o.CurMessage, o.CurResults = "", msg, nil
	o.mu.Unlock()
}

// SetPlanMessage sets the status message while keeping the current plan preview,
// so a summary (e.g. the ID-alignment summary) shows alongside the plan to apply.
func (o *Ops) SetPlanMessage(msg string) {
	o.mu.Lock()
	o.CurMessage = msg
	o.mu.Unlock()
}

// Snapshot returns the current preview/results under the lock.
func (o *Ops) Snapshot() (planID, message string, plan *Plan, results []Result) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.CurPlan, o.CurMessage, o.plans[o.CurPlan], append([]Result{}, o.CurResults...)
}
