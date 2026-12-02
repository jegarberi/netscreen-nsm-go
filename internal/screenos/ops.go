package screenos

import (
	"fmt"
	"regexp"
	"strings"
)

// Firewall is one device: an open CLI session plus typed reads and writes.
type Firewall struct {
	Host string
	c    *Client
}

// Open connects to a device over SSH.
func Open(host, user, password string, port int) (*Firewall, error) {
	c, err := Connect(host, user, password, port)
	if err != nil {
		return nil, err
	}
	return &Firewall{Host: host, c: c}, nil
}

// Close ends the session.
func (f *Firewall) Close() error { return f.c.Close() }

// Run runs one CLI command.
func (f *Firewall) Run(cmd string) (string, error) { return f.c.Run(cmd) }

// System returns 'get system'.
func (f *Firewall) System() (string, error) { return f.c.Run("get system") }

// Config returns 'get config' (the running config).
func (f *Firewall) Config() (string, error) { return f.c.Run("get config") }

// SavedConfig returns 'get config saved' (the config persisted in flash).
func (f *Firewall) SavedConfig() (string, error) { return f.c.Run("get config saved") }

// Routes returns 'get route'.
func (f *Firewall) Routes() (string, error) { return f.c.Run("get route") }

// Admins returns 'get admin'.
func (f *Firewall) Admins() (string, error) { return f.c.Run("get admin") }

// Interfaces reads and parses 'get interface'.
func (f *Firewall) Interfaces() ([]Interface, error) {
	out, err := f.c.Run("get interface")
	if err != nil {
		return nil, err
	}
	return ParseInterfaces(out), nil
}

// Policies reads 'get policy all' with the full names from 'get config'.
func (f *Firewall) Policies() ([]Policy, error) {
	cfg, _ := f.Config() // without it the table's cut names are still better than nothing
	return f.PoliciesWithConfig(cfg)
}

// PoliciesWithConfig is Policies for a caller that already read 'get config'.
func (f *Firewall) PoliciesWithConfig(cfg string) ([]Policy, error) {
	out, err := f.c.Run("get policy all")
	if err != nil {
		return nil, err
	}
	return MergePolicyConfig(ParsePolicies(out), cfg), nil
}

// Addresses reads and parses 'get address'.
func (f *Firewall) Addresses() ([]Address, error) {
	out, err := f.c.Run("get address")
	if err != nil {
		return nil, err
	}
	return ParseAddresses(out), nil
}

// Services reads and parses 'get service'.
func (f *Firewall) Services() ([]Service, error) {
	out, err := f.c.Run("get service")
	if err != nil {
		return nil, err
	}
	return ParseServices(out), nil
}

var rejectRe = regexp.MustCompile(`(?i)\b(error|unknown|invalid|not allowed|denied)\b`)

// ApplyResult is the output of running one command.
type ApplyResult struct {
	Command, Output string
}

// Apply runs commands in order, stopping at the first the device rejects.
func (f *Firewall) Apply(commands []string) ([]ApplyResult, error) {
	var results []ApplyResult
	for _, cmd := range commands {
		out, err := f.c.Run(cmd)
		if err != nil {
			return results, err
		}
		results = append(results, ApplyResult{Command: cmd, Output: out})
		if rejectRe.MatchString(out) {
			return results, fmt.Errorf("device rejected %q: %s", cmd, out)
		}
	}
	return results, nil
}

// SaveConfig writes the running config to flash. It returns an error if the
// device rejects the command.
func (f *Firewall) SaveConfig() (string, error) {
	out, err := f.c.Run("save config")
	if err != nil {
		return out, err
	}
	if rejectRe.MatchString(out) {
		return out, fmt.Errorf("device rejected save: %s", out)
	}
	return out, nil
}

// ---- command builders (return CLI command lists; no exit, which logs the admin out) ----

func needQuote(s string) bool { return strings.ContainsAny(s, " \t") }

func quoteName(s string) string {
	if needQuote(s) {
		return `"` + s + `"`
	}
	return s
}

// AddAddress builds the command to create an address object.
func AddAddress(zone, name, ip, mask string) []string {
	return AddAddressWithComment(zone, name, ip, mask, "")
}

// AddAddressWithComment builds the command to create an address object with an optional comment.
func AddAddressWithComment(zone, name, ip, mask, comment string) []string {
	cmd := fmt.Sprintf(`set address "%s" "%s" %s %s`, zone, name, ip, mask)
	if comment != "" {
		cmd += fmt.Sprintf(` "%s"`, comment)
	}
	return []string{cmd}
}

// DeleteAddress builds the command to delete an address object.
func DeleteAddress(zone, name string) []string {
	return []string{fmt.Sprintf(`unset address "%s" "%s"`, zone, name)}
}

// AddService builds the command to create a custom service object.
// For tcp/udp, srcPort and dstPort are "lo-hi" ranges (e.g. "0-65535", "8080-8080").
// For icmp or numeric IP protocols (1-255), ports are omitted.
func AddService(name, proto, srcPort, dstPort string) []string {
	p := strings.ToLower(strings.TrimSpace(proto))
	if p == "tcp" || p == "udp" {
		if srcPort == "" {
			srcPort = "0-65535"
		}
		if dstPort == "" {
			dstPort = "0-65535"
		}
		return []string{fmt.Sprintf(`set service "%s" protocol %s src-port %s dst-port %s`, name, p, srcPort, dstPort)}
	}
	return []string{fmt.Sprintf(`set service "%s" protocol %s`, name, p)}
}

// DeleteService builds the command to delete a custom service object.
func DeleteService(name string) []string {
	return []string{fmt.Sprintf(`unset service "%s"`, name)}
}

// AddAddressGroup builds commands to create an address group in zone with optional
// comment and member address names.
func AddAddressGroup(zone, name string, members []string, comment string) []string {
	cmds := []string{fmt.Sprintf(`set group address "%s" "%s"`, zone, name)}
	if comment != "" {
		cmds = append(cmds, fmt.Sprintf(`set group address "%s" "%s" comment "%s"`, zone, name, comment))
	}
	for _, m := range members {
		m = strings.TrimSpace(m)
		if m != "" {
			cmds = append(cmds, fmt.Sprintf(`set group address "%s" "%s" add "%s"`, zone, name, m))
		}
	}
	return cmds
}

// DeleteAddressGroup builds the command to delete an address group.
func DeleteAddressGroup(zone, name string) []string {
	return []string{fmt.Sprintf(`unset group address "%s" "%s"`, zone, name)}
}

// AddServiceGroup builds commands to create a service group with optional
// comment and member service names.
func AddServiceGroup(name string, members []string, comment string) []string {
	cmds := []string{fmt.Sprintf(`set group service "%s"`, name)}
	if comment != "" {
		cmds = append(cmds, fmt.Sprintf(`set group service "%s" comment "%s"`, name, comment))
	}
	for _, m := range members {
		m = strings.TrimSpace(m)
		if m != "" {
			cmds = append(cmds, fmt.Sprintf(`set group service "%s" add "%s"`, name, m))
		}
	}
	return cmds
}

// DeleteServiceGroup builds the command to delete a custom service group.
func DeleteServiceGroup(name string) []string {
	return []string{fmt.Sprintf(`unset group service "%s"`, name)}
}

// AddPolicy builds a 'set policy' command, optionally placed at the top. Zone,
// address and service names are quoted when they contain spaces.
func AddPolicy(fromZone, toZone, src, dst, service, action string, log, top bool) []string {
	return AddPolicyFull(0, "", fromZone, toZone, src, dst, service, action, log, top, false)
}

// AddPolicyFull builds a 'set policy' command supporting optional ID, name, top
// placement, logging, and disabled state.
func AddPolicyFull(id int, name, fromZone, toZone, src, dst, service, action string, log, top, disabled bool) []string {
	var parts []string
	parts = append(parts, "set policy")
	if id > 0 {
		parts = append(parts, fmt.Sprintf("id %d", id))
	} else if top {
		parts = append(parts, "top")
	}
	if name != "" {
		parts = append(parts, fmt.Sprintf(`name "%s"`, name))
	}
	parts = append(parts, "from", quoteName(fromZone), "to", quoteName(toZone),
		quoteName(src), quoteName(dst), quoteName(service), strings.ToLower(action))
	if log {
		parts = append(parts, "log")
	}
	cmds := []string{strings.Join(parts, " ")}
	if disabled && id > 0 {
		cmds = append(cmds, fmt.Sprintf("set policy id %d disable", id))
	}
	return cmds
}

// CreatePolicyAtID builds a 'set policy id N ...' command (used by ID alignment).
// Zone, address and service names are quoted when they contain spaces.
func CreatePolicyAtID(id int, fromZone, toZone, src, dst, service, action string, log bool) []string {
	return AddPolicyFull(id, "", fromZone, toZone, src, dst, service, action, log, false, false)
}

// PolicyMembers builds the commands that add more source, destination and service
// objects to policy id, beyond the first of each given in its 'set policy' line.
// They run inside the policy's sub-context; its "exit" only leaves that context.
func PolicyMembers(id int, srcs, dsts, svcs []string) []string {
	var cmds []string
	for _, l := range []struct {
		kw    string
		names []string
	}{{"src-address", srcs}, {"dst-address", dsts}, {"service", svcs}} {
		for _, n := range l.names {
			cmds = append(cmds, fmt.Sprintf(`set %s "%s"`, l.kw, n))
		}
	}
	if len(cmds) == 0 {
		return nil
	}
	return append(append([]string{fmt.Sprintf("set policy id %d", id)}, cmds...), "exit")
}

// SetPolicyEnabled builds the command to enable or disable an existing policy.
func SetPolicyEnabled(id int, enabled bool) []string {
	if enabled {
		return []string{fmt.Sprintf("unset policy id %d disable", id)}
	}
	return []string{fmt.Sprintf("set policy id %d disable", id)}
}

// DeletePolicy builds the command to delete a policy by ID.
func DeletePolicy(id int) []string {
	return []string{fmt.Sprintf("unset policy id %d", id)}
}
