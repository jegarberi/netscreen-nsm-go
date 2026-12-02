package screenos

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Interface is one row of 'get interface'.
type Interface struct {
	Name, IP, Zone, MAC, VLAN, State string
}

// Policy is one row of 'get policy all'. Src, Dst and Service are the first
// object of each; Srcs, Dsts and Services hold all of them when there are
// several (from 'get config').
type Policy struct {
	ID                                         int
	From, To, Src, Dst, Service, Action, State string
	Srcs, Dsts, Services                       []string `json:",omitempty"`
}

func orFirst(all []string, first string) []string {
	if len(all) > 0 {
		return all
	}
	return []string{first}
}

// SrcList, DstList and ServiceList return every object of the policy.
func (p Policy) SrcList() []string     { return orFirst(p.Srcs, p.Src) }
func (p Policy) DstList() []string     { return orFirst(p.Dsts, p.Dst) }
func (p Policy) ServiceList() []string { return orFirst(p.Services, p.Service) }

// SrcText, DstText and ServiceText list every object for display.
func (p Policy) SrcText() string     { return strings.Join(p.SrcList(), ", ") }
func (p Policy) DstText() string     { return strings.Join(p.DstList(), ", ") }
func (p Policy) ServiceText() string { return strings.Join(p.ServiceList(), ", ") }

// MultiMember reports whether the policy has more than one source, destination
// or service object; a single 'set policy' command cannot recreate it.
func (p Policy) MultiMember() bool {
	return len(p.SrcList()) > 1 || len(p.DstList()) > 1 || len(p.ServiceList()) > 1
}

// Address is one row of 'get address'.
type Address struct {
	Zone, Name, Address, Flag, Comment string
}

// Service is one row of 'get service'. Lo and Hi are nil for services without a port range (RPC).
type Service struct {
	Name   string
	Proto  string
	Lo     *int
	Hi     *int
	Custom bool
}

// AddressGroup is an address group parsed from 'get config'.
type AddressGroup struct {
	Zone    string   `json:"zone"`
	Name    string   `json:"name"`
	Comment string   `json:"comment,omitempty"`
	Members []string `json:"members,omitempty"`
}

// ServiceGroup is a service group parsed from 'get config' or 'get group service'.
type ServiceGroup struct {
	Name    string   `json:"name"`
	Comment string   `json:"comment,omitempty"`
	Members []string `json:"members,omitempty"`
	Custom  bool     `json:"custom"`
}

var (
	reInterface = regexp.MustCompile(`^(\S+)\s+(\S+/\d+)\s+(\S+)\s+([0-9a-fA-F.]{14})\s+(\S+)\s+([UD])\b`)
	rePolicy    = regexp.MustCompile(`^\s*(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)`)
	reZone      = regexp.MustCompile(`^(\S+) Addresses:`)
	reAddress   = regexp.MustCompile(`^\s*(\S+(?: \S+)*)\s{2,}(\S+)\s+(\S+)\s*(.*)$`)
	reService   = regexp.MustCompile(`^\s*(.+?)\s+(\d+|RPC)\s+(\d+|-)(?:/(\d+))?\s+`)
)

// ParseInterfaces reads 'get interface'.
func ParseInterfaces(text string) []Interface {
	var rows []Interface
	for _, line := range strings.Split(text, "\n") {
		m := reInterface.FindStringSubmatch(line)
		if m != nil {
			rows = append(rows, Interface{Name: m[1], IP: m[2], Zone: m[3], MAC: m[4], VLAN: m[5], State: m[6]})
		}
	}
	return rows
}

// ParsePolicies reads 'get policy all'.
func ParsePolicies(text string) []Policy {
	var rows []Policy
	for _, line := range strings.Split(text, "\n") {
		m := rePolicy.FindStringSubmatch(line)
		if m != nil {
			id, _ := strconv.Atoi(m[1])
			state := m[8]
			if strings.HasPrefix(strings.ToLower(state), "disab") {
				state = "disabled"
			} else if strings.HasPrefix(strings.ToLower(state), "enab") {
				state = "enabled"
			}
			rows = append(rows, Policy{ID: id, From: m[2], To: m[3], Src: m[4], Dst: m[5],
				Service: m[6], Action: m[7], State: state})
		}
	}
	return rows
}

// ParseAddresses reads 'get address', which lists address book entries per zone.
func ParseAddresses(text string) []Address {
	var rows []Address
	zone := ""
	for _, line := range strings.Split(text, "\n") {
		if z := reZone.FindStringSubmatch(line); z != nil {
			zone = z[1]
			continue
		}
		if zone == "" || strings.HasPrefix(line, "Name") || strings.HasPrefix(line, "addr") {
			continue
		}
		if m := reAddress.FindStringSubmatch(line); m != nil {
			rows = append(rows, Address{Zone: zone, Name: strings.TrimSpace(m[1]), Address: m[2],
				Flag: m[3], Comment: strings.TrimSpace(m[4])})
		}
	}
	return rows
}

// ParseServices reads 'get service' up to the service groups section.
func ParseServices(text string) []Service {
	if i := strings.Index(text, "Service Groups"); i >= 0 {
		text = text[:i]
	}
	var rows []Service
	for _, line := range strings.Split(text, "\n") {
		m := reService.FindStringSubmatch(line)
		if m == nil || m[1] == "Name" {
			continue
		}
		s := Service{
			Name:   m[1],
			Proto:  m[2],
			Custom: strings.Contains(line, "User-defined") || (!strings.Contains(line, "Pre-defined") && strings.Contains(line, "Custom")),
		}
		if m[3] != "-" {
			lo, _ := strconv.Atoi(m[3])
			hi := lo
			if m[4] != "" {
				hi, _ = strconv.Atoi(m[4])
			}
			s.Lo, s.Hi = &lo, &hi
		}
		rows = append(rows, s)
	}
	return rows
}

var (
	reCfgAddrGroup = regexp.MustCompile(`^set group address "([^"]+)" "([^"]+)"(?:\s+(.*))?$`)
	reCfgSvcGroup  = regexp.MustCompile(`^set group service "([^"]+)"(?:\s+(.*))?$`)
	reCfgAddMember = regexp.MustCompile(`^add\s+"([^"]+)"`)
	reCfgComment   = regexp.MustCompile(`^comment\s+"([^"]*)"`)
	reCfgCustomSvc = regexp.MustCompile(`^set service "([^"]+)"\s+protocol\s+(\S+)(?:\s+src-port\s+(\d+)-(\d+))?(?:\s+dst-port\s+(\d+)-(\d+))?`)
)

// ParseAddressGroupsFromConfig parses 'set group address ...' lines from 'get config'.
func ParseAddressGroupsFromConfig(cfg string) []AddressGroup {
	var order []string
	byKey := map[string]*AddressGroup{}
	for _, raw := range strings.Split(cfg, "\n") {
		line := strings.TrimSpace(raw)
		m := reCfgAddrGroup.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		zone, name, rest := m[1], m[2], strings.TrimSpace(m[3])
		key := zone + "\x00" + name
		g := byKey[key]
		if g == nil {
			g = &AddressGroup{Zone: zone, Name: name}
			byKey[key] = g
			order = append(order, key)
		}
		if mm := reCfgAddMember.FindStringSubmatch(rest); mm != nil {
			g.Members = append(g.Members, mm[1])
		} else if cm := reCfgComment.FindStringSubmatch(rest); cm != nil {
			g.Comment = cm[1]
		}
	}
	out := make([]AddressGroup, 0, len(order))
	for _, k := range order {
		out = append(out, *byKey[k])
	}
	return out
}

// ParseServiceGroupsFromConfig parses 'set group service ...' lines from 'get config'.
func ParseServiceGroupsFromConfig(cfg string) []ServiceGroup {
	var order []string
	byName := map[string]*ServiceGroup{}
	for _, raw := range strings.Split(cfg, "\n") {
		line := strings.TrimSpace(raw)
		m := reCfgSvcGroup.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name, rest := m[1], strings.TrimSpace(m[2])
		g := byName[name]
		if g == nil {
			g = &ServiceGroup{Name: name, Custom: true}
			byName[name] = g
			order = append(order, name)
		}
		if mm := reCfgAddMember.FindStringSubmatch(rest); mm != nil {
			g.Members = append(g.Members, mm[1])
		} else if cm := reCfgComment.FindStringSubmatch(rest); cm != nil {
			g.Comment = cm[1]
		}
	}
	out := make([]ServiceGroup, 0, len(order))
	for _, k := range order {
		out = append(out, *byName[k])
	}
	return out
}

// ParseCustomServiceNamesFromConfig returns the set of custom service names
// declared with 'set service "<name>" protocol ...' in 'get config'.
func ParseCustomServiceNamesFromConfig(cfg string) map[string]bool {
	out := map[string]bool{}
	for _, raw := range strings.Split(cfg, "\n") {
		if m := reCfgCustomSvc.FindStringSubmatch(strings.TrimSpace(raw)); m != nil {
			out[m[1]] = true
		}
	}
	return out
}

// configPolicy is one 'set policy id N ... from Z to Z src dst svc action' line.
type configPolicy struct {
	Policy
	disabled         bool
	srcs, dsts, svcs []string
}

// tokens splits a config line into words, keeping "quoted names" whole.
func tokens(line string) []string {
	var out []string
	for line = strings.TrimSpace(line); line != ""; line = strings.TrimSpace(line) {
		if line[0] == '"' {
			if end := strings.IndexByte(line[1:], '"'); end >= 0 {
				out = append(out, line[1:end+1])
				line = line[end+2:]
				continue
			}
		}
		word, rest, _ := strings.Cut(line, " ")
		out = append(out, word)
		line = rest
	}
	return out
}

// policiesFromConfig reads the policy lines of 'get config', in config order.
func policiesFromConfig(cfg string) (order []int, byID map[int]*configPolicy) {
	byID = map[int]*configPolicy{}
	ctx := 0 // policy whose "set policy id N" sub-context is open
	for _, raw := range strings.Split(cfg, "\n") {
		tk := tokens(raw)
		if len(tk) == 1 && tk[0] == "exit" {
			ctx = 0
			continue
		}
		if p := byID[ctx]; p != nil && len(tk) == 3 && tk[0] == "set" {
			switch tk[1] { // more objects: set src-address "x" / dst-address / service
			case "src-address":
				p.srcs = append(p.srcs, tk[2])
			case "dst-address":
				p.dsts = append(p.dsts, tk[2])
			case "service":
				p.svcs = append(p.svcs, tk[2])
			}
			continue
		}
		if len(tk) < 4 || tk[0] != "set" || tk[1] != "policy" {
			continue
		}
		i := 2
		if tk[i] == "global" {
			i++
		}
		if tk[i] != "id" || i+1 >= len(tk) {
			continue
		}
		id, err := strconv.Atoi(tk[i+1])
		if err != nil {
			continue
		}
		rest := tk[i+2:]
		if len(rest) == 0 {
			ctx = id
			continue
		}
		if len(rest) == 1 && rest[0] == "disable" {
			if p := byID[id]; p != nil {
				p.disabled = true
			}
			continue
		}
		from := slices.Index(rest, "from")
		if from < 0 || from+6 > len(rest) || rest[from+2] != "to" {
			continue // "set policy id N" opening a sub-context, or another setting
		}
		p := &configPolicy{Policy: Policy{ID: id, From: rest[from+1], To: rest[from+3],
			Src: rest[from+4], Dst: rest[from+5]}}
		if from+6 < len(rest) {
			p.Service = rest[from+6]
		}
		for _, w := range rest[from+7:] { // "nat src dip-id 4 permit", "tunnel vpn ..."
			switch w {
			case "permit", "deny", "reject", "tunnel":
				p.Action = strings.ToUpper(w[:1]) + w[1:]
			}
			if p.Action != "" {
				break
			}
		}
		if byID[id] == nil {
			order = append(order, id)
		}
		byID[id] = p
	}
	return order, byID
}

// MergePolicyConfig replaces the names in 'get policy all' rows, which the CLI
// cuts to fit its columns, with the full ones from 'get config', including every
// source, destination and service object. Policies found only in the config are
// added at the end.
func MergePolicyConfig(pols []Policy, cfg string) []Policy {
	order, byID := policiesFromConfig(cfg)
	if len(byID) == 0 {
		return pols
	}
	seen := map[int]bool{}
	out := make([]Policy, 0, len(pols))
	use := func(p Policy, c *configPolicy) Policy {
		action := p.Action
		if c.Action != "" {
			action = c.Action
		}
		p.From, p.To, p.Src, p.Dst, p.Service, p.Action = c.From, c.To, c.Src, c.Dst, c.Service, action
		p.Srcs, p.Dsts, p.Services = nil, nil, nil
		if len(c.srcs) > 0 {
			p.Srcs = append([]string{c.Src}, c.srcs...)
		}
		if len(c.dsts) > 0 {
			p.Dsts = append([]string{c.Dst}, c.dsts...)
		}
		if len(c.svcs) > 0 {
			p.Services = append([]string{c.Service}, c.svcs...)
		}
		p.State = "enabled"
		if c.disabled {
			p.State = "disabled"
		}
		return p
	}
	for _, p := range pols {
		if c := byID[p.ID]; c != nil {
			p = use(p, c)
		}
		seen[p.ID] = true
		out = append(out, p)
	}
	for _, id := range order {
		if !seen[id] {
			out = append(out, use(Policy{ID: id}, byID[id]))
		}
	}
	return out
}
