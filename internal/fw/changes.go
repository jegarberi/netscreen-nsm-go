package fw

import (
	"fmt"
	"strings"
	"time"

	"juniper/internal/screenos"
)

// StagedChange is one queued configuration change (address, service, group, or
// policy create/modify/delete) waiting to be pushed to a specific firewall.
type StagedChange struct {
	ID       string
	Host     string
	Action   string
	Summary  string
	Commands []string
	Created  time.Time
}

// summarizeAction builds a concise human-readable description for a single action.
func summarizeAction(action string, f Fields) string {
	switch action {
	case "address_add":
		return fmt.Sprintf("Create address %s/%q (%s)", f.get("zone"), f.get("name"), f.get("ip"))
	case "address_modify":
		return fmt.Sprintf("Modify address %s/%q -> %s", f.get("zone"), f.get("name"), f.get("ip"))
	case "address_delete":
		return fmt.Sprintf("Delete address %s/%q", f.get("zone"), f.get("name"))
	case "service_add":
		return fmt.Sprintf("Create service %q (%s %s)", f.get("name"), strings.ToUpper(f.get("proto")), f.get("dst_port"))
	case "service_modify":
		return fmt.Sprintf("Modify service %q (%s %s)", f.get("name"), strings.ToUpper(f.get("proto")), f.get("dst_port"))
	case "service_delete":
		return fmt.Sprintf("Delete service %q", f.get("name"))
	case "addrgroup_add":
		return fmt.Sprintf("Create address group %s/%q (%d members)", f.get("zone"), f.get("name"), len(splitMembers(f["members"])))
	case "addrgroup_modify":
		return fmt.Sprintf("Modify address group %s/%q (%d members)", f.get("zone"), f.get("name"), len(splitMembers(f["members"])))
	case "addrgroup_delete":
		return fmt.Sprintf("Delete address group %s/%q", f.get("zone"), f.get("name"))
	case "svcgroup_add":
		return fmt.Sprintf("Create service group %q (%d members)", f.get("name"), len(splitMembers(f["members"])))
	case "svcgroup_modify":
		return fmt.Sprintf("Modify service group %q (%d members)", f.get("name"), len(splitMembers(f["members"])))
	case "svcgroup_delete":
		return fmt.Sprintf("Delete service group %q", f.get("name"))
	case "policy_add":
		return fmt.Sprintf("Create policy %s -> %s (%s -> %s, %s, %s)",
			f.get("from_zone"), f.get("to_zone"), f.get("src"), f.get("dst"), f.get("service"), strings.ToLower(f.get("pol_action")))
	case "policy_modify":
		return fmt.Sprintf("Modify policy #%s (%s -> %s: %s -> %s, %s, %s)",
			f.get("policy_id"), f.get("from_zone"), f.get("to_zone"), f.get("src"), f.get("dst"), f.get("service"), strings.ToLower(f.get("pol_action")))
	case "policy_enable":
		return fmt.Sprintf("Enable policy #%s", f.get("policy_id"))
	case "policy_disable":
		return fmt.Sprintf("Disable policy #%s", f.get("policy_id"))
	case "policy_delete":
		return fmt.Sprintf("Delete policy #%s", f.get("policy_id"))
	default:
		if lbl := actionLabel(action); lbl != "" {
			return lbl
		}
		return action
	}
}

// validateFieldsForManage ensures no CLI injection via quotes or newlines,
// while allowing newlines inside "members" (which splitMembers splits safely).
func validateFieldsForManage(f Fields) error {
	for k, v := range f {
		if k == "raw" {
			continue
		}
		if strings.Contains(v, `"`) {
			return verr("field %q must not contain a double quote", k)
		}
		if k != "members" && strings.ContainsAny(v, "\r\n") {
			return verr("field %q must not contain a newline", k)
		}
	}
	return nil
}

// buildHostCommands validates and builds the exact ScreenOS CLI commands for one host.
func (o *Ops) buildHostCommands(host, action string, f Fields) ([]string, error) {
	if !isAction(action) || action == "backup" || action == "policy_select_delete" {
		return nil, verr("unsupported manage action %q", action)
	}
	if host == "" {
		return nil, verr("select a firewall first")
	}
	if o.reg.Get(host) == nil {
		return nil, verr("firewall not loaded: %s", host)
	}
	if err := validateFieldsForManage(f); err != nil {
		return nil, err
	}
	eff := f
	if hasPlaceholder(f) {
		ifaces, err := o.deviceInterfaces(host)
		if err != nil {
			return nil, err
		}
		if eff, err = expandPlaceholders(f, ifaces, host); err != nil {
			return nil, err
		}
	}
	return BuildCommands(action, eff)
}

// StageAction validates an object/address/policy change and queues it for push to host.
func (o *Ops) StageAction(host, action string, f Fields) (*StagedChange, error) {
	cmds, err := o.buildHostCommands(host, action, f)
	if err != nil {
		return nil, err
	}
	ch := StagedChange{
		ID:       planID(),
		Host:     host,
		Action:   action,
		Summary:  summarizeAction(action, f),
		Commands: cmds,
		Created:  time.Now(),
	}
	o.mu.Lock()
	if o.staged == nil {
		o.staged = map[string][]StagedChange{}
	}
	o.staged[host] = append(o.staged[host], ch)
	o.mu.Unlock()
	return &ch, nil
}

// StagedChanges returns a snapshot of queued changes for host in push order.
func (o *Ops) StagedChanges(host string) []StagedChange {
	o.mu.Lock()
	defer o.mu.Unlock()
	src := o.staged[host]
	out := make([]StagedChange, len(src))
	copy(out, src)
	return out
}

// RemoveStagedChange removes one queued change by ID for host.
func (o *Ops) RemoveStagedChange(host, id string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	list := o.staged[host]
	for i, c := range list {
		if c.ID == id {
			o.staged[host] = append(list[:i], list[i+1:]...)
			return
		}
	}
}

// ClearStagedChanges discards all queued changes for host.
func (o *Ops) ClearStagedChanges(host string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.staged, host)
}

// PushStaged pushes all staged changes for host in one SSH session, optionally
// runs 'save config', records the run in history, clears the queue on success,
// and refreshes the stored device snapshot.
func (o *Ops) PushStaged(mon *Monitor, host string, save bool) (*Result, error) {
	if host == "" || o.reg.Get(host) == nil {
		return nil, verr("firewall not loaded: %s", host)
	}
	changes := o.StagedChanges(host)
	if len(changes) == 0 {
		return nil, verr("no staged changes for %s", host)
	}
	var cmds []string
	var labels []string
	for _, c := range changes {
		cmds = append(cmds, c.Commands...)
		labels = append(labels, c.Summary)
	}
	label := fmt.Sprintf("Push %d change(s): %s", len(changes), strings.Join(labels, "; "))
	if len(label) > 160 {
		label = fmt.Sprintf("Push %d staged change(s)", len(changes))
	}
	res := o.pushCommands(mon, host, "manage_push", label, cmds, save)
	if res.OK {
		o.ClearStagedChanges(host)
	}
	return res, nil
}

// PushActionNow validates and immediately pushes one object/address/policy action
// to host, optionally saves config, records in history, and refreshes the snapshot.
func (o *Ops) PushActionNow(mon *Monitor, host, action string, f Fields, save bool) (*Result, error) {
	cmds, err := o.buildHostCommands(host, action, f)
	if err != nil {
		return nil, err
	}
	res := o.pushCommands(mon, host, action, summarizeAction(action, f), cmds, save)
	return res, nil
}

func (o *Ops) pushCommands(mon *Monitor, host, action, label string, cmds []string, save bool) *Result {
	res := &Result{Host: host, OK: true}
	e := o.reg.Get(host)
	if e == nil {
		res.OK, res.Error = false, "firewall no longer loaded"
		return res
	}
	f, err := screenos.Open(host, e.User, e.Password, 22)
	if err != nil {
		res.OK, res.Error = false, truncate(err.Error(), 300)
	} else {
		out, aerr := f.Apply(cmds)
		var lines []string
		for _, r := range out {
			if r.Output != "" {
				lines = append(lines, r.Output)
			}
		}
		res.Output = strings.Join(lines, "\n")
		if aerr != nil {
			res.OK, res.Error = false, truncate(aerr.Error(), 300)
		} else if save {
			if _, serr := f.SaveConfig(); serr != nil {
				res.OK, res.Error = false, "commands applied but save failed: "+truncate(serr.Error(), 250)
			} else {
				if res.Output != "" {
					res.Output += "\n"
				}
				res.Output += "(saved)"
			}
		}
		f.Close()
	}
	if o.db != nil {
		o.db.Record(host, action, label, cmds, res.OK, res.Output, res.Error)
	}
	// Refresh the cached snapshot after a successful push so the UI reflects
	// the newly created/modified/deleted objects and policies immediately.
	if res.OK && mon != nil {
		_, _ = o.RefreshDevice(mon, host)
	}
	return res
}
