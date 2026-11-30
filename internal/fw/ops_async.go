package fw

import (
	"fmt"
	"strings"

	"juniper/internal/screenos"
)

// Test hooks on Ops so web/fw tests can exercise async background tasks
// deterministically without dialing real ScreenOS devices over SSH.
func (o *Ops) SetApplyItemHook(fn func(plan *Plan, item PlanItem) Result) {
	o.mu.Lock()
	o.applyItemHook = fn
	o.mu.Unlock()
}

func (o *Ops) SetRefreshDeviceHook(fn func(mon *Monitor, host string) (RefreshResult, error)) {
	o.mu.Lock()
	o.refreshDeviceHook = fn
	o.mu.Unlock()
}

func (o *Ops) SetPushStagedHook(fn func(mon *Monitor, host string, save bool) (*Result, error)) {
	o.mu.Lock()
	o.pushStagedHook = fn
	o.mu.Unlock()
}

func (o *Ops) SetPushActionHook(fn func(mon *Monitor, host, action string, f Fields, save bool) (*Result, error)) {
	o.mu.Lock()
	o.pushActionHook = fn
	o.mu.Unlock()
}

func (o *Ops) SetRunScriptHostHook(fn func(host string) (commands, log []string, err error)) {
	o.mu.Lock()
	o.runScriptHostHook = fn
	o.mu.Unlock()
}

func (o *Ops) SetReadAlignHostHook(fn func(host string) (DeviceAlign, error)) {
	o.mu.Lock()
	o.readAlignHostHook = fn
	o.mu.Unlock()
}

// NeedsSSHForPlan reports whether MakePlan will perform network/SSH reads on
// each selected firewall (and should therefore run as a background task).
func (o *Ops) NeedsSSHForPlan(action string, f Fields) bool {
	return action == "policy_select_delete" || hasPlaceholder(f)
}

// StartApply validates and consumes planID synchronously, then applies the plan
// across all target firewalls in a bounded background worker pool.
func (o *Ops) StartApply(tm *TaskManager, planID string) (*Task, error) {
	plan, err := o.takePlan(planID)
	if err != nil {
		return nil, err
	}
	hosts := make([]string, len(plan.Items))
	for i, it := range plan.Items {
		hosts[i] = it.Host
	}
	label := fmt.Sprintf("Apply: %s (%d)", plan.Label, len(hosts))
	h := tm.Create("ops_apply", "op", label, "/#operations", "", hosts)
	o.SetMessage(fmt.Sprintf("Running %s (job %s)…", plan.Label, h.ID()))

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				msg := fmt.Sprintf("apply panic: %v", rec)
				o.SetMessage(msg)
				h.Complete(TaskFailed, "", msg, "")
			}
		}()
		results := make([]Result, len(plan.Items))
		tm.RunParallel(h, func(idx int) {
			res := o.applyPlanItem(plan, plan.Items[idx])
			results[idx] = res
			if res.OK {
				det := "ok"
				if res.Backup != "" {
					det = "backup #" + res.Backup
				}
				h.SetItemOK(idx, det, res.Output, res.Backup)
			} else {
				h.SetItemError(idx, res.Error, res.Output)
			}
		})
		msg := o.finishApply(plan, results)
		h.Complete(TaskCompleted, msg, "", "")
	}()

	snap := h.Snapshot()
	return &snap, nil
}

// StartMakePlan validates inputs synchronously and runs SSH-backed preview
// generation (filtered policy delete or interface-placeholder expansion) in the
// background across all selected hosts.
func (o *Ops) StartMakePlan(tm *TaskManager, action string, f Fields, hosts []string, save bool) (*Task, error) {
	if !isAction(action) {
		return nil, verr("unknown action %q", action)
	}
	if len(hosts) == 0 {
		return nil, verr("select at least one firewall")
	}
	if err := f.validateSafe(); err != nil {
		return nil, err
	}
	for _, host := range hosts {
		if o.reg.Get(host) == nil {
			return nil, verr("not loaded: %s", host)
		}
	}
	if action == "policy_select_delete" {
		if _, err := MatchPolicies(nil, f.get("from_zone"), f.get("to_zone"), f.get("pol_action"), f.get("match_text")); err != nil {
			return nil, err
		}
	}

	hostsCopy := append([]string(nil), hosts...)
	fCopy := Fields{}
	for k, v := range f {
		fCopy[k] = v
	}

	label := fmt.Sprintf("Preview: %s (%d)", actionLabel(action), len(hostsCopy))
	h := tm.Create("ops_preview", "preview", label, "/#operations", "", hostsCopy)
	o.SetMessage(fmt.Sprintf("Building preview for %s (job %s)…", actionLabel(action), h.ID()))

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				msg := fmt.Sprintf("preview panic: %v", rec)
				o.SetMessage("not previewed: " + msg)
				h.Complete(TaskFailed, "", msg, "")
			}
		}()

		type hostOut struct {
			item PlanItem
			has  bool
			err  error
		}
		outs := make([]hostOut, len(hostsCopy))

		tm.RunParallel(h, func(idx int) {
			host := hostsCopy[idx]
			if action == "policy_select_delete" {
				e := o.reg.Get(host)
				if e == nil {
					err := verr("not loaded: %s", host)
					outs[idx].err = err
					h.SetItemError(idx, err.Error(), "")
					return
				}
				fdev, err := screenos.Open(host, e.User, e.Password, 22)
				if err != nil {
					err = verr("%s: could not read policies: %s", host, truncate(err.Error(), 150))
					outs[idx].err = err
					h.SetItemError(idx, err.Error(), "")
					return
				}
				pols, perr := fdev.Policies()
				fdev.Close()
				if perr != nil {
					err = verr("%s: could not read policies: %s", host, truncate(perr.Error(), 150))
					outs[idx].err = err
					h.SetItemError(idx, err.Error(), "")
					return
				}
				matches, err := MatchPolicies(pols, fCopy.get("from_zone"), fCopy.get("to_zone"), fCopy.get("pol_action"), fCopy.get("match_text"))
				if err != nil {
					outs[idx].err = err
					h.SetItemError(idx, err.Error(), "")
					return
				}
				if len(matches) > 0 {
					var cmds []string
					for _, p := range matches {
						cmds = append(cmds, screenos.DeletePolicy(p.ID)...)
					}
					outs[idx] = hostOut{item: PlanItem{Host: host, Commands: cmds}, has: true}
					h.SetItemOK(idx, fmt.Sprintf("%d matching policy(s)", len(matches)), strings.Join(cmds, "\n"), "")
				} else {
					h.SetItemOK(idx, "0 matches", "", "")
				}
				return
			}

			// Placeholder expansion path.
			ifaces, err := o.deviceInterfaces(host)
			if err != nil {
				outs[idx].err = err
				h.SetItemError(idx, err.Error(), "")
				return
			}
			ef, err := expandPlaceholders(fCopy, ifaces, host)
			if err != nil {
				outs[idx].err = err
				h.SetItemError(idx, err.Error(), "")
				return
			}
			cmds, err := BuildCommands(action, ef)
			if err != nil {
				outs[idx].err = err
				h.SetItemError(idx, err.Error(), "")
				return
			}
			outs[idx] = hostOut{item: PlanItem{Host: host, Commands: cmds}, has: true}
			h.SetItemOK(idx, fmt.Sprintf("%d command(s)", len(cmds)), strings.Join(cmds, "\n"), "")
		})

		var items []PlanItem
		var firstErr error
		for _, out := range outs {
			if out.err != nil && firstErr == nil {
				firstErr = out.err
			}
			if out.has {
				items = append(items, out.item)
			}
		}
		if firstErr != nil {
			o.SetMessage("not previewed: " + firstErr.Error())
			h.Complete(TaskFailed, "", firstErr.Error(), "")
			return
		}
		if len(items) == 0 {
			errMsg := "no policy matches the filter on the selected firewalls"
			o.SetMessage("not previewed: " + errMsg)
			h.Complete(TaskFailed, "", errMsg, "")
			return
		}
		pid := o.store(action, actionLabel(action), items, save && action != "backup")
		h.Complete(TaskCompleted, fmt.Sprintf("Preview ready for %d firewall(s)", len(items)), "", pid)
	}()

	snap := h.Snapshot()
	return &snap, nil
}

// StartScriptPlan parses and validates the script and selected hosts
// synchronously, then executes script reads across all hosts in a background
// worker pool and stores the resulting command plan.
func (o *Ops) StartScriptPlan(tm *TaskManager, text string, hosts []string) (*Task, error) {
	if len(hosts) == 0 {
		return nil, verr("select at least one firewall")
	}
	steps, err := parseScript(text)
	if err != nil {
		return nil, err
	}
	if len(steps) == 0 {
		return nil, verr("script is empty")
	}
	for _, host := range hosts {
		if o.reg.Get(host) == nil {
			return nil, verr("not loaded: %s", host)
		}
	}

	hostsCopy := append([]string(nil), hosts...)
	label := fmt.Sprintf("Script preview (%d)", len(hostsCopy))
	h := tm.Create("script_preview", "script", label, "/#operations", "", hostsCopy)
	o.SetMessage(fmt.Sprintf("Running script preview on %d firewall(s) (job %s)…", len(hostsCopy), h.ID()))

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				msg := fmt.Sprintf("script panic: %v", rec)
				o.SetMessage("script not previewed: " + msg)
				h.Complete(TaskFailed, "", msg, "")
			}
		}()

		type hostRes struct {
			cmds []string
			logs []string
			err  error
		}
		outs := make([]hostRes, len(hostsCopy))

		tm.RunParallel(h, func(idx int) {
			host := hostsCopy[idx]
			cmds, logs, rerr := o.execScriptHost(steps, host)
			outs[idx] = hostRes{cmds: cmds, logs: logs, err: rerr}
			if rerr != nil {
				h.SetItemError(idx, rerr.Error(), strings.Join(logs, "\n"))
				return
			}
			det := fmt.Sprintf("%d queued cmd(s)", len(cmds))
			if len(logs) > 0 {
				det += fmt.Sprintf(", %d echo(s)", len(logs))
			}
			h.SetItemOK(idx, det, strings.Join(logs, "\n"), "")
		})

		var items []PlanItem
		var allLogs []string
		var firstErr error
		for i, out := range outs {
			if out.err != nil && firstErr == nil {
				firstErr = out.err
			}
			host := hostsCopy[i]
			for _, line := range out.logs {
				allLogs = append(allLogs, fmt.Sprintf("%s: %s", host, line))
			}
			if len(out.cmds) > 0 {
				items = append(items, PlanItem{Host: host, Commands: out.cmds})
			}
		}

		if firstErr != nil {
			o.SetMessage("script not previewed: " + firstErr.Error())
			h.Complete(TaskFailed, "", firstErr.Error(), "")
			return
		}
		if len(items) == 0 {
			msg := strings.Join(allLogs, "\n")
			if msg == "" {
				msg = "script queued no commands"
			}
			o.SetMessage(msg)
			h.Complete(TaskCompleted, msg, "", "")
			return
		}
		pid, merr := o.MakePlanItems("Script", items, false)
		if merr != nil {
			o.SetMessage("script not previewed: " + merr.Error())
			h.Complete(TaskFailed, "", merr.Error(), "")
			return
		}
		logMsg := strings.Join(allLogs, "\n")
		if logMsg != "" {
			o.SetPlanMessage(logMsg)
		}
		summary := fmt.Sprintf("Script preview ready (%d firewall(s) with commands)", len(items))
		if logMsg != "" {
			summary = logMsg
		}
		h.Complete(TaskCompleted, summary, "", pid)
	}()

	snap := h.Snapshot()
	return &snap, nil
}

func (o *Ops) execScriptHost(steps []step, host string) (commands, log []string, err error) {
	o.mu.Lock()
	hook := o.runScriptHostHook
	o.mu.Unlock()
	if hook != nil {
		return hook(host)
	}
	e := o.reg.Get(host)
	if e == nil {
		return nil, nil, verr("not loaded: %s", host)
	}
	if !stepsNeedSSH(steps) {
		return runScriptHost(steps, nil, host)
	}
	fdev, oerr := screenos.Open(host, e.User, e.Password, 22)
	if oerr != nil {
		return nil, nil, verr("%s: %s", host, truncate(oerr.Error(), 150))
	}
	defer fdev.Close()
	return runScriptHost(steps, fdev, host)
}

// StartAlignPlan validates host selection synchronously, reads policies and
// policy details across all selected hosts concurrently in the background, and
// builds the alignment plan.
func (o *Ops) StartAlignPlan(tm *TaskManager, hosts []string) (*Task, error) {
	if len(hosts) < 2 {
		return nil, verr("select at least two firewalls")
	}
	for _, host := range hosts {
		if o.reg.Get(host) == nil {
			return nil, verr("not loaded: %s", host)
		}
	}

	hostsCopy := append([]string(nil), hosts...)
	label := fmt.Sprintf("Align policy IDs (%d firewalls)", len(hostsCopy))
	h := tm.Create("align_preview", "align", label, "/#operations", "", hostsCopy)
	o.SetMessage(fmt.Sprintf("Reading policies for alignment across %d firewalls (job %s)…", len(hostsCopy), h.ID()))

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				msg := fmt.Sprintf("align panic: %v", rec)
				o.SetMessage("alignment not planned: " + msg)
				h.Complete(TaskFailed, "", msg, "")
			}
		}()

		type alignHostOut struct {
			data DeviceAlign
			err  error
		}
		outs := make([]alignHostOut, len(hostsCopy))

		tm.RunParallel(h, func(idx int) {
			host := hostsCopy[idx]
			o.mu.Lock()
			hook := o.readAlignHostHook
			o.mu.Unlock()
			var d DeviceAlign
			var err error
			if hook != nil {
				d, err = hook(host)
			} else {
				d, err = o.ReadForAlign(host)
			}
			outs[idx] = alignHostOut{data: d, err: err}
			if err != nil {
				h.SetItemError(idx, err.Error(), "")
				return
			}
			h.SetItemOK(idx, fmt.Sprintf("%d policies read", len(d.Policies)), "", "")
		})

		devices := map[string]DeviceAlign{}
		var firstErr error
		for i, out := range outs {
			if out.err != nil && firstErr == nil {
				firstErr = out.err
			}
			devices[hostsCopy[i]] = out.data
		}
		if firstErr != nil {
			o.SetMessage("alignment not planned: " + firstErr.Error())
			h.Complete(TaskFailed, "", firstErr.Error(), "")
			return
		}

		result := PlanAlignment(devices)
		if len(result.Moves) == 0 {
			errMsg := "policy IDs are already aligned (or nothing movable)"
			o.SetMessage("alignment not planned: " + errMsg)
			h.Complete(TaskCompleted, errMsg, "", "")
			return
		}
		var items []PlanItem
		for _, host := range sortedKeys(result.Moves) {
			items = append(items, PlanItem{Host: host, Commands: result.Moves[host]})
		}
		pid, merr := o.MakePlanItems("Align policy IDs across firewalls", items, false)
		if merr != nil {
			o.SetMessage("alignment not planned: " + merr.Error())
			h.Complete(TaskFailed, "", merr.Error(), "")
			return
		}
		summary := AlignSummary(result)
		o.SetPlanMessage(summary)
		h.Complete(TaskCompleted, summary, "", pid)
	}()

	snap := h.Snapshot()
	return &snap, nil
}

// StartCleanupPlan audits duplicate policies on host in the background and
// stages the removal plan.
func (o *Ops) StartCleanupPlan(tm *TaskManager, host string) (*Task, error) {
	if host == "" || o.reg.Get(host) == nil {
		return nil, verr("not loaded: %s", host)
	}
	h := tm.Create("cleanup_preview", "cleanup", "Plan duplicate cleanup: "+host, "/#operations", host, []string{host})
	o.SetMessage(fmt.Sprintf("Auditing %s for duplicate policies (job %s)…", host, h.ID()))

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				msg := fmt.Sprintf("cleanup panic: %v", rec)
				o.SetMessage("cleanup not planned: " + msg)
				h.Complete(TaskFailed, "", msg, "")
			}
		}()
		h.SetItemRunning(0)
		pid, delIDs, err := o.PlanCleanup(host)
		if err != nil {
			o.SetMessage("cleanup not planned: " + err.Error())
			h.SetItemError(0, err.Error(), "")
			h.Complete(TaskFailed, "", err.Error(), "")
			return
		}
		msg := fmt.Sprintf("Planned removal of %d duplicate policy(s) on %s", len(delIDs), host)
		h.SetItemOK(0, fmt.Sprintf("%d duplicate(s) queued", len(delIDs)), "", "")
		h.Complete(TaskCompleted, msg, "", pid)
	}()

	snap := h.Snapshot()
	return &snap, nil
}

// StartRefreshDevice runs RefreshDevice (ping, SSH probe, ReadAll, save snapshot)
// in the background so navigating away from /device or /manage never cancels it.
func (o *Ops) StartRefreshDevice(tm *TaskManager, mon *Monitor, host, kind, returnURL string) (*Task, error) {
	if host == "" || o.reg.Get(host) == nil {
		return nil, verr("not loaded: %s", host)
	}
	if kind == "" {
		kind = "device_refresh"
	}
	h := tm.Create(kind, "refresh", "Fetch live config: "+host, returnURL, host, []string{host})

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				msg := fmt.Sprintf("refresh panic: %v", rec)
				h.SetItemError(0, msg, "")
				h.Complete(TaskFailed, "", msg, "")
			}
		}()
		h.SetItemRunning(0)
		o.mu.Lock()
		hook := o.refreshDeviceHook
		o.mu.Unlock()
		var res RefreshResult
		var err error
		if hook != nil {
			res, err = hook(mon, host)
		} else {
			res, err = o.RefreshDevice(mon, host)
		}
		if err != nil {
			msg := "fetch failed: " + err.Error()
			h.SetItemError(0, msg, "")
			h.Complete(TaskFailed, "", msg, "")
			return
		}
		if res.Refused != "" {
			h.SetItemError(0, res.Refused, "")
			h.Complete(TaskFailed, "", res.Refused, "")
			return
		}
		h.SetItemOK(0, "snapshot updated", "", "")
		h.Complete(TaskCompleted, "Fetched live config from "+host, "", "")
	}()

	snap := h.Snapshot()
	return &snap, nil
}

// StartPushStaged validates that host has staged changes synchronously and
// pushes them (+ optional save + snapshot refresh) in the background.
func (o *Ops) StartPushStaged(tm *TaskManager, mon *Monitor, host string, save bool, returnURL string) (*Task, error) {
	if host == "" || o.reg.Get(host) == nil {
		return nil, verr("firewall not loaded: %s", host)
	}
	changes := o.StagedChanges(host)
	if len(changes) == 0 {
		return nil, verr("no staged changes for %s", host)
	}
	label := fmt.Sprintf("Push %d staged change(s) to %s", len(changes), host)
	h := tm.Create("manage_push", "push", label, returnURL, host, []string{host})

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				msg := fmt.Sprintf("push panic: %v", rec)
				h.SetItemError(0, msg, "")
				h.Complete(TaskFailed, "", msg, "")
			}
		}()
		h.SetItemRunning(0)
		o.mu.Lock()
		hook := o.pushStagedHook
		o.mu.Unlock()
		var res *Result
		var err error
		if hook != nil {
			res, err = hook(mon, host, save)
		} else {
			res, err = o.PushStaged(mon, host, save)
		}
		if err != nil {
			h.SetItemError(0, err.Error(), "")
			h.Complete(TaskFailed, "", err.Error(), "")
			return
		}
		if !res.OK {
			msg := "push failed: " + res.Error
			h.SetItemError(0, msg, res.Output)
			h.Complete(TaskFailed, "", msg, "")
			return
		}
		h.SetItemOK(0, "pushed & refreshed", res.Output, "")
		h.Complete(TaskCompleted, "Successfully pushed staged changes to "+host, "", "")
	}()

	snap := h.Snapshot()
	return &snap, nil
}

// StartPushActionNow validates a single manage action synchronously and runs
// the SSH push (+ optional save + snapshot refresh) in the background.
func (o *Ops) StartPushActionNow(tm *TaskManager, mon *Monitor, host, action string, f Fields, save bool, returnURL string) (*Task, error) {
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
	if !hasPlaceholder(f) {
		if _, err := BuildCommands(action, f); err != nil {
			return nil, err
		}
	}

	fCopy := Fields{}
	for k, v := range f {
		fCopy[k] = v
	}
	label := fmt.Sprintf("Push to %s: %s", host, summarizeAction(action, fCopy))
	h := tm.Create("manage_push", "push", label, returnURL, host, []string{host})

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				msg := fmt.Sprintf("push panic: %v", rec)
				h.SetItemError(0, msg, "")
				h.Complete(TaskFailed, "", msg, "")
			}
		}()
		h.SetItemRunning(0)
		o.mu.Lock()
		hook := o.pushActionHook
		o.mu.Unlock()
		var res *Result
		var err error
		if hook != nil {
			res, err = hook(mon, host, action, fCopy, save)
		} else {
			res, err = o.PushActionNow(mon, host, action, fCopy, save)
		}
		if err != nil {
			h.SetItemError(0, err.Error(), "")
			h.Complete(TaskFailed, "", err.Error(), "")
			return
		}
		if !res.OK {
			msg := "push failed: " + res.Error
			h.SetItemError(0, msg, res.Output)
			h.Complete(TaskFailed, "", msg, "")
			return
		}
		h.SetItemOK(0, "pushed & refreshed", res.Output, "")
		h.Complete(TaskCompleted, "Pushed to "+host, "", "")
	}()

	snap := h.Snapshot()
	return &snap, nil
}
