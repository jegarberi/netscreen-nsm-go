package web

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strings"

	"juniper/internal/fw"
)

// Retrier returns the server's deferred-launch watcher. Call Start on it once the
// server is running.
func (s *Server) Retrier() *fw.Retrier { return s.retry }

// Launch kinds that can be deferred and rebuilt from a stored spec.
const (
	kindOpsPreview    = "ops_preview"
	kindScriptPreview = "script_preview"
	kindAlignPreview  = "align_preview"
)

// launchSpec holds the form inputs a device launch needs, so it can be started
// again later for other hosts (including after a restart).
type launchSpec struct {
	Action string    `json:"action,omitempty"`
	Fields fw.Fields `json:"fields,omitempty"`
	Save   bool      `json:"save,omitempty"`
	Script string    `json:"script,omitempty"`
}

// startLaunch runs one device launch of the given kind for hosts. Live launches
// and restored watches both go through here.
func (s *Server) startLaunch(kind string, sp launchSpec, hosts []string) (*fw.Task, error) {
	switch kind {
	case kindOpsPreview:
		return s.ops.StartMakePlan(s.tasks, sp.Action, sp.Fields, hosts, sp.Save)
	case kindScriptPreview:
		return s.ops.StartScriptPlan(s.tasks, sp.Script, hosts)
	case kindAlignPreview:
		return s.ops.StartAlignPlan(s.tasks, hosts)
	}
	return nil, fmt.Errorf("unknown launch kind %q", kind)
}

// bindLaunch rebuilds the relaunch function for a watch restored from the database.
func (s *Server) bindLaunch(kind string, spec []byte) (func(hosts []string) error, error) {
	var sp launchSpec
	if len(spec) > 0 {
		if err := json.Unmarshal(spec, &sp); err != nil {
			return nil, err
		}
	}
	switch kind {
	case kindOpsPreview, kindScriptPreview, kindAlignPreview:
	default:
		return nil, fmt.Errorf("unknown launch kind %q", kind)
	}
	return func(hosts []string) error {
		_, err := s.startLaunch(kind, sp, hosts)
		return err
	}, nil
}

// launchDeviceTask starts a device task for the hosts that are reachable now. With
// retry set, the unreachable hosts are watched and the same launch runs again for
// them once they answer SSH. The returned task is nil when every host is waiting;
// down lists the waiting hosts.
func (s *Server) launchDeviceTask(label, kind string, sp launchSpec, hosts []string, retry bool) (task *fw.Task, down []string, err error) {
	if !retry || len(hosts) == 0 {
		t, err := s.startLaunch(kind, sp, hosts)
		return t, nil, err
	}
	up, down := s.retry.Split(hosts)
	if len(up) > 0 {
		t, err := s.startLaunch(kind, sp, up)
		if err != nil {
			return nil, nil, err
		}
		task = t
	}
	if len(down) > 0 {
		spec, _ := json.Marshal(sp)
		s.retry.Add(label, kind, spec, down, func(h []string) error {
			_, err := s.startLaunch(kind, sp, h)
			return err
		})
	}
	return task, down, nil
}

// respondWaiting answers a launch that started no task because every host is
// unreachable. It is a JSON 202 for API callers and a redirect to Operations otherwise.
func (s *Server) respondWaiting(w http.ResponseWriter, r *http.Request, what string, down []string) {
	msg := fmt.Sprintf("%s: all %d selected host(s) unreachable; waiting and rechecking every 30 min: %s",
		what, len(down), strings.Join(down, ", "))
	s.ops.SetMessage(msg)
	if wantsJSON(r) {
		sendJSON(w, http.StatusAccepted, map[string]any{"waiting": down, "message": msg})
		return
	}
	http.Redirect(w, r, "/#operations", http.StatusSeeOther)
}

// retryCheckbox is the launch-form option that defers unreachable hosts.
const retryCheckbox = "<label title='Hosts that are unreachable now are rechecked every 30 minutes and the task runs on each one that answers.'>" +
	"<input type=checkbox name=retry_unreachable value=1> wait for unreachable hosts (recheck every 30 min)</label>"

// waitingCard lists the launches still waiting on unreachable hosts, with Cancel.
func (s *Server) waitingCard() string {
	watches := s.retry.List()
	if len(watches) == 0 {
		return ""
	}
	var rows strings.Builder
	for _, w := range watches {
		lastCheck := "not yet"
		if !w.LastCheck.IsZero() {
			lastCheck = w.LastCheck.Local().Format("15:04")
		}
		rows.WriteString(fmt.Sprintf(
			"<tr><td>%s</td><td class=mono>%s</td><td>%s</td><td>%s</td>"+
				"<td><form method=post action=/retry/cancel style='margin:0'>"+
				"<input type=hidden name=id value='%s'><button class=btn type=submit>Cancel</button></form></td></tr>",
			esc(w.Label), esc(strings.Join(w.Hosts, ", ")),
			esc(w.Since.Local().Format("2006-01-02 15:04")),
			esc(lastCheck),
			html.EscapeString(w.ID)))
	}
	return "<section class=card><header><h2>Waiting for unreachable hosts</h2><span class=muted>rechecked every 30 min</span></header><div class=body>" +
		"<table><thead><tr><th>Task</th><th>Hosts waiting</th><th>Since</th><th>Last check</th><th></th></tr></thead><tbody>" +
		rows.String() + "</tbody></table></div></section>"
}

// handleRetryCancel removes a waiting launch from the Tasks page.
func (s *Server) handleRetryCancel(w http.ResponseWriter, r *http.Request) {
	s.retry.Cancel(strings.TrimSpace(r.FormValue("id")))
	http.Redirect(w, r, "/tasks", http.StatusSeeOther)
}
