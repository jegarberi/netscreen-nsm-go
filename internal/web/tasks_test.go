package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"juniper/internal/fw"
	"juniper/internal/screenos"
)

func testFullServer(t *testing.T) (*Server, http.Handler, *fw.Registry, *fw.DB, *fw.Ops, *fw.Scheduler) {
	t.Helper()
	db, err := fw.OpenDB(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	reg := fw.NewRegistry()
	ops := fw.NewOps(reg, db)
	mon := fw.NewMonitor(reg, nil)
	sched := fw.NewScheduler(reg, db, nil)
	srv := New(reg, db, ops, mon, sched)
	return srv, srv.Handler(), reg, db, ops, sched
}

func postFormReq(h http.Handler, path string, vals url.Values, acceptJSON bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", path, strings.NewReader(vals.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if acceptJSON {
		req.Header.Set("Accept", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAsyncOpsApplyNavigateAwayAndBack(t *testing.T) {
	srv, h, reg, _, ops, _ := testFullServer(t)
	reg.Restore("10.0.0.1", "netscreen", "pw", "connected", "NS5GT", "5.4")
	reg.Restore("10.0.0.2", "netscreen", "pw", "connected", "NS5GT", "5.4")
	reg.Restore("10.0.0.3", "netscreen", "pw", "connected", "NS5GT", "5.4")

	planID, err := ops.MakePlanItems("Backup configuration", []fw.PlanItem{
		{Host: "10.0.0.1", Commands: []string{"get config"}},
		{Host: "10.0.0.2", Commands: []string{"get config"}},
		{Host: "10.0.0.3", Commands: []string{"get config"}},
	}, false)
	if err != nil {
		t.Fatal(err)
	}

	gates := map[string]chan struct{}{
		"10.0.0.1": make(chan struct{}),
		"10.0.0.2": make(chan struct{}),
		"10.0.0.3": make(chan struct{}),
	}
	ops.SetApplyItemHook(func(plan *fw.Plan, item fw.PlanItem) fw.Result {
		<-gates[item.Host]
		if item.Host == "10.0.0.3" {
			return fw.Result{Host: item.Host, OK: false, Error: "connection refused"}
		}
		return fw.Result{Host: item.Host, OK: true, Output: "500 chars", Backup: "17"}
	})

	// POST /ops/apply must return immediately with 303 redirect to /?task=op-...#operations.
	donePost := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		donePost <- postFormReq(h, "/ops/apply", url.Values{"plan": {planID}}, false)
	}()
	var rr *httptest.ResponseRecorder
	select {
	case rr = <-donePost:
	case <-time.After(1 * time.Second):
		t.Fatal("POST /ops/apply blocked instead of running in background")
	}
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("POST /ops/apply = %d, want 303", rr.Code)
	}
	loc := rr.Header().Get("Location")
	if !strings.HasPrefix(loc, "/?task=op-") || !strings.HasSuffix(loc, "#operations") {
		t.Fatalf("unexpected redirect location: %q", loc)
	}
	u, _ := url.Parse(loc)
	taskID := u.Query().Get("task")

	// Navigate away to other pages: topbar pill and /tasks page report live job.
	for _, p := range []string{"/manage", "/jobs", "/tasks", "/tasks?id=" + taskID, "/nsm"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", p, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), taskID) || !strings.Contains(rec.Body.String(), "topbar-load-job") {
			t.Errorf("GET %s missing running task indicator for %s", p, taskID)
		}
	}

	// Complete 1 host while navigated away.
	close(gates["10.0.0.1"])
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tk, _ := srv.Tasks().Get(taskID)
		if tk.Done == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Status API reports 1/3 (33%) running.
	stRec := httptest.NewRecorder()
	h.ServeHTTP(stRec, httptest.NewRequest("GET", "/tasks/status?id="+taskID+"&include=ops", nil))
	if stRec.Code != http.StatusOK {
		t.Fatalf("GET /tasks/status = %d, want 200", stRec.Code)
	}
	var st taskStatusResponse
	if err := json.Unmarshal(stRec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Task == nil || st.Task.ID != taskID || st.Task.Done != 1 || st.Task.Percent != 33 || st.ActiveCount != 1 {
		t.Fatalf("unexpected mid task status: %+v (active=%d)", st.Task, st.ActiveCount)
	}

	// Navigate back to plain "/" (no query params): active ops task is shown automatically.
	backRec := httptest.NewRecorder()
	h.ServeHTTP(backRec, httptest.NewRequest("GET", "/", nil))
	if !strings.Contains(backRec.Body.String(), taskID) || !strings.Contains(backRec.Body.String(), "1 / 3 (33%)") {
		t.Errorf("GET / missing mid-progress for running ops task %s", taskID)
	}

	// Finish remaining hosts.
	close(gates["10.0.0.2"])
	close(gates["10.0.0.3"])
	srv.Tasks().Wait(taskID)

	// Final status includes ops_html with download backup link and error.
	finalSt := httptest.NewRecorder()
	h.ServeHTTP(finalSt, httptest.NewRequest("GET", "/tasks/status?id="+taskID+"&include=ops", nil))
	var st2 taskStatusResponse
	_ = json.Unmarshal(finalSt.Body.Bytes(), &st2)
	if st2.Task.Status != fw.TaskCompleted || st2.Task.Succeeded != 2 || st2.Task.Failed != 1 || st2.ActiveCount != 0 {
		t.Fatalf("unexpected final task status: %+v", st2.Task)
	}
	if !strings.Contains(st2.OpsHTML, "download backup") || !strings.Contains(st2.OpsHTML, "connection refused") {
		t.Errorf("final ops_html missing results: %q", st2.OpsHTML)
	}
}

func TestAsyncAllLongRunningEndpoints(t *testing.T) {
	srv, h, reg, db, ops, sched := testFullServer(t)
	reg.Restore("10.5.0.1", "netscreen", "pw", "connected", "NS5GT", "5.4")
	reg.Restore("10.5.0.2", "netscreen", "pw", "connected", "NS5GT", "5.4")

	// 1. POST /script/preview -> 202 JSON + plan created asynchronously.
	ops.SetRunScriptHostHook(func(host string) ([]string, []string, error) {
		return []string{"set policy id 1 disable"}, []string{"echo " + host}, nil
	})
	rScript := postFormReq(h, "/script/preview", url.Values{
		"host":   {"10.5.0.1", "10.5.0.2"},
		"script": {"echo hi\nrun set policy id 1 disable"},
	}, true)
	if rScript.Code != http.StatusAccepted {
		t.Fatalf("POST /script/preview JSON = %d, want 202", rScript.Code)
	}
	var tScript fw.Task
	_ = json.Unmarshal(rScript.Body.Bytes(), &tScript)
	if !strings.HasPrefix(tScript.ID, "script-") {
		t.Fatalf("unexpected script task: %+v", tScript)
	}
	doneScript, _ := srv.Tasks().Wait(tScript.ID)
	if doneScript.Status != fw.TaskCompleted || doneScript.PlanID == "" {
		t.Fatalf("script task failed: %+v", doneScript)
	}

	// 2. POST /ids/align -> 303 redirect to /?task=align-...#operations.
	ops.SetReadAlignHostHook(func(host string) (fw.DeviceAlign, error) {
		id := 3
		if host == "10.5.0.2" {
			id = 8
		}
		return fw.DeviceAlign{
			Policies: []screenos.Policy{{ID: id, From: "Trust", To: "Untrust", Src: "web", Dst: "Any", Service: "HTTP", Action: "Permit"}},
			Details:  map[int]fw.PolicyDetail{id: {Status: "enabled", NAT: "off", WebFilter: "disabled", Shaping: "off", Scheduler: "n/a"}},
			Local:    map[string]bool{},
		}, nil
	})
	rAlign := postFormReq(h, "/ids/align", url.Values{"host": {"10.5.0.1", "10.5.0.2"}}, false)
	if rAlign.Code != http.StatusSeeOther || !strings.HasPrefix(rAlign.Header().Get("Location"), "/?task=align-") {
		t.Fatalf("POST /ids/align = %d loc=%q", rAlign.Code, rAlign.Header().Get("Location"))
	}
	uAlign, _ := url.Parse(rAlign.Header().Get("Location"))
	doneAlign, _ := srv.Tasks().Wait(uAlign.Query().Get("task"))
	if doneAlign.Status != fw.TaskCompleted || doneAlign.PlanID == "" {
		t.Fatalf("align task failed: %+v", doneAlign)
	}

	// 3. POST /device/refresh -> 303 redirect to /device?host=...&task=refresh-...
	ops.SetRefreshDeviceHook(func(mon *fw.Monitor, host string) (fw.RefreshResult, error) {
		return fw.RefreshResult{}, nil
	})
	rDevRef := postFormReq(h, "/device/refresh", url.Values{"host": {"10.5.0.1"}}, false)
	if rDevRef.Code != http.StatusSeeOther || !strings.Contains(rDevRef.Header().Get("Location"), "/device?host=10.5.0.1&task=refresh-") {
		t.Fatalf("POST /device/refresh = %d loc=%q", rDevRef.Code, rDevRef.Header().Get("Location"))
	}
	uDevRef, _ := url.Parse(rDevRef.Header().Get("Location"))
	doneDevRef, _ := srv.Tasks().Wait(uDevRef.Query().Get("task"))
	if doneDevRef.Status != fw.TaskCompleted {
		t.Fatalf("device refresh task failed: %+v", doneDevRef)
	}

	// 4. POST /manage/refresh -> 303 redirect to /manage?host=...&tab=...&task=refresh-...
	rManRef := postFormReq(h, "/manage/refresh", url.Values{"host": {"10.5.0.1"}, "tab": {"policies"}}, false)
	if rManRef.Code != http.StatusSeeOther || !strings.Contains(rManRef.Header().Get("Location"), "task=refresh-") {
		t.Fatalf("POST /manage/refresh = %d loc=%q", rManRef.Code, rManRef.Header().Get("Location"))
	}
	uManRef, _ := url.Parse(rManRef.Header().Get("Location"))
	doneManRef, _ := srv.Tasks().Wait(uManRef.Query().Get("task"))
	if doneManRef.Status != fw.TaskCompleted {
		t.Fatalf("manage refresh task failed: %+v", doneManRef)
	}

	// 5. POST /manage/push (staged) and POST /manage/stage (mode=push) -> background push-...
	_, err := ops.StageAction("10.5.0.1", "address_add", fw.Fields{"zone": "Trust", "name": "srv1", "ip": "10.0.0.10/32"})
	if err != nil {
		t.Fatal(err)
	}
	ops.SetPushStagedHook(func(mon *fw.Monitor, host string, save bool) (*fw.Result, error) {
		ops.ClearStagedChanges(host)
		return &fw.Result{Host: host, OK: true, Output: "config saved"}, nil
	})
	rPush := postFormReq(h, "/manage/push", url.Values{"host": {"10.5.0.1"}, "tab": {"addresses"}, "save": {"1"}}, false)
	if rPush.Code != http.StatusSeeOther || !strings.Contains(rPush.Header().Get("Location"), "task=push-") {
		t.Fatalf("POST /manage/push = %d loc=%q", rPush.Code, rPush.Header().Get("Location"))
	}
	uPush, _ := url.Parse(rPush.Header().Get("Location"))
	donePush, _ := srv.Tasks().Wait(uPush.Query().Get("task"))
	if donePush.Status != fw.TaskCompleted || donePush.Items[0].Output != "config saved" {
		t.Fatalf("manage push task failed: %+v", donePush)
	}

	ops.SetPushActionHook(func(mon *fw.Monitor, host, action string, f fw.Fields, save bool) (*fw.Result, error) {
		return &fw.Result{Host: host, OK: true, Output: "pushed now"}, nil
	})
	rPushNow := postFormReq(h, "/manage/stage", url.Values{
		"host": {"10.5.0.1"}, "tab": {"addresses"}, "action": {"address_add"}, "mode": {"push"},
		"zone": {"Trust"}, "name": {"srv2"}, "ip": {"10.0.0.11/32"},
	}, true)
	if rPushNow.Code != http.StatusAccepted {
		t.Fatalf("POST /manage/stage mode=push JSON = %d, want 202", rPushNow.Code)
	}
	var tPushNow fw.Task
	_ = json.Unmarshal(rPushNow.Body.Bytes(), &tPushNow)
	donePushNow, _ := srv.Tasks().Wait(tPushNow.ID)
	if donePushNow.Status != fw.TaskCompleted {
		t.Fatalf("push now task failed: %+v", donePushNow)
	}

	// 6. POST /jobs/run -> tracked sched-... background task.
	jid := db.AddJob("nightly", []string{"10.5.0.1", "10.5.0.2"}, 1440, "backup")
	sched.SetRunHostHook(func(j fw.Job, host string) (bool, string, string, string) {
		return true, "backup stored", "", "55"
	})
	rRun := postFormReq(h, "/jobs/run", url.Values{"id": {"1"}}, false)
	if rRun.Code != http.StatusSeeOther || !strings.Contains(rRun.Header().Get("Location"), "task=sched-") {
		t.Fatalf("POST /jobs/run = %d loc=%q (jid=%d)", rRun.Code, rRun.Header().Get("Location"), jid)
	}
	uRun, _ := url.Parse(rRun.Header().Get("Location"))
	doneRun, _ := srv.Tasks().Wait(uRun.Query().Get("task"))
	if doneRun.Status != fw.TaskCompleted || doneRun.Succeeded != 2 {
		t.Fatalf("sched run task failed: %+v", doneRun)
	}

	// 7. POST /configbackup -> tracked backup-... background task.
	sched.SetBackupHostHook(func(host string, jobID *int64) (int64, error) { return 88, nil })
	rBkp := postFormReq(h, "/configbackup", url.Values{"host": {"10.5.0.1"}}, false)
	if rBkp.Code != http.StatusSeeOther || !strings.Contains(rBkp.Header().Get("Location"), "task=backup-") {
		t.Fatalf("POST /configbackup = %d loc=%q", rBkp.Code, rBkp.Header().Get("Location"))
	}
	uBkp, _ := url.Parse(rBkp.Header().Get("Location"))
	doneBkp, _ := srv.Tasks().Wait(uBkp.Query().Get("task"))
	if doneBkp.Status != fw.TaskCompleted || doneBkp.Items[0].BackupID != "88" {
		t.Fatalf("configbackup task failed: %+v", doneBkp)
	}

	// 8. POST /jobs/upload -> tracked upload-... background task that stages a diff plan.
	bid := db.SaveBackup("10.5.0.1", nil, "set address Trust a 1.1.1.1 255.255.255.255\nset address Trust b 2.2.2.2 255.255.255.255\n")
	sched.SetRunningConfigHook(func(host string) (string, error) {
		return "set address Trust a 1.1.1.1 255.255.255.255\n", nil
	})
	rUp := postFormReq(h, "/jobs/upload", url.Values{"host": {"10.5.0.1"}, "backup": {itoa64(bid)}}, false)
	if rUp.Code != http.StatusSeeOther || !strings.HasPrefix(rUp.Header().Get("Location"), "/?task=upload-") {
		t.Fatalf("POST /jobs/upload = %d loc=%q", rUp.Code, rUp.Header().Get("Location"))
	}
	uUp, _ := url.Parse(rUp.Header().Get("Location"))
	doneUp, _ := srv.Tasks().Wait(uUp.Query().Get("task"))
	if doneUp.Status != fw.TaskCompleted || doneUp.PlanID == "" {
		t.Fatalf("upload diff task failed: %+v", doneUp)
	}

	// 9. GET /tasks lists all created background tasks including CSV loads!
	reg.SetProbe(func(host, user, password string) fw.ProbeResult {
		return fw.ProbeResult{Host: host, OK: true, Product: "NS5GT"}
	})
	lj := reg.StartLoad("10.5.0.9,u,p\n", nil)
	reg.WaitLoadJob(lj.ID)

	tasksRec := httptest.NewRecorder()
	h.ServeHTTP(tasksRec, httptest.NewRequest("GET", "/tasks", nil))
	if tasksRec.Code != http.StatusOK {
		t.Fatalf("GET /tasks = %d, want 200", tasksRec.Code)
	}
	tb := tasksRec.Body.String()
	for _, id := range []string{lj.ID, tScript.ID, doneAlign.ID, doneDevRef.ID, donePush.ID, doneRun.ID, doneBkp.ID, doneUp.ID} {
		if !strings.Contains(tb, id) {
			t.Errorf("GET /tasks missing task ID %s", id)
		}
	}

	// 10. Unknown task ID on /tasks/status returns 404.
	r404 := httptest.NewRecorder()
	h.ServeHTTP(r404, httptest.NewRequest("GET", "/tasks/status?id=op-nonexistent", nil))
	if r404.Code != http.StatusNotFound {
		t.Fatalf("unknown task status = %d, want 404", r404.Code)
	}
}
