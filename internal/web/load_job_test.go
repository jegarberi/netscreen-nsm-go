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
)

func testServerWithComponents(t *testing.T) (http.Handler, *fw.Registry, *fw.DB, *fw.Ops) {
	t.Helper()
	db, err := fw.OpenDB(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	reg := fw.NewRegistry()
	ops := fw.NewOps(reg, db)
	h := New(reg, db, ops, fw.NewMonitor(reg, nil), fw.NewScheduler(reg, db, nil)).Handler()
	return h, reg, db, ops
}

func TestFirewallsLoadBackgroundNavigateAwayAndBack(t *testing.T) {
	h, reg, db, ops := testServerWithComponents(t)
	reg.SetLoadConcurrency(2)

	// Simulate an older operation message so we verify navigating back to "/"
	// still focuses the Firewalls tab while a load job is running.
	ops.SetMessage("older op message")

	gates := map[string]chan struct{}{
		"192.168.10.1": make(chan struct{}),
		"192.168.10.2": make(chan struct{}),
		"192.168.10.3": make(chan struct{}),
	}
	started := make(chan string, 10)
	reg.SetProbe(func(host, user, password string) fw.ProbeResult {
		started <- host
		<-gates[host]
		if host == "192.168.10.3" {
			return fw.ProbeResult{Host: host, Error: "ssh timeout"}
		}
		return fw.ProbeResult{Host: host, OK: true, Product: "NS5GT", Version: "5.4.0r3a"}
	})

	csv := "192.168.10.1,netscreen,secret1\n192.168.10.2,netscreen,secret2\n192.168.10.3,netscreen,secret3\n"
	form := url.Values{"csv": {csv}}
	req := httptest.NewRequest("POST", "/firewalls/load", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	// POST must return immediately without blocking on the gated probes.
	donePost := make(chan struct{})
	go func() {
		h.ServeHTTP(rr, req)
		close(donePost)
	}()
	select {
	case <-donePost:
	case <-time.After(1 * time.Second):
		t.Fatal("POST /firewalls/load blocked instead of running in background")
	}

	if rr.Code != http.StatusSeeOther {
		t.Fatalf("POST /firewalls/load status = %d, want 303", rr.Code)
	}
	loc := rr.Header().Get("Location")
	if !strings.HasPrefix(loc, "/?load_job=load-") || !strings.HasSuffix(loc, "#firewalls") {
		t.Fatalf("unexpected redirect location: %q", loc)
	}
	parsedLoc, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("parse redirect location: %v", err)
	}
	jobID := parsedLoc.Query().Get("load_job")
	if jobID == "" {
		t.Fatal("missing load_job ID in redirect")
	}

	// Wait for first worker to enter probe.
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("probe did not start in background")
	}

	// Navigate away to other pages while job is running: job continues and
	// topbar shows clickable live progress pill.
	for _, otherPath := range []string{"/manage", "/jobs", "/nsm", "/device", "/help", "/examples", "/history"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", otherPath, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", otherPath, rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, "topbar-load-job") || !strings.Contains(body, jobID) {
			t.Errorf("GET %s missing topbar running job pill for %s", otherPath, jobID)
		}
		if otherPath == "/jobs" && !strings.Contains(body, "Firewall import jobs (background)") {
			t.Errorf("GET /jobs missing background import jobs summary card")
		}
	}

	// Finish one firewall while user is on another page.
	close(gates["192.168.10.1"])
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		j, _ := reg.LoadJob(jobID)
		if j.Done == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Poll status JSON endpoint with tables and verify progress + zero password leakage.
	stRec := httptest.NewRecorder()
	h.ServeHTTP(stRec, httptest.NewRequest("GET", "/firewalls/load/status?id="+jobID+"&include=tables", nil))
	if stRec.Code != http.StatusOK {
		t.Fatalf("status endpoint = %d, want 200", stRec.Code)
	}
	if strings.Contains(stRec.Body.String(), "secret1") || strings.Contains(stRec.Body.String(), "secret2") {
		t.Fatal("status JSON leaked device passwords")
	}
	var st loadStatusResponse
	if err := json.Unmarshal(stRec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal status JSON: %v", err)
	}
	if st.Job == nil || st.Job.ID != jobID || st.Job.Status != fw.LoadJobRunning || st.Job.Done != 1 || st.Job.Total != 3 || st.Job.Percent != 33 {
		t.Fatalf("unexpected mid status JSON: %+v", st.Job)
	}
	if st.ActiveCount != 1 || st.LoadedCount != 1 || len(st.Firewalls) != 1 || len(st.Devices) != 1 {
		t.Fatalf("unexpected mid counts/tables: active=%d loaded=%d fw=%d dev=%d",
			st.ActiveCount, st.LoadedCount, len(st.Firewalls), len(st.Devices))
	}

	// Navigate BACK to plain "/" (no query param): progress of the active job
	// must still be shown automatically, with Firewalls as the default tab.
	backRec := httptest.NewRecorder()
	h.ServeHTTP(backRec, httptest.NewRequest("GET", "/", nil))
	if backRec.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", backRec.Code)
	}
	backBody := backRec.Body.String()
	for _, want := range []string{
		jobID,
		"1 / 3 (33%)",
		"Running",
		"192.168.10.1",
		"192.168.10.2",
		"192.168.10.3",
		`var DEFAULT = "firewalls";`,
		"/firewalls/load/status?include=tables",
	} {
		if !strings.Contains(backBody, want) {
			t.Errorf("GET / (navigated back) missing %q", want)
		}
	}

	// Permalink /firewalls/load/job?id=... redirects to /?load_job=...#firewalls.
	permRec := httptest.NewRecorder()
	h.ServeHTTP(permRec, httptest.NewRequest("GET", "/firewalls/load/job?id="+jobID, nil))
	if permRec.Code != http.StatusSeeOther || permRec.Header().Get("Location") != "/?load_job="+jobID+"#firewalls" {
		t.Fatalf("permalink redirect = %d %q", permRec.Code, permRec.Header().Get("Location"))
	}

	// Unblock remaining firewalls and wait for completion.
	close(gates["192.168.10.2"])
	close(gates["192.168.10.3"])
	reg.WaitLoadJob(jobID)

	// Verify final JSON status & DB persistence.
	finalSt := httptest.NewRecorder()
	h.ServeHTTP(finalSt, httptest.NewRequest("GET", "/firewalls/load/status?id="+jobID+"&include=tables", nil))
	var st2 loadStatusResponse
	if err := json.Unmarshal(finalSt.Body.Bytes(), &st2); err != nil {
		t.Fatalf("unmarshal final status: %v", err)
	}
	if st2.Job.Status != fw.LoadJobCompleted || st2.Job.Done != 3 || st2.Job.Succeeded != 2 || st2.Job.Failed != 1 || st2.Job.Percent != 100 || st2.ActiveCount != 0 {
		t.Fatalf("unexpected final status JSON: %+v (active=%d)", st2.Job, st2.ActiveCount)
	}
	if len(db.Devices(false)) != 3 {
		t.Fatalf("db devices count = %d, want 3", len(db.Devices(false)))
	}

	// Verify GET /?load_job=<id> after completion shows completed status, 100%,
	// and no running topbar pill.
	doneRec := httptest.NewRecorder()
	h.ServeHTTP(doneRec, httptest.NewRequest("GET", "/?load_job="+jobID, nil))
	doneBody := doneRec.Body.String()
	for _, want := range []string{jobID, "Completed with errors", "3 / 3 (100%)", "ssh timeout", "NS5GT 5.4.0r3a"} {
		if !strings.Contains(doneBody, want) {
			t.Errorf("GET /?load_job after completion missing %q", want)
		}
	}
	if strings.Contains(doneBody, "id=topbar-load-job") {
		t.Error("topbar running pill should not appear once no load jobs are running")
	}
}

func TestFirewallsLoadJSONAPIAndValidation(t *testing.T) {
	h, reg, _, _ := testServerWithComponents(t)
	reg.SetProbe(func(host, user, password string) fw.ProbeResult {
		return fw.ProbeResult{Host: host, OK: true, Product: "SSG5", Version: "6.3"}
	})

	// 1. Empty CSV (HTML) -> 303 redirect to /#firewalls + message.
	emptyReq := httptest.NewRequest("POST", "/firewalls/load", strings.NewReader("csv=   "))
	emptyReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rrEmpty := httptest.NewRecorder()
	h.ServeHTTP(rrEmpty, emptyReq)
	if rrEmpty.Code != http.StatusSeeOther || rrEmpty.Header().Get("Location") != "/#firewalls" {
		t.Fatalf("empty HTML load = %d %q", rrEmpty.Code, rrEmpty.Header().Get("Location"))
	}

	// 2. Empty CSV (JSON) -> 400 JSON.
	emptyJSON := httptest.NewRequest("POST", "/firewalls/load", strings.NewReader("csv="))
	emptyJSON.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	emptyJSON.Header.Set("Accept", "application/json")
	rrEmptyJSON := httptest.NewRecorder()
	h.ServeHTTP(rrEmptyJSON, emptyJSON)
	if rrEmptyJSON.Code != http.StatusBadRequest {
		t.Fatalf("empty JSON load = %d, want 400", rrEmptyJSON.Code)
	}

	// 3. Valid CSV (JSON) -> 202 Accepted with LoadJob ID.
	form := url.Values{"csv": {"10.9.9.1,u,p\n10.9.9.2,u,p\n"}}
	jsonReq := httptest.NewRequest("POST", "/firewalls/load", strings.NewReader(form.Encode()))
	jsonReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	jsonReq.Header.Set("Accept", "application/json")
	rrJSON := httptest.NewRecorder()
	h.ServeHTTP(rrJSON, jsonReq)
	if rrJSON.Code != http.StatusAccepted {
		t.Fatalf("valid JSON load = %d, want 202", rrJSON.Code)
	}
	var job fw.LoadJob
	if err := json.Unmarshal(rrJSON.Body.Bytes(), &job); err != nil {
		t.Fatalf("decode 202 job: %v", err)
	}
	if !strings.HasPrefix(job.ID, "load-") || job.Total != 2 {
		t.Fatalf("unexpected 202 job: %+v", job)
	}
	reg.WaitLoadJob(job.ID)

	// 4. Unknown job ID -> 404 on status API, friendly message on HTML.
	rr404 := httptest.NewRecorder()
	h.ServeHTTP(rr404, httptest.NewRequest("GET", "/firewalls/load/status?id=load-missing", nil))
	if rr404.Code != http.StatusNotFound {
		t.Fatalf("unknown job status = %d, want 404", rr404.Code)
	}
	rrNotFoundHTML := httptest.NewRecorder()
	h.ServeHTTP(rrNotFoundHTML, httptest.NewRequest("GET", "/?load_job=load-missing", nil))
	if rrNotFoundHTML.Code != http.StatusOK || !strings.Contains(rrNotFoundHTML.Body.String(), "load-missing") || !strings.Contains(rrNotFoundHTML.Body.String(), "not found") {
		t.Fatalf("unknown job HTML missing friendly notice")
	}

	// 5. Start a second job and verify recent jobs switcher lists both IDs.
	j2 := reg.StartLoad("10.9.9.3,u,p\n", nil)
	reg.WaitLoadJob(j2.ID)
	rrMulti := httptest.NewRecorder()
	h.ServeHTTP(rrMulti, httptest.NewRequest("GET", "/", nil))
	body := rrMulti.Body.String()
	if !strings.Contains(body, "Recent import jobs:") || !strings.Contains(body, job.ID) || !strings.Contains(body, j2.ID) {
		t.Errorf("GET / missing recent jobs switcher with both %s and %s", job.ID, j2.ID)
	}
}
