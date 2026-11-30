package fw

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestStartLoadBackgroundProgressAndCompletion(t *testing.T) {
	reg := NewRegistry()
	reg.SetLoadConcurrency(2)

	gates := map[string]chan struct{}{
		"10.0.0.1": make(chan struct{}),
		"10.0.0.2": make(chan struct{}),
		"10.0.0.3": make(chan struct{}),
		"10.0.0.4": make(chan struct{}),
	}
	started := make(chan string, 10)
	var seenMu sync.Mutex
	seenCreds := map[string]string{}

	reg.SetProbe(func(host, user, password string) ProbeResult {
		seenMu.Lock()
		seenCreds[host] = user + ":" + password
		seenMu.Unlock()
		started <- host
		<-gates[host]
		if host == "10.0.0.3" {
			return ProbeResult{Host: host, Error: "connection refused"}
		}
		return ProbeResult{Host: host, OK: true, Product: "NS5GT", Version: "5.4.0"}
	})

	var dbMu sync.Mutex
	dbSaved := map[string]string{}
	onLoad := func(host, user, password, product, version, status, errMsg string) {
		dbMu.Lock()
		dbSaved[host] = status
		dbMu.Unlock()
	}

	csv := strings.Join([]string{
		"ip_or_hostname,user,password",
		"10.0.0.1,olduser,oldpass",
		"10.0.0.2,admin,pass2",
		"badline_missing_cols",
		"10.0.0.3,admin,pass3",
		"10.0.0.4,admin,pass4",
		"10.0.0.1,newuser,newpass", // duplicate host: should dedup with latest creds
	}, "\n")

	job := reg.StartLoad(csv, onLoad)
	if !strings.HasPrefix(job.ID, "load-") {
		t.Fatalf("expected load- prefix on job ID, got %q", job.ID)
	}
	if job.Status != LoadJobRunning {
		t.Fatalf("initial status = %q, want %q", job.Status, LoadJobRunning)
	}
	if job.Total != 4 {
		t.Fatalf("initial total = %d, want 4 (deduped)", job.Total)
	}
	if len(job.LineErrors) != 1 {
		t.Fatalf("line errors = %v, want 1", job.LineErrors)
	}

	// Wait for the first 2 workers to start (concurrency=2).
	firstTwo := map[string]bool{}
	for i := 0; i < 2; i++ {
		select {
		case h := <-started:
			firstTwo[h] = true
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for initial workers to start")
		}
	}

	mid, ok := reg.LoadJob(job.ID)
	if !ok {
		t.Fatal("LoadJob returned not found")
	}
	if mid.InProgress != 2 || mid.Queued != 2 || mid.Done != 0 {
		t.Fatalf("unexpected mid counts: in_progress=%d queued=%d done=%d", mid.InProgress, mid.Queued, mid.Done)
	}
	if len(reg.ActiveLoadJobs()) != 1 {
		t.Fatalf("active jobs = %d, want 1", len(reg.ActiveLoadJobs()))
	}

	// Unblock 10.0.0.1 and wait until Done reaches 1.
	close(gates["10.0.0.1"])
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cur, _ := reg.LoadJob(job.ID)
		if cur.Done >= 1 {
			if cur.Percent != 25 || cur.Succeeded != 1 {
				t.Fatalf("after 1 done: percent=%d succeeded=%d", cur.Percent, cur.Succeeded)
			}
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Verify 10.0.0.1 is already in the registry with the deduplicated newer creds.
	e1 := reg.Get("10.0.0.1")
	if e1 == nil || e1.User != "newuser" || e1.Password != "newpass" || e1.Status != "connected" {
		t.Fatalf("registry entry for 10.0.0.1 = %+v", e1)
	}

	// Release remaining hosts.
	close(gates["10.0.0.2"])
	close(gates["10.0.0.3"])
	close(gates["10.0.0.4"])

	done, ok := reg.WaitLoadJob(job.ID)
	if !ok {
		t.Fatal("WaitLoadJob returned not found")
	}
	if done.Status != LoadJobCompleted {
		t.Fatalf("final status = %q, want %q", done.Status, LoadJobCompleted)
	}
	if done.Total != 4 || done.Done != 4 || done.Succeeded != 3 || done.Failed != 1 || done.Percent != 100 {
		t.Fatalf("unexpected final counts: %+v", done)
	}
	if len(reg.ActiveLoadJobs()) != 0 {
		t.Fatalf("active jobs after completion = %d, want 0", len(reg.ActiveLoadJobs()))
	}
	if seenCreds["10.0.0.1"] != "newuser:newpass" {
		t.Fatalf("expected deduped creds for 10.0.0.1, got %q", seenCreds["10.0.0.1"])
	}

	dbMu.Lock()
	if len(dbSaved) != 4 || dbSaved["10.0.0.3"] != "error" || dbSaved["10.0.0.4"] != "connected" {
		t.Fatalf("unexpected db callbacks: %v", dbSaved)
	}
	dbMu.Unlock()

	msg, errs := reg.LastMessage()
	if !strings.Contains(msg, job.ID) || !strings.Contains(msg, "3 connected") || len(errs) != 1 {
		t.Fatalf("unexpected last message: msg=%q errs=%v", msg, errs)
	}
}

func TestStartLoadProbePanicRecovered(t *testing.T) {
	reg := NewRegistry()
	reg.SetProbe(func(host, user, password string) ProbeResult {
		if host == "10.0.0.1" {
			panic("boom")
		}
		return ProbeResult{Host: host, OK: true, Product: "SSG5"}
	})
	job := reg.StartLoad("10.0.0.1,u,p\n10.0.0.2,u,p\n", nil)
	done, ok := reg.WaitLoadJob(job.ID)
	if !ok {
		t.Fatal("job missing")
	}
	if done.Status != LoadJobCompleted || done.Succeeded != 1 || done.Failed != 1 {
		t.Fatalf("unexpected panic-recovery result: %+v", done)
	}
	if !strings.Contains(done.Items[0].Error, "probe panic") {
		t.Fatalf("expected panic error on item 0, got %+v", done.Items[0])
	}
}

func TestStartLoadOnlyParseErrors(t *testing.T) {
	reg := NewRegistry()
	job := reg.StartLoad("onlyonecol\n,u,p\n", nil)
	if job.Status != LoadJobFailed {
		t.Fatalf("status = %q, want %q", job.Status, LoadJobFailed)
	}
	if job.Total != 0 || len(job.LineErrors) != 2 {
		t.Fatalf("unexpected failed job: %+v", job)
	}
	if len(reg.ActiveLoadJobs()) != 0 {
		t.Fatalf("expected 0 active jobs")
	}
}

func TestStartLoadMultipleJobsOrderAndSynchronousLoad(t *testing.T) {
	reg := NewRegistry()
	reg.SetProbe(func(host, user, password string) ProbeResult {
		return ProbeResult{Host: host, OK: true, Product: "NS5GT", Version: "6.3"}
	})

	j1 := reg.StartLoad("10.1.0.1,u,p\n", nil)
	reg.WaitLoadJob(j1.ID)

	res := reg.Load("10.1.0.2,u,p\n10.1.0.3,u,p\n", nil)
	if len(res) != 2 || !res[0].OK || res[0].Host != "10.1.0.2" || res[1].Host != "10.1.0.3" {
		t.Fatalf("Load() results = %+v", res)
	}

	jobs := reg.LoadJobs()
	if len(jobs) != 2 {
		t.Fatalf("jobs count = %d, want 2", len(jobs))
	}
	if jobs[0].ID == j1.ID || jobs[1].ID != j1.ID {
		t.Fatalf("expected newest-first order: %+v", jobs)
	}

	// Verify job retention cap keeps memory bounded.
	for i := 0; i < maxRetainedLoadJobs+10; i++ {
		j := reg.StartLoad(fmt.Sprintf("10.2.0.%d,u,p\n", i), nil)
		reg.WaitLoadJob(j.ID)
	}
	if got := len(reg.LoadJobs()); got != maxRetainedLoadJobs {
		t.Fatalf("retained jobs = %d, want %d", got, maxRetainedLoadJobs)
	}
}
