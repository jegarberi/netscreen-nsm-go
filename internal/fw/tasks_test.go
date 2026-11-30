package fw

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"juniper/internal/screenos"
)

func TestTaskManagerLifecycleParallelAndRetention(t *testing.T) {
	tm := NewTaskManager()
	tm.SetConcurrency(2)

	h := tm.Create("ops_apply", "op", "Test parallel", "/#operations", "", []string{"h1", "h2", "h3"})
	if !strings.HasPrefix(h.ID(), "op-") {
		t.Fatalf("unexpected task ID %q", h.ID())
	}

	gate := make(chan struct{})
	started := make(chan int, 3)
	go func() {
		tm.RunParallel(h, func(idx int) {
			started <- idx
			<-gate
			if idx == 1 {
				panic("simulated worker panic")
			}
			h.SetItemOK(idx, "done", "cli output", "")
		})
		h.Complete(TaskCompleted, "finished", "", "")
	}()

	// With concurrency=2, exactly 2 items enter running first.
	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for parallel workers")
		}
	}
	mid, ok := tm.Get(h.ID())
	if !ok || mid.Status != TaskRunning || mid.InProgress != 2 || mid.Queued != 1 {
		t.Fatalf("unexpected mid snapshot: %+v", mid)
	}
	if len(tm.Active()) != 1 {
		t.Fatalf("active tasks = %d, want 1", len(tm.Active()))
	}

	close(gate)
	done, ok := tm.Wait(h.ID())
	if !ok {
		t.Fatal("Wait returned not found")
	}
	if done.Status != TaskCompleted || done.Done != 3 || done.Succeeded != 2 || done.Failed != 1 || done.Percent != 100 {
		t.Fatalf("unexpected final task: %+v", done)
	}
	if !strings.Contains(done.Items[1].Error, "worker panic") {
		t.Fatalf("expected panic error recorded on item 1, got %+v", done.Items[1])
	}
	if len(tm.Active()) != 0 {
		t.Fatalf("active tasks after completion = %d, want 0", len(tm.Active()))
	}

	// Verify bounded retention.
	for i := 0; i < maxRetainedTasks+15; i++ {
		th := tm.Create("test", "t", fmt.Sprintf("task-%d", i), "/", "", nil)
		th.Complete(TaskCompleted, "ok", "", "")
	}
	if got := len(tm.List()); got != maxRetainedTasks {
		t.Fatalf("retained tasks = %d, want %d", got, maxRetainedTasks)
	}
}

func TestOpsStartApplyBackgroundProgress(t *testing.T) {
	reg := NewRegistry()
	reg.Restore("10.0.0.1", "u", "p", "connected", "NS5GT", "5.4")
	reg.Restore("10.0.0.2", "u", "p", "connected", "NS5GT", "5.4")
	reg.Restore("10.0.0.3", "u", "p", "connected", "NS5GT", "5.4")

	ops := NewOps(reg, nil)
	planID, err := ops.MakePlanItems("Backup all", []PlanItem{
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
	ops.SetApplyItemHook(func(plan *Plan, item PlanItem) Result {
		<-gates[item.Host]
		if item.Host == "10.0.0.3" {
			return Result{Host: item.Host, OK: false, Error: "ssh timeout"}
		}
		return Result{Host: item.Host, OK: true, Output: "123 chars", Backup: "42"}
	})

	tm := NewTaskManager()
	task, err := ops.StartApply(tm, planID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(task.ID, "op-") || task.Total != 3 || task.Status != TaskRunning {
		t.Fatalf("unexpected initial apply task: %+v", task)
	}

	// Re-applying the same consumed plan ID fails synchronously.
	if _, err := ops.StartApply(tm, planID); err == nil {
		t.Fatal("expected error re-applying consumed plan")
	}

	close(gates["10.0.0.1"])
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cur, _ := tm.Get(task.ID)
		if cur.Done == 1 {
			if cur.Percent != 33 || cur.Succeeded != 1 {
				t.Fatalf("unexpected 1/3 snapshot: %+v", cur)
			}
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	close(gates["10.0.0.2"])
	close(gates["10.0.0.3"])
	done, _ := tm.Wait(task.ID)
	if done.Status != TaskCompleted || done.Succeeded != 2 || done.Failed != 1 || done.Percent != 100 {
		t.Fatalf("unexpected final apply task: %+v", done)
	}
	if done.Items[0].BackupID != "42" {
		t.Fatalf("expected backup ID on item 0, got %+v", done.Items[0])
	}
	_, msg, curPlan, results := ops.Snapshot()
	if curPlan != nil || len(results) != 3 || !strings.Contains(msg, "2/3 ok") {
		t.Fatalf("unexpected ops snapshot after apply: msg=%q results=%d", msg, len(results))
	}
}

func TestOpsStartScriptAndAlignBackground(t *testing.T) {
	reg := NewRegistry()
	reg.Restore("10.1.0.1", "u", "p", "connected", "NS5GT", "5.4")
	reg.Restore("10.1.0.2", "u", "p", "connected", "NS5GT", "5.4")
	ops := NewOps(reg, nil)
	tm := NewTaskManager()

	// Invalid script syntax fails synchronously without spawning a task.
	if _, err := ops.StartScriptPlan(tm, "if $x\n  echo unclosed", []string{"10.1.0.1"}); err == nil {
		t.Fatal("expected synchronous syntax error")
	}

	ops.SetRunScriptHostHook(func(host string) ([]string, []string, error) {
		return []string{"set policy id 1 disable"}, []string{"echo from " + host}, nil
	})
	st, err := ops.StartScriptPlan(tm, "echo hi\nrun set policy id 1 disable", []string{"10.1.0.1", "10.1.0.2"})
	if err != nil {
		t.Fatal(err)
	}
	stDone, _ := tm.Wait(st.ID)
	if stDone.Status != TaskCompleted || stDone.Succeeded != 2 || stDone.PlanID == "" {
		t.Fatalf("unexpected script task: %+v", stDone)
	}

	// Align with <2 hosts fails synchronously.
	if _, err := ops.StartAlignPlan(tm, []string{"10.1.0.1"}); err == nil {
		t.Fatal("expected synchronous error for <2 hosts")
	}

	ops.SetReadAlignHostHook(func(host string) (DeviceAlign, error) {
		id := 5
		if host == "10.1.0.2" {
			id = 9
		}
		return DeviceAlign{
			Policies: []screenos.Policy{{ID: id, From: "Trust", To: "Untrust", Src: "web", Dst: "Any", Service: "HTTP", Action: "Permit"}},
			Details:  map[int]PolicyDetail{id: {Status: "enabled", NAT: "off", WebFilter: "disabled", Shaping: "off", Scheduler: "n/a"}},
			Local:    map[string]bool{},
		}, nil
	})
	at, err := ops.StartAlignPlan(tm, []string{"10.1.0.1", "10.1.0.2"})
	if err != nil {
		t.Fatal(err)
	}
	atDone, _ := tm.Wait(at.ID)
	if atDone.Status != TaskCompleted || atDone.Succeeded != 2 || atDone.PlanID == "" {
		t.Fatalf("unexpected align task: %+v", atDone)
	}
}

func TestSchedulerStartRunNowAndBackupBackground(t *testing.T) {
	db, err := OpenDB(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	reg := NewRegistry()
	reg.Restore("10.2.0.1", "u", "p", "connected", "NS5GT", "5.4")
	reg.Restore("10.2.0.2", "u", "p", "connected", "NS5GT", "5.4")
	jid := db.AddJob("nightly", []string{"10.2.0.1", "10.2.0.2"}, 1440, "backup")

	sched := NewScheduler(reg, db, nil)
	tm := NewTaskManager()
	gate := make(chan struct{})
	sched.SetRunHostHook(func(j Job, host string) (bool, string, string, string) {
		<-gate
		return true, "backup stored", "", "7"
	})

	task, err := sched.StartRunNow(tm, jid)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(task.ID, "sched-") || task.Total != 2 {
		t.Fatalf("unexpected sched task: %+v", task)
	}
	// Overlapping run while in flight is rejected synchronously.
	if _, err := sched.StartRunNow(tm, jid); err == nil {
		t.Fatal("expected overlap rejection while scheduled job is running")
	}

	close(gate)
	done, _ := tm.Wait(task.ID)
	if done.Status != TaskCompleted || done.Succeeded != 2 {
		t.Fatalf("unexpected completed sched task: %+v", done)
	}

	// Single-host backup task.
	sched.SetBackupHostHook(func(host string, jobID *int64) (int64, error) {
		return 99, nil
	})
	bt, err := sched.StartBackupHost(tm, "10.2.0.1", "/configcheck?host=10.2.0.1")
	if err != nil {
		t.Fatal(err)
	}
	bDone, _ := tm.Wait(bt.ID)
	if bDone.Status != TaskCompleted || bDone.Items[0].BackupID != "99" {
		t.Fatalf("unexpected backup task: %+v", bDone)
	}
}
