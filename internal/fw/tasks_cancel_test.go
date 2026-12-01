package fw

import "testing"

func TestCancelStopsQueuedItems(t *testing.T) {
	m := NewTaskManager()
	m.SetConcurrency(1) // one worker, so item order is deterministic
	h := m.Create("test", "job", "cancel test", "", "", []string{"a", "b", "c"})

	started := make(chan struct{})
	release := make(chan struct{})
	var ran []int
	go func() {
		m.RunParallel(h, func(idx int) {
			ran = append(ran, idx)
			if idx == 0 {
				close(started)
				<-release
			}
			h.SetItemOK(idx, "ok", "", "")
		})
		h.Complete(TaskCompleted, "", "", "")
	}()

	<-started
	if !m.Cancel(h.ID()) {
		t.Fatal("Cancel of a running task returned false")
	}
	close(release)

	task, ok := m.Wait(h.ID())
	if !ok {
		t.Fatal("task not found")
	}
	if task.Status != TaskCancelled {
		t.Fatalf("status = %q, want %q", task.Status, TaskCancelled)
	}
	if len(ran) != 1 || ran[0] != 0 {
		t.Fatalf("items run = %v, want only [0]", ran)
	}
	if task.Succeeded != 1 || task.Cancelled != 2 {
		t.Fatalf("succeeded=%d cancelled=%d, want 1 and 2", task.Succeeded, task.Cancelled)
	}
	if task.Done != 3 || task.Percent != 100 {
		t.Fatalf("done=%d percent=%d, want 3 and 100", task.Done, task.Percent)
	}
	if m.Cancel(h.ID()) {
		t.Fatal("Cancel of a finished task should return false")
	}
}
