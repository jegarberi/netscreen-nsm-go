package web

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"juniper/internal/fw"
	"juniper/internal/screenos"
)

// /find searches the stored snapshot (never the device), keeps it after a failed
// poll, and returns to the same search after a live fetch.
func TestFindUsesSnapshot(t *testing.T) {
	db, err := fw.OpenDB(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	reg := fw.NewRegistry()
	// TEST-NET: an SSH attempt would hang or fail, and show up in the page.
	const host = "192.0.2.1"
	reg.Restore(host, "u", "p", "", "", "")
	save := func(id int) {
		db.SaveSnapshot(host, nil, nil, nil, true, "", &fw.DeviceData{Policies: []screenos.Policy{
			{ID: id, From: "Trust", To: "Untrust", Src: "lan", Dst: "Any", Service: "HTTP", Action: "Permit"}}})
	}
	ops := fw.NewOps(reg, db)
	ops.SetRefreshDeviceHook(func(*fw.Monitor, string) (fw.RefreshResult, error) {
		save(78)
		return fw.RefreshResult{}, nil
	})
	srv := New(reg, db, ops, fw.NewMonitor(reg, nil), fw.NewScheduler(reg, db, nil))
	get := func(path string) string {
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, httptest.NewRequest("GET", path, nil))
		return rr.Body.String()
	}
	if b := get("/find"); !strings.Contains(b, "No stored config") || !strings.Contains(b, "Fetch live config") {
		t.Error("without a snapshot, /find should offer a fetch")
	}
	if b := get("/find?host=stranger"); !strings.Contains(b, "not loaded: stranger") {
		t.Error("unloaded host should be refused")
	}
	save(77)
	db.SaveSnapshot(host, nil, nil, nil, false, "no ping reply", nil)
	if b := get("/find?host=" + host + "&src=lan"); !strings.Contains(b, "<b>IDs:</b> 77") || !strings.Contains(b, "stored at") {
		t.Error("search should use the stored config and show its time")
	}
	rr := postFormReq(srv.Handler(), "/device/refresh", url.Values{"host": {host}, "from": {"find"}, "src": {"lan"}}, false)
	loc, _ := url.Parse(rr.Header().Get("Location"))
	if rr.Code != 303 || loc.Path != "/find" || loc.Query().Get("src") != "lan" || loc.Query().Get("host") != host {
		t.Fatalf("got %d to %q", rr.Code, rr.Header().Get("Location"))
	}
	srv.Tasks().Wait(loc.Query().Get("task"))
	if b := get(loc.String()); !strings.Contains(b, "<b>IDs:</b> 78") || !strings.Contains(b, "id=task-card") {
		t.Error("fetched config not searched")
	}
}
