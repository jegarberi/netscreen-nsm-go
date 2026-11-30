package web

import (
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"juniper/internal/fw"
	"juniper/internal/nsp"
	"juniper/internal/screenos"
)

func testServer(t *testing.T) http.Handler {
	t.Helper()
	db, err := fw.OpenDB(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	reg := fw.NewRegistry()
	return New(reg, db, fw.NewOps(reg, db), fw.NewMonitor(reg, nil), fw.NewScheduler(reg, db, nil)).Handler()
}

func TestRoutesGET(t *testing.T) {
	h := testServer(t)
	for _, path := range []string{"/", "/manage", "/jobs", "/tasks", "/history", "/help", "/examples", "/nsm"} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest("GET", path, nil))
		if rr.Code != 200 {
			t.Errorf("GET %s = %d, want 200", path, rr.Code)
		}
	}
}

func TestCSRFRejectsCrossSite(t *testing.T) {
	h := testServer(t)
	// A cross-site browser POST is rejected.
	req := httptest.NewRequest("POST", "/jobs/create", strings.NewReader("name=x&interval=1440"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Errorf("cross-site POST = %d, want 403", rr.Code)
	}
}

func TestCreateValidationRedirectEscaped(t *testing.T) {
	h := testServer(t)
	// Same-origin (no Sec-Fetch headers) is allowed; an invalid create redirects to
	// /jobs with an escaped error banner instead of silently going to /jobs.
	req := httptest.NewRequest("POST", "/jobs/create", strings.NewReader("name=&interval=0"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("same-origin POST = %d, want 303", rr.Code)
	}
	loc := rr.Header().Get("Location")
	if !strings.HasPrefix(loc, "/jobs?err=") || strings.ContainsAny(loc, " \"<>") {
		t.Errorf("redirect target not escaped: %q", loc)
	}
}

func TestAlignPreviewTooFewHosts(t *testing.T) {
	h := testServer(t)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("POST", "/ids/align", nil)) // no hosts selected
	if rr.Code != 200 {
		t.Fatalf("align = %d, want 200", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "alignment not planned") {
		t.Error("expected an 'alignment not planned' message in the page")
	}
}

func TestNSMPageShowsPairedDevicesAndEventHighlighting(t *testing.T) {
	db, err := fw.OpenDB(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	devKey, err := nsp.GenerateNetScreenKey(256)
	if err != nil {
		t.Fatal(err)
	}
	devIDHex := "012345678901234567890123456789012345678901"
	db.SaveNSMDeviceKey(devIDHex, "192.168.1.1", "pepe00", hex.EncodeToString(devKey.RSAPublicKey.Marshal()), time.Now())

	nsp.Events.Add("192.168.1.1", "tunnel-up", "AES-128-CBC id=012345678901")
	nsp.Events.Add("192.168.1.1", "message-3-failed", "unknown id=deadbeef")
	nsp.Events.Add("192.168.1.1", "heartbeat", "NthHB -> NthHBResp")

	reg := fw.NewRegistry()
	h := New(reg, db, fw.NewOps(reg, db), fw.NewMonitor(reg, nil), fw.NewScheduler(reg, db, nil)).Handler()

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/nsm", nil))
	if rr.Code != 200 {
		t.Fatalf("GET /nsm = %d, want 200", rr.Code)
	}
	if rr.Header().Get("Refresh") != "" {
		t.Errorf("expected client-side cancellable refresh (no HTTP Refresh header), got %q", rr.Header().Get("Refresh"))
	}
	body := rr.Body.String()
	for _, want := range []string{
		"Paired NSM devices",
		devIDHex,
		"256-bit RSA",
		"pepe00",
		"PET 0x81000102",
		"Pause auto-refresh",
		"Refresh now",
		"nsm-pause-btn",
		"color:#15803d;font-weight:600'>tunnel-up",
		"color:#b00;font-weight:600'>message-3-failed",
		"color:#6b7280'>heartbeat",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /nsm missing expected substring %q", want)
		}
	}

	// Host + decoded filtering and pause toggle.
	nsp.Events.AddDecoded("192.168.1.99", "nth-log", "[Traffic/Accept] TCP 10.0.0.1 -> 10.0.0.2:443", "policy=42 misc=only-host-99")
	nsp.Events.AddDecoded("192.168.1.88", "nsp-msg", "SET_REQ rid=7 OID_DEV_INFO", "only-host-88")

	rr2 := httptest.NewRecorder()
	h.ServeHTTP(rr2, httptest.NewRequest("GET", "/nsm?host=192.168.1.99&kind=decoded&pause=1", nil))
	if rr2.Code != 200 {
		t.Fatalf("GET /nsm filtered = %d, want 200", rr2.Code)
	}
	if rr2.Header().Get("Refresh") != "" {
		t.Errorf("expected no Refresh header when pause=1, got %q", rr2.Header().Get("Refresh"))
	}
	b2 := rr2.Body.String()
	if !strings.Contains(b2, "Resume auto-refresh") || !strings.Contains(b2, "Auto-refresh paused") {
		t.Errorf("paused page missing Resume auto-refresh / Auto-refresh paused controls")
	}
	if !strings.Contains(b2, "only-host-99") || !strings.Contains(b2, "[Traffic/Accept]") {
		t.Errorf("filtered page missing decoded payload for 192.168.1.99")
	}
	if strings.Contains(b2, "only-host-88") {
		t.Errorf("filtered page leaked event from excluded host 192.168.1.88")
	}
}

func TestManagePageStageUnstageClear(t *testing.T) {
	db, err := fw.OpenDB(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	reg := fw.NewRegistry()
	reg.Restore("192.168.1.1", "netscreen", "netscreen", "connected", "NS5GT", "5.4.0r3a.0")
	p8080 := 8080
	p80 := 80
	tr := true
	db.SaveSnapshot("192.168.1.1", &tr, &tr, nil, true, "", &fw.DeviceData{
		Interfaces: []screenos.Interface{
			{Name: "trust", IP: "192.168.1.1/24", Zone: "Trust", State: "U"},
			{Name: "untrust", IP: "203.0.113.2/24", Zone: "Untrust", State: "U"},
		},
		Addresses: []screenos.Address{
			{Zone: "Trust", Name: "Any", Address: "0.0.0.0/0", Comment: "All Addr"},
			{Zone: "Trust", Name: "web-01", Address: "192.168.1.10/32", Comment: "lab web"},
		},
		Services: []screenos.Service{
			{Name: "HTTP", Proto: "6", Lo: &p80, Hi: &p80, Custom: false},
			{Name: "TCP-8080", Proto: "6", Lo: &p8080, Hi: &p8080, Custom: true},
		},
		AddressGroups: []screenos.AddressGroup{
			{Zone: "Trust", Name: "Web-Group", Members: []string{"web-01"}, Comment: "pool"},
		},
		ServiceGroups: []screenos.ServiceGroup{
			{Name: "Web-Svcs", Members: []string{"HTTP", "TCP-8080"}, Custom: true},
		},
		Policies: []screenos.Policy{
			{ID: 1, From: "Trust", To: "Untrust", Src: "Web-Group", Dst: "Any", Service: "Web-Svcs", Action: "Permit", State: "enabled"},
			{ID: 2, From: "Untrust", To: "Trust", Src: "Any", Dst: "web-01", Service: "HTTP", Action: "Deny", State: "disabled"},
		},
	})

	ops := fw.NewOps(reg, db)
	h := New(reg, db, ops, fw.NewMonitor(reg, nil), fw.NewScheduler(reg, db, nil)).Handler()

	// 1. GET /manage renders existing objects, addresses, groups, and policies.
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/manage?host=192.168.1.1", nil))
	if rr.Code != 200 {
		t.Fatalf("GET /manage = %d, want 200", rr.Code)
	}
	body := rr.Body.String()
	for _, want := range []string{
		"Manage firewall objects, addresses",
		"web-01", "192.168.1.10/32",
		"TCP-8080", "Web-Group", "Web-Svcs",
		"data-edit-addr", "data-edit-svc", "data-edit-ag", "data-edit-sg", "data-edit-pol",
		"policy_disable", "policy_enable", "policy_delete",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /manage missing %q", want)
		}
	}

	postForm := func(path string, vals url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", path, strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 2. Stage address create, service create, policy modify, and policy disable.
	r1 := postForm("/manage/stage", url.Values{
		"host": {"192.168.1.1"}, "tab": {"addresses"}, "action": {"address_add"}, "mode": {"stage"},
		"zone": {"Trust"}, "name": {"app-02"}, "ip": {"192.168.1.20/32"}, "comment": {"new app"},
	})
	if r1.Code != http.StatusSeeOther || !strings.Contains(r1.Header().Get("Location"), "msg=Staged") {
		t.Fatalf("stage address_add: code=%d loc=%q", r1.Code, r1.Header().Get("Location"))
	}

	r2 := postForm("/manage/stage", url.Values{
		"host": {"192.168.1.1"}, "tab": {"objects"}, "action": {"service_add"}, "mode": {"stage"},
		"name": {"TCP-9000"}, "proto": {"tcp"}, "src_port": {"0-65535"}, "dst_port": {"9000"},
	})
	if r2.Code != http.StatusSeeOther || !strings.Contains(r2.Header().Get("Location"), "msg=Staged") {
		t.Fatalf("stage service_add: code=%d loc=%q", r2.Code, r2.Header().Get("Location"))
	}

	r3 := postForm("/manage/stage", url.Values{
		"host": {"192.168.1.1"}, "tab": {"policies"}, "action": {"policy_modify"}, "mode": {"stage"},
		"policy_id": {"1"}, "from_zone": {"Trust"}, "to_zone": {"Untrust"},
		"src": {"app-02"}, "dst": {"Any"}, "service": {"TCP-9000"}, "pol_action": {"permit"}, "log": {"1"},
	})
	if r3.Code != http.StatusSeeOther || !strings.Contains(r3.Header().Get("Location"), "msg=Staged") {
		t.Fatalf("stage policy_modify: code=%d loc=%q", r3.Code, r3.Header().Get("Location"))
	}

	// 3. Invalid input redirects with ?err= and does not add to queue.
	rBad := postForm("/manage/stage", url.Values{
		"host": {"192.168.1.1"}, "tab": {"addresses"}, "action": {"address_add"}, "mode": {"stage"},
		"zone": {"Trust"}, "name": {"bad"}, "ip": {"999.999.999.999"},
	})
	if rBad.Code != http.StatusSeeOther || !strings.Contains(rBad.Header().Get("Location"), "err=") {
		t.Fatalf("invalid stage: code=%d loc=%q", rBad.Code, rBad.Header().Get("Location"))
	}

	// 4. GET /manage displays the 3 staged changes and exact ScreenOS CLI + Push button.
	rr2 := httptest.NewRecorder()
	h.ServeHTTP(rr2, httptest.NewRequest("GET", "/manage?host=192.168.1.1&tab=policies", nil))
	b2 := rr2.Body.String()
	for _, want := range []string{
		"Staged changes for 192.168.1.1",
		"3 pending",
		"Push 3 change(s) to 192.168.1.1",
		`set address &#34;Trust&#34; &#34;app-02&#34; 192.168.1.20 255.255.255.255 &#34;new app&#34;`,
		`set service &#34;TCP-9000&#34; protocol tcp src-port 0-65535 dst-port 9000-9000`,
		`unset policy id 1`,
		`set policy id 1 from Trust to Untrust app-02 Any TCP-9000 permit log`,
	} {
		if !strings.Contains(b2, want) {
			t.Errorf("GET /manage staged view missing %q", want)
		}
	}

	// 5. Unstage one item and verify count drops to 2.
	staged := ops.StagedChanges("192.168.1.1")
	if len(staged) != 3 {
		t.Fatalf("staged count = %d, want 3", len(staged))
	}
	ru := postForm("/manage/unstage", url.Values{"host": {"192.168.1.1"}, "tab": {"policies"}, "id": {staged[1].ID}})
	if ru.Code != http.StatusSeeOther {
		t.Fatalf("unstage code = %d, want 303", ru.Code)
	}
	if len(ops.StagedChanges("192.168.1.1")) != 2 {
		t.Fatalf("after unstage count = %d, want 2", len(ops.StagedChanges("192.168.1.1")))
	}

	// 6. Clear queue empties staged changes.
	rc := postForm("/manage/clear", url.Values{"host": {"192.168.1.1"}, "tab": {"policies"}})
	if rc.Code != http.StatusSeeOther {
		t.Fatalf("clear code = %d, want 303", rc.Code)
	}
	if len(ops.StagedChanges("192.168.1.1")) != 0 {
		t.Fatalf("after clear count = %d, want 0", len(ops.StagedChanges("192.168.1.1")))
	}
}

func TestOperationsSelectDeselectAllButtons(t *testing.T) {
	h, reg, _, _ := testServerWithComponents(t)

	// No firewalls loaded -> buttons not rendered.
	rrEmpty := httptest.NewRecorder()
	h.ServeHTTP(rrEmpty, httptest.NewRequest("GET", "/", nil))
	if strings.Contains(rrEmpty.Body.String(), "data-host-toggle") {
		t.Error("expected no Select all / Deselect all buttons when no firewalls are loaded")
	}

	// With firewalls loaded -> Select all / Deselect all buttons and counter appear for opsform & alignform.
	reg.Restore("10.0.0.1", "netscreen", "pw", "connected", "NS5GT", "5.4")
	reg.Restore("10.0.0.2", "netscreen", "pw", "connected", "NS5GT", "5.4")

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", rr.Code)
	}
	body := rr.Body.String()
	for _, want := range []string{
		"data-host-toggle='opsform' data-checked='1'>Select all</button>",
		"data-host-toggle='opsform' data-checked='0'>Deselect all</button>",
		"data-host-count='opsform'>0 / 2 selected</span>",
		"data-host-toggle='alignform' data-checked='1'>Select all</button>",
		"data-host-toggle='alignform' data-checked='0'>Deselect all</button>",
		"e.target.closest('[data-host-toggle]')",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET / missing %q", want)
		}
	}
}

func TestNSMSelectAndDeleteDevices(t *testing.T) {
	_, h, _, db, _, _ := testFullServer(t)

	devKey, err := nsp.GenerateNetScreenKey(256)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(devKey.RSAPublicKey.Marshal())

	id1Hex := "111111111111111111111111111111111111111100"
	id2Hex := "222222222222222222222222222222222222222200"
	id3Hex := "333333333333333333333333333333333333333300"

	putBoth := func(idHex, ip string) {
		raw, _ := hex.DecodeString(idHex)
		var id [nsp.DeviceIDLen]byte
		copy(id[:], raw)
		nsp.DeviceKeys.Put(&nsp.DeviceKeyRecord{ID: id, IP: ip, OTP: "pepe00", DevicePub: &devKey.RSAPublicKey, PairedAt: time.Now()})
		db.SaveNSMDeviceKey(idHex, ip, "pepe00", pubHex, time.Now())
	}
	putBoth(id1Hex, "10.8.0.1")
	putBoth(id2Hex, "10.8.0.2")
	putBoth(id3Hex, "10.8.0.3")
	t.Cleanup(func() {
		nsp.DeviceKeys.DeleteHex(id1Hex)
		nsp.DeviceKeys.DeleteHex(id2Hex)
		nsp.DeviceKeys.DeleteHex(id3Hex)
	})

	// 1. GET /nsm shows selection checkboxes, Select all / Deselect all, Delete selected, and per-row Delete.
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/nsm", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /nsm = %d, want 200", rr.Code)
	}
	body := rr.Body.String()
	for _, want := range []string{
		"action=/nsm/devices/delete",
		"id=nsm-sel-all-btn",
		"id=nsm-desel-all-btn",
		"id=nsm-del-selected",
		"id=nsm-sel-master",
		"value='" + id1Hex + "' data-nsm-dev",
		"value='" + id2Hex + "' data-nsm-dev",
		"value='" + id3Hex + "' data-nsm-dev",
		"data-nsm-del-one='" + id1Hex + "'",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /nsm missing %q", want)
		}
	}

	// 2. Bulk delete id1 and id2 via POST /nsm/devices/delete, preserving filter params.
	rDel := postFormReq(h, "/nsm/devices/delete", url.Values{
		"id":    {id1Hex, id2Hex},
		"kind":  {"decoded"},
		"pause": {"1"},
	}, false)
	if rDel.Code != http.StatusSeeOther {
		t.Fatalf("POST /nsm/devices/delete = %d, want 303", rDel.Code)
	}
	loc := rDel.Header().Get("Location")
	if !strings.Contains(loc, "kind=decoded") || !strings.Contains(loc, "pause=1") {
		t.Fatalf("redirect did not preserve filters: %q", loc)
	}

	// Verify id1 and id2 are gone from both live store and DB, while id3 remains.
	rr2 := httptest.NewRecorder()
	h.ServeHTTP(rr2, httptest.NewRequest("GET", "/nsm", nil))
	b2 := rr2.Body.String()
	if strings.Contains(b2, id1Hex) || strings.Contains(b2, id2Hex) {
		t.Errorf("deleted NSM devices still rendered on /nsm")
	}
	if !strings.Contains(b2, id3Hex) {
		t.Errorf("remaining NSM device %s missing from /nsm", id3Hex)
	}
	if keys := db.NSMDeviceKeys(); len(keys) != 1 || keys[0].DeviceID != id3Hex {
		t.Fatalf("db NSMDeviceKeys after delete = %+v, want only %s", keys, id3Hex)
	}

	// 3. Delete remaining id3 via JSON API.
	rDelJSON := postFormReq(h, "/nsm/devices/delete", url.Values{"id": {strings.ToUpper(id3Hex)}}, true)
	if rDelJSON.Code != http.StatusOK || !strings.Contains(rDelJSON.Body.String(), `"deleted":1`) {
		t.Fatalf("JSON delete = %d %s", rDelJSON.Code, rDelJSON.Body.String())
	}
	if len(db.NSMDeviceKeys()) != 0 {
		t.Fatalf("expected 0 db keys after deleting all, got %d", len(db.NSMDeviceKeys()))
	}
}
