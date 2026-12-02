package fw

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

func randShort() string {
	b := make([]byte, 5)
	rand.Read(b)
	return hex.EncodeToString(b)
}

const schema = `
CREATE TABLE IF NOT EXISTS devices (
    host TEXT PRIMARY KEY, user TEXT NOT NULL, product TEXT, version TEXT,
    status TEXT, error TEXT, first_seen REAL, last_seen REAL, removed_at REAL, password TEXT);
CREATE TABLE IF NOT EXISTS history (
    id INTEGER PRIMARY KEY AUTOINCREMENT, time REAL NOT NULL, host TEXT NOT NULL,
    action TEXT NOT NULL, label TEXT, commands TEXT, ok INTEGER NOT NULL, output TEXT, error TEXT);
CREATE INDEX IF NOT EXISTS history_host ON history(host, time);
CREATE TABLE IF NOT EXISTS snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT NOT NULL, polled_at REAL NOT NULL,
    ping INTEGER, ssh INTEGER, telnet INTEGER, ok INTEGER NOT NULL, error TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS snapshots_host ON snapshots(host, polled_at);
CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, hosts TEXT NOT NULL,
    interval_min INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
    last_run REAL, next_run REAL, created_at REAL NOT NULL, kind TEXT NOT NULL DEFAULT 'backup');
CREATE TABLE IF NOT EXISTS backups (
    id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT NOT NULL, job_id INTEGER,
    taken_at REAL NOT NULL, size INTEGER NOT NULL, config TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS backups_host ON backups(host, taken_at);
CREATE TABLE IF NOT EXISTS nsm_device_keys (
    device_id TEXT PRIMARY KEY, ip TEXT NOT NULL, otp TEXT,
    device_pub_hex TEXT NOT NULL, paired_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS nsm_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, ip TEXT NOT NULL,
    kind TEXT NOT NULL, subject TEXT, severity TEXT, summary TEXT);
CREATE INDEX IF NOT EXISTS nsm_metrics_ip_ts ON nsm_metrics(ip, ts);
CREATE INDEX IF NOT EXISTS nsm_metrics_ts ON nsm_metrics(ts);
CREATE TABLE IF NOT EXISTS host_ips (
    host TEXT PRIMARY KEY, ips TEXT NOT NULL DEFAULT '', resolved_at REAL NOT NULL DEFAULT 0,
    checked_at REAL NOT NULL, error TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY, created REAL NOT NULL, status TEXT NOT NULL, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS tasks_created ON tasks(created);
CREATE TABLE IF NOT EXISTS retry_watches (
    id TEXT PRIMARY KEY, label TEXT NOT NULL, kind TEXT NOT NULL, spec TEXT NOT NULL,
    hosts TEXT NOT NULL, since REAL NOT NULL, last_check REAL);
`

// DB is the SQLite record of devices, actions and snapshots. The device's SSH
// password is stored (in the clear) so a manually loaded firewall stays usable
// across restarts.
// ponytail: plaintext password in the local SQLite — fine for a lab tool; if this
// DB ever leaves the host, encrypt the column (e.g. age/NaCl secretbox with a key
// outside the DB) instead.
type DB struct {
	mu        sync.Mutex
	db        *sql.DB
	logf      func(string, ...any)
	lastPrune time.Time

	// Read by every page for every firewall, so kept in memory: pages must not
	// queue on mu hundreds of times. Filled and cleared with mu held.
	hostIPs sync.Map // host -> *HostIPs (nil: no row)
	systems sync.Map // host -> string

	// Metrics wait here and are written in one transaction, so hundreds of
	// reporting devices do not each queue on mu for their own commit.
	metricMu    sync.Mutex
	metrics     []NSMMetric
	metricsLost int
	ifLast      map[string]ifCounter // last interface counters, guarded by mu
	stop        chan struct{}
	stopOnce    sync.Once
	flusher     sync.WaitGroup
}

const (
	metricFlushInterval = time.Second
	maxPendingMetrics   = 50000 // beyond this new metrics are dropped and counted
)

// backupRetention caps how many backups are kept per host (newest wins).
const backupRetention = 100

// OpenDB opens (and initializes) the database file, configured for safe
// single-process concurrent access.
func OpenDB(path string) (*DB, error) {
	d, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	// synchronous=NORMAL is corruption-safe under WAL but skips the fsync on every
	// commit: a power cut can lose the last commits, a process crash cannot.
	// modernc's sqlite is not safe for concurrent writers on one *sql.DB; one conn
	// plus WAL + a busy timeout gives reliable serialized access.
	d.SetMaxOpenConns(1)
	for _, p := range []string{"PRAGMA journal_mode=WAL", "PRAGMA synchronous=NORMAL", "PRAGMA busy_timeout=5000", "PRAGMA foreign_keys=ON"} {
		if _, err := d.Exec(p); err != nil {
			d.Close()
			return nil, err
		}
	}
	if _, err := d.Exec(schema + ";" + ifRRASchema); err != nil {
		d.Close()
		return nil, err
	}
	// Add columns to databases created before they existed; the error when a
	// column already exists is expected and ignored.
	d.Exec(`ALTER TABLE devices ADD COLUMN password TEXT`)
	d.Exec(`ALTER TABLE jobs ADD COLUMN kind TEXT NOT NULL DEFAULT 'backup'`)
	out := &DB{db: d, logf: func(string, ...any) {}, stop: make(chan struct{})}
	out.flusher.Go(out.flushLoop)
	return out, nil
}

// SetLogger sets where database errors are logged.
func (d *DB) SetLogger(logf func(string, ...any)) {
	if logf != nil {
		d.mu.Lock()
		d.logf = logf
		d.mu.Unlock()
	}
}

// Close closes the underlying database.
func (d *DB) Close() error {
	d.stopOnce.Do(func() { close(d.stop) })
	d.flusher.Wait() // the loop writes what is pending before it returns
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.db != nil {
		return d.db.Close()
	}
	return nil
}

// exec runs a statement and logs (does not ignore) any error. Caller holds d.mu.
func (d *DB) exec(query string, args ...any) {
	if _, err := d.db.Exec(query, args...); err != nil && d.logf != nil {
		q := query
		if len(q) > 40 {
			q = q[:40]
		}
		d.logf("db error: %v (%s…)", err, strings.TrimSpace(q))
	}
}

// Device is a stored device row.
type Device struct {
	Host, User, Product, Version, Status, Error string
	FirstSeen, LastSeen, RemovedAt              float64
}

// History is a stored action row.
type History struct {
	Time                                         float64
	Host, Action, Label, Commands, Output, Error string
	OK                                           bool
}

// Snapshot is a stored device poll.
type Snapshot struct {
	Host              string
	PolledAt          float64
	Ping, SSH, Telnet *bool
	OK                bool
	Error             string
	Data              *DeviceData
}

// UpsertDevice records a device load, including its SSH password so the device
// can be used again after a restart.
func (d *DB) UpsertDevice(host, user, password, product, version, status, errMsg string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := float64(time.Now().UnixNano()) / 1e9
	d.exec(`INSERT INTO devices (host,user,password,product,version,status,error,first_seen,last_seen,removed_at)
		VALUES (?,?,?,?,?,?,?,?,?,NULL)
		ON CONFLICT(host) DO UPDATE SET user=excluded.user, password=excluded.password, product=excluded.product,
		version=excluded.version, status=excluded.status, error=excluded.error, last_seen=excluded.last_seen, removed_at=NULL`,
		host, user, password, product, version, status, errMsg, now, now)
}

// Cred is a stored device's reconnect credentials, for repopulating the registry
// at startup. It is never rendered in the UI.
type Cred struct{ Host, User, Password, Status, Product, Version string }

// Credentials returns the stored credentials of every non-removed device that has
// a saved password.
func (d *DB) Credentials() []Cred {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.db.Query(`SELECT host,user,COALESCE(password,''),COALESCE(status,''),COALESCE(product,''),COALESCE(version,'')
		FROM devices WHERE removed_at IS NULL AND password IS NOT NULL AND password <> ''`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []Cred
	for rows.Next() {
		var c Cred
		rows.Scan(&c.Host, &c.User, &c.Password, &c.Status, &c.Product, &c.Version)
		out = append(out, c)
	}
	return out
}

// MarkRemoved marks a device removed.
func (d *DB) MarkRemoved(host string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.exec(`UPDATE devices SET removed_at=? WHERE host=?`, float64(time.Now().UnixNano())/1e9, host)
}

// Record logs an applied action.
func (d *DB) Record(host, action, label string, commands []string, ok bool, output, errMsg string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	okv := 0
	if ok {
		okv = 1
	}
	d.exec(`INSERT INTO history (time,host,action,label,commands,ok,output,error) VALUES (?,?,?,?,?,?,?,?)`,
		float64(time.Now().UnixNano())/1e9, host, action, label, strings.Join(commands, "\n"), okv, output, errMsg)
}

func b2i(p *bool) any {
	if p == nil {
		return nil
	}
	if *p {
		return 1
	}
	return 0
}

// SaveSnapshot stores one device poll.
func (d *DB) SaveSnapshot(host string, ping, ssh, telnet *bool, ok bool, errMsg string, data *DeviceData) {
	d.mu.Lock()
	defer d.mu.Unlock()
	okv := 0
	if ok {
		okv = 1
	}
	var dataJSON any
	if data != nil {
		b, _ := json.Marshal(data)
		dataJSON = string(b)
	}
	if data != nil {
		d.systems.Delete(host)
	}
	d.exec(`INSERT INTO snapshots (host,polled_at,ping,ssh,telnet,ok,error,data) VALUES (?,?,?,?,?,?,?,?)`,
		host, float64(time.Now().UnixNano())/1e9, b2i(ping), b2i(ssh), b2i(telnet), okv, errMsg, dataJSON)
}

// LatestSnapshot returns the most recent poll of a device, or nil.
func (d *DB) LatestSnapshot(host string) *Snapshot {
	return d.snapshot(`SELECT polled_at,ping,ssh,telnet,ok,error,data FROM snapshots WHERE host=? ORDER BY polled_at DESC LIMIT 1`, host)
}

const latestDataSQL = `SELECT polled_at,ping,ssh,telnet,ok,error,data FROM snapshots WHERE host=? AND data IS NOT NULL ORDER BY polled_at DESC LIMIT 1`

// LatestSnapshotData returns the most recent poll that actually read the device,
// skipping failed polls, or nil.
func (d *DB) LatestSnapshotData(host string) *Snapshot {
	return d.snapshot(latestDataSQL, host)
}

// LatestSystem returns the system text of LatestSnapshotData, or "".
func (d *DB) LatestSystem(host string) string {
	if v, ok := d.systems.Load(host); ok {
		return v.(string)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	system := ""
	if s := d.snapshotLocked(latestDataSQL, host); s != nil && s.Data != nil {
		system = s.Data.System
	}
	d.systems.Store(host, system)
	return system
}

func (d *DB) snapshot(query, host string) *Snapshot {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.snapshotLocked(query, host)
}

func (d *DB) snapshotLocked(query, host string) *Snapshot {
	row := d.db.QueryRow(query, host)
	var s Snapshot
	s.Host = host
	var ping, ssh, telnet sql.NullInt64
	var okv int
	var dataStr sql.NullString
	if err := row.Scan(&s.PolledAt, &ping, &ssh, &telnet, &okv, &s.Error, &dataStr); err != nil {
		return nil
	}
	s.OK = okv == 1
	s.Ping, s.SSH, s.Telnet = nib(ping), nib(ssh), nib(telnet)
	if dataStr.Valid && dataStr.String != "" {
		var dd DeviceData
		if json.Unmarshal([]byte(dataStr.String), &dd) == nil {
			s.Data = &dd
		}
	}
	return &s
}

func nib(n sql.NullInt64) *bool {
	if !n.Valid {
		return nil
	}
	b := n.Int64 != 0
	return &b
}

// Devices returns stored devices, optionally including removed ones.
func (d *DB) Devices(includeRemoved bool) []Device {
	d.mu.Lock()
	defer d.mu.Unlock()
	q := `SELECT host,user,product,version,status,error,first_seen,last_seen,COALESCE(removed_at,0) FROM devices`
	if !includeRemoved {
		q += ` WHERE removed_at IS NULL`
	}
	q += ` ORDER BY host`
	rows, err := d.db.Query(q)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		var dv Device
		var prod, ver, status, errs sql.NullString
		rows.Scan(&dv.Host, &dv.User, &prod, &ver, &status, &errs, &dv.FirstSeen, &dv.LastSeen, &dv.RemovedAt)
		dv.Product, dv.Version, dv.Status, dv.Error = prod.String, ver.String, status.String, errs.String
		out = append(out, dv)
	}
	return out
}

// Job is a scheduled job. Kind is "backup" (store the config) or "check" (compare
// running config to the saved config and the last backup).
type Job struct {
	ID                          int64
	Name                        string
	Hosts                       []string
	IntervalMin                 int
	Enabled                     bool
	Kind                        string
	LastRun, NextRun, CreatedAt float64
}

// BackupRow is one stored backup's metadata (without the config text).
type BackupRow struct {
	ID      int64
	Host    string
	JobID   *int64
	TakenAt float64
	Size    int
}

func now() float64 { return float64(time.Now().UnixNano()) / 1e9 }

// AddJob creates a scheduled job of the given kind ("backup" or "check"); its
// first run is one interval from now.
func (d *DB) AddJob(name string, hosts []string, intervalMin int, kind string) int64 {
	if kind != "check" {
		kind = "backup"
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	t := now()
	res, err := d.db.Exec(`INSERT INTO jobs (name,hosts,interval_min,enabled,last_run,next_run,created_at,kind)
		VALUES (?,?,?,1,NULL,?,?,?)`, name, strings.Join(hosts, "\n"), intervalMin, t+float64(intervalMin*60), t, kind)
	if err != nil {
		if d.logf != nil {
			d.logf("db error (AddJob %q): %v", name, err)
		}
		return 0
	}
	id, _ := res.LastInsertId()
	return id
}

func scanJob(sc interface{ Scan(...any) error }) (Job, bool) {
	var j Job
	var hosts string
	var last, next sql.NullFloat64
	var en int
	if err := sc.Scan(&j.ID, &j.Name, &hosts, &j.IntervalMin, &en, &last, &next, &j.CreatedAt, &j.Kind); err != nil {
		return Job{}, false
	}
	j.Enabled = en != 0
	j.LastRun, j.NextRun = last.Float64, next.Float64
	for _, h := range strings.Split(hosts, "\n") {
		if h = strings.TrimSpace(h); h != "" {
			j.Hosts = append(j.Hosts, h)
		}
	}
	return j, true
}

const jobCols = `id,name,hosts,interval_min,enabled,last_run,next_run,created_at,kind`

// Jobs returns all jobs, newest first.
func (d *DB) Jobs() []Job {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.db.Query(`SELECT ` + jobCols + ` FROM jobs ORDER BY id DESC`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		if j, ok := scanJob(rows); ok {
			out = append(out, j)
		}
	}
	return out
}

// Job returns one job by ID, or nil.
func (d *DB) Job(id int64) *Job {
	d.mu.Lock()
	defer d.mu.Unlock()
	if j, ok := scanJob(d.db.QueryRow(`SELECT `+jobCols+` FROM jobs WHERE id=?`, id)); ok {
		return &j
	}
	return nil
}

// SetJobEnabled enables or disables a job.
func (d *DB) SetJobEnabled(id int64, enabled bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	e := 0
	if enabled {
		e = 1
	}
	d.exec(`UPDATE jobs SET enabled=? WHERE id=?`, e, id)
}

// DeleteJob removes a job (its backups are kept).
func (d *DB) DeleteJob(id int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.exec(`DELETE FROM jobs WHERE id=?`, id)
}

// SetJobRun records a run: last_run and the next due time.
func (d *DB) SetJobRun(id int64, last, next float64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.exec(`UPDATE jobs SET last_run=?, next_run=? WHERE id=?`, last, next, id)
}

// DueJobs returns enabled jobs whose next_run has passed.
func (d *DB) DueJobs() []Job {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.db.Query(`SELECT `+jobCols+` FROM jobs WHERE enabled=1 AND next_run IS NOT NULL AND next_run<=?`, now())
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		if j, ok := scanJob(rows); ok {
			out = append(out, j)
		}
	}
	return out
}

// SaveBackup stores a config backup (jobID nil for a manual backup) and returns
// its ID.
func (d *DB) SaveBackup(host string, jobID *int64, config string) int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	// A scheduled backup identical to the host's latest one is not stored again,
	// so an hourly job does not grow the database with duplicate copies.
	if jobID != nil {
		var lastID int64
		var lastCfg string
		if d.db.QueryRow(`SELECT id,config FROM backups WHERE host=? ORDER BY taken_at DESC LIMIT 1`, host).Scan(&lastID, &lastCfg) == nil && lastCfg == config {
			return lastID
		}
	}
	var jid any
	if jobID != nil {
		jid = *jobID
	}
	res, err := d.db.Exec(`INSERT INTO backups (host,job_id,taken_at,size,config) VALUES (?,?,?,?,?)`,
		host, jid, now(), len(config), config)
	if err != nil {
		if d.logf != nil {
			d.logf("db error (SaveBackup %s): %v", host, err)
		}
		return 0
	}
	id, _ := res.LastInsertId()
	// Retention: keep only the newest backupRetention backups per host.
	d.exec(`DELETE FROM backups WHERE host=? AND id NOT IN (SELECT id FROM backups WHERE host=? ORDER BY taken_at DESC LIMIT ?)`,
		host, host, backupRetention)
	return id
}

// BackupsFor returns a host's backups, newest first (metadata only).
func (d *DB) BackupsFor(host string, limit int) []BackupRow {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.db.Query(`SELECT id,host,job_id,taken_at,size FROM backups WHERE host=? ORDER BY taken_at DESC LIMIT ?`, host, limit)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []BackupRow
	for rows.Next() {
		var b BackupRow
		var jid sql.NullInt64
		rows.Scan(&b.ID, &b.Host, &jid, &b.TakenAt, &b.Size)
		if jid.Valid {
			v := jid.Int64
			b.JobID = &v
		}
		out = append(out, b)
	}
	return out
}

// BackupCount returns how many backups a host has.
func (d *DB) BackupCount(host string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	var n int
	d.db.QueryRow(`SELECT COUNT(*) FROM backups WHERE host=?`, host).Scan(&n)
	return n
}

// LatestBackupTime returns the most recent backup time for a host, or 0.
func (d *DB) LatestBackupTime(host string) float64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	var t sql.NullFloat64
	d.db.QueryRow(`SELECT MAX(taken_at) FROM backups WHERE host=?`, host).Scan(&t)
	return t.Float64
}

// BackupConfig returns a backup's host, config text and time, or ok=false.
func (d *DB) BackupConfig(id int64) (host, config string, takenAt float64, ok bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	err := d.db.QueryRow(`SELECT host,config,taken_at FROM backups WHERE id=?`, id).Scan(&host, &config, &takenAt)
	return host, config, takenAt, err == nil
}

// Histories returns action history, newest first, optionally filtered by host.
func (d *DB) Histories(host string, limit int) []History {
	d.mu.Lock()
	defer d.mu.Unlock()
	var rows *sql.Rows
	var err error
	if host != "" {
		rows, err = d.db.Query(`SELECT time,host,action,label,commands,ok,output,error FROM history WHERE host=? ORDER BY id DESC LIMIT ?`, host, limit)
	} else {
		rows, err = d.db.Query(`SELECT time,host,action,label,commands,ok,output,error FROM history ORDER BY id DESC LIMIT ?`, limit)
	}
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []History
	for rows.Next() {
		var h History
		var label, cmds, output, errs sql.NullString
		var okv int
		rows.Scan(&h.Time, &h.Host, &h.Action, &label, &cmds, &okv, &output, &errs)
		h.Label, h.Commands, h.Output, h.Error, h.OK = label.String, cmds.String, output.String, errs.String, okv == 1
		out = append(out, h)
	}
	return out
}

// HostIPs is the stored DNS result for a firewall loaded by hostname. A failed
// lookup sets Error and CheckedAt but keeps the last good IPs.
type HostIPs struct {
	IPs        []string
	ResolvedAt float64 // last successful lookup, 0 = never
	CheckedAt  float64 // last attempt
	Error      string  // last attempt's error, "" = ok
}

// SaveHostIPs records a DNS lookup of host.
func (d *DB) SaveHostIPs(host string, ips []string, errMsg string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.hostIPs.Delete(host)
	if errMsg != "" {
		d.exec(`INSERT INTO host_ips (host,checked_at,error) VALUES (?,?,?)
			ON CONFLICT(host) DO UPDATE SET checked_at=excluded.checked_at, error=excluded.error`,
			host, now(), errMsg)
		return
	}
	ts := now()
	d.exec(`INSERT INTO host_ips (host,ips,resolved_at,checked_at) VALUES (?,?,?,?)
		ON CONFLICT(host) DO UPDATE SET ips=excluded.ips, resolved_at=excluded.resolved_at,
		checked_at=excluded.checked_at, error=''`,
		host, strings.Join(ips, ","), ts, ts)
}

// HostIPs returns the stored DNS result for host, or nil if it was never looked up.
// The result is shared and must not be modified.
func (d *DB) HostIPs(host string) *HostIPs {
	if v, ok := d.hostIPs.Load(host); ok {
		return v.(*HostIPs)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var h HostIPs
	var ips string
	if err := d.db.QueryRow(`SELECT ips,resolved_at,checked_at,error FROM host_ips WHERE host=?`, host).
		Scan(&ips, &h.ResolvedAt, &h.CheckedAt, &h.Error); err != nil {
		if err == sql.ErrNoRows {
			d.hostIPs.Store(host, (*HostIPs)(nil))
		}
		return nil
	}
	if ips != "" {
		h.IPs = strings.Split(ips, ",")
	}
	d.hostIPs.Store(host, &h)
	return &h
}

// NSMDeviceKey is a paired ScreenOS device's NSM/CryptoMTM public key record,
// persisted so Nth-connects (message #3) survive server restarts.
type NSMDeviceKey struct {
	DeviceID     string
	IP           string
	OTP          string
	DevicePubHex string
	PairedAt     float64
}

// SaveNSMDeviceKey inserts or updates a paired NSM device's RSA public key.
func (d *DB) SaveNSMDeviceKey(deviceID, ip, otp, devicePubHex string, pairedAt time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	ts := now()
	if !pairedAt.IsZero() {
		ts = float64(pairedAt.UnixNano()) / 1e9
	}
	d.exec(`INSERT INTO nsm_device_keys (device_id,ip,otp,device_pub_hex,paired_at)
		VALUES (?,?,?,?,?)
		ON CONFLICT(device_id) DO UPDATE SET ip=excluded.ip, otp=excluded.otp,
		device_pub_hex=excluded.device_pub_hex, paired_at=excluded.paired_at`,
		deviceID, ip, otp, devicePubHex, ts)
}

// NSMDeviceKeys returns all persisted paired NSM device key records, newest first.
func (d *DB) NSMDeviceKeys() []NSMDeviceKey {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.db.Query(`SELECT device_id,ip,COALESCE(otp,''),device_pub_hex,paired_at
		FROM nsm_device_keys ORDER BY paired_at DESC, device_id ASC`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []NSMDeviceKey
	for rows.Next() {
		var k NSMDeviceKey
		if rows.Scan(&k.DeviceID, &k.IP, &k.OTP, &k.DevicePubHex, &k.PairedAt) == nil {
			out = append(out, k)
		}
	}
	return out
}

// DeleteNSMDeviceKey removes a persisted NSM device key record by its 42-char hex ID.
func (d *DB) DeleteNSMDeviceKey(deviceID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.exec(`DELETE FROM nsm_device_keys WHERE LOWER(device_id)=LOWER(?)`, strings.TrimSpace(deviceID))
}

// NSMMetricRetention is how long NSM metrics (alerts, drops) are kept;
// interface counters, polled from every device, only InterfaceMetricRetention.
const (
	NSMMetricRetention       = 30 * 24 * time.Hour
	InterfaceMetricRetention = 7 * 24 * time.Hour
)

// NSMMetric is one stored NSM device metric.
type NSMMetric struct {
	Time     time.Time
	IP       string
	Kind     string
	Subject  string
	Severity string
	Summary  string
}

// SaveNSMMetric queues one metric; it is written within metricFlushInterval.
func (d *DB) SaveNSMMetric(m NSMMetric) {
	if len(m.Summary) > 1000 {
		m.Summary = m.Summary[:1000]
	}
	if m.Time.IsZero() {
		m.Time = time.Now()
	}
	d.metricMu.Lock()
	defer d.metricMu.Unlock()
	if len(d.metrics) >= maxPendingMetrics {
		d.metricsLost++
		return
	}
	d.metrics = append(d.metrics, m)
}

func (d *DB) flushLoop() {
	t := time.NewTicker(metricFlushInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			d.flushMetrics()
		case <-d.stop:
			d.flushMetrics()
			return
		}
	}
}

// flushMetrics writes the queued metrics. Rows older than NSMMetricRetention are
// pruned at most once an hour.
func (d *DB) flushMetrics() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.metricMu.Lock()
	batch, lost := d.metrics, d.metricsLost
	d.metrics, d.metricsLost = nil, 0
	d.metricMu.Unlock()
	if lost > 0 {
		d.logf("db: dropped %d NSM metric(s), more arrive than can be written", lost)
	}
	if len(batch) == 0 {
		return
	}
	if err := d.insertMetrics(batch); err != nil {
		d.logf("db error (%d NSM metrics lost): %v", len(batch), err)
	}
	if time.Since(d.lastPrune) > time.Hour {
		d.lastPrune = time.Now()
		cutoff := float64(time.Now().Add(-NSMMetricRetention).UnixNano()) / 1e9
		d.exec(`DELETE FROM nsm_metrics WHERE ts < ?`, cutoff)
		cutoff = float64(time.Now().Add(-InterfaceMetricRetention).UnixNano()) / 1e9
		d.exec(`DELETE FROM nsm_metrics WHERE kind = 'interface' AND ts < ?`, cutoff)
		for _, a := range IfArchives {
			d.exec(`DELETE FROM if_rra WHERE step = ? AND ts < ?`, int64(a.Step.Seconds()), time.Now().Add(-a.Keep).Unix())
		}
	}
}

// insertMetrics writes a batch in one transaction. Caller holds d.mu.
func (d *DB) insertMetrics(batch []NSMMetric) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	st, err := tx.Prepare(`INSERT INTO nsm_metrics (ts,ip,kind,subject,severity,summary) VALUES (?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer st.Close()
	rra, err := tx.Prepare(`INSERT INTO if_rra (ip,iface,step,ts,n,in_avg,out_avg,in_max,out_max) VALUES (?,?,?,?,1,?,?,?,?)
		ON CONFLICT DO UPDATE SET in_avg = (in_avg*n + excluded.in_avg)/(n+1), out_avg = (out_avg*n + excluded.out_avg)/(n+1),
		in_max = max(in_max, excluded.in_max), out_max = max(out_max, excluded.out_max), n = n+1`)
	if err != nil {
		return err
	}
	defer rra.Close()
	for _, m := range batch {
		if _, err := st.Exec(float64(m.Time.UnixNano())/1e9, m.IP, m.Kind, m.Subject, m.Severity, m.Summary); err != nil {
			return err
		}
		if m.Kind != "interface" {
			continue
		}
		if r, ok := d.ifRate(m); ok {
			for _, a := range IfArchives {
				step := int64(a.Step.Seconds())
				if _, err := rra.Exec(r.IP, r.Iface, step, r.Time.Unix()/step*step, r.In, r.Out, r.InMax, r.OutMax); err != nil {
					return err
				}
			}
		}
	}
	return tx.Commit()
}

// NSMMetrics returns the newest metrics, optionally limited to some device IPs
// (ips nil = all devices) and one kind ("" = all kinds), up to limit rows.
func (d *DB) NSMMetrics(ips []string, kind string, limit int) []NSMMetric {
	d.flushMetrics()
	d.mu.Lock()
	defer d.mu.Unlock()
	q := `SELECT ts,ip,kind,COALESCE(subject,''),COALESCE(severity,''),COALESCE(summary,'')
		FROM nsm_metrics WHERE ts >= ?`
	args := []any{float64(time.Now().Add(-NSMMetricRetention).UnixNano()) / 1e9}
	if ips != nil {
		if len(ips) == 0 {
			return nil
		}
		q += " AND ip IN (" + strings.TrimSuffix(strings.Repeat("?,", len(ips)), ",") + ")"
		for _, ip := range ips {
			args = append(args, ip)
		}
	}
	if kind != "" {
		q += " AND kind = ?"
		args = append(args, kind)
	}
	q += " ORDER BY ts DESC, id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []NSMMetric
	for rows.Next() {
		var ts float64
		var m NSMMetric
		if rows.Scan(&ts, &m.IP, &m.Kind, &m.Subject, &m.Severity, &m.Summary) == nil {
			m.Time = time.Unix(0, int64(ts*1e9))
			out = append(out, m)
		}
	}
	return out
}

// maxStoredTasks caps how many finished tasks are kept on disk (newest win).
const maxStoredTasks = 100

// SaveTask upserts one task snapshot and prunes finished tasks beyond maxStoredTasks.
func (d *DB) SaveTask(t Task) {
	data, err := json.Marshal(t)
	if err != nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.exec(`INSERT INTO tasks (id,created,status,data) VALUES (?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET status=excluded.status, data=excluded.data`,
		t.ID, float64(t.CreatedAt), t.Status, string(data))
	d.exec(`DELETE FROM tasks WHERE status != 'running' AND id NOT IN
		(SELECT id FROM tasks WHERE status != 'running' ORDER BY created DESC LIMIT ?)`, maxStoredTasks)
}

// LoadTasks returns every stored task, newest first.
func (d *DB) LoadTasks() []Task {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.db.Query(`SELECT data FROM tasks ORDER BY created DESC`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []Task
	for rows.Next() {
		var raw string
		var t Task
		if rows.Scan(&raw) == nil && json.Unmarshal([]byte(raw), &t) == nil {
			out = append(out, t)
		}
	}
	return out
}

// StoredWatch is a persisted deferred launch waiting on unreachable hosts.
type StoredWatch struct {
	ID        string
	Label     string
	Kind      string
	Spec      []byte
	Hosts     []string
	Since     time.Time
	LastCheck time.Time
}

// SaveRetryWatch upserts one waiting launch.
func (d *DB) SaveRetryWatch(w StoredWatch) {
	hosts, _ := json.Marshal(w.Hosts)
	d.mu.Lock()
	defer d.mu.Unlock()
	var last any
	if !w.LastCheck.IsZero() {
		last = float64(w.LastCheck.UnixNano()) / 1e9
	}
	d.exec(`INSERT INTO retry_watches (id,label,kind,spec,hosts,since,last_check) VALUES (?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET hosts=excluded.hosts, last_check=excluded.last_check`,
		w.ID, w.Label, w.Kind, string(w.Spec), string(hosts), float64(w.Since.UnixNano())/1e9, last)
}

// DeleteRetryWatch removes a waiting launch once it has run or been canceled.
func (d *DB) DeleteRetryWatch(id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.exec(`DELETE FROM retry_watches WHERE id=?`, id)
}

// LoadRetryWatches returns every persisted waiting launch, oldest first.
func (d *DB) LoadRetryWatches() []StoredWatch {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.db.Query(`SELECT id,label,kind,spec,hosts,since,last_check FROM retry_watches ORDER BY since ASC`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []StoredWatch
	for rows.Next() {
		var w StoredWatch
		var spec, hosts string
		var since float64
		var last sql.NullFloat64
		if rows.Scan(&w.ID, &w.Label, &w.Kind, &spec, &hosts, &since, &last) != nil {
			continue
		}
		w.Spec = []byte(spec)
		_ = json.Unmarshal([]byte(hosts), &w.Hosts)
		w.Since = time.Unix(0, int64(since*1e9))
		if last.Valid {
			w.LastCheck = time.Unix(0, int64(last.Float64*1e9))
		}
		out = append(out, w)
	}
	return out
}
