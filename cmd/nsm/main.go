// nsm is the all-in-Go firewall manager: the web UI (SSH management of ScreenOS
// devices) plus the NSM/NACN protocol listeners. It replaces the Python web.py
// stack and nsm_server.py.
package main

import (
	"context"
	"encoding/hex"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"juniper/internal/fw"
	"juniper/internal/nacn"
	"juniper/internal/nsp"
	"juniper/internal/web"
)

func main() {
	addr := flag.String("web", "127.0.0.1:8080", "web UI listen address")
	dbPath := flag.String("db", "fw_data.db", "SQLite database path")
	nsm := flag.Bool("nsm", true, "also run the NSM/NACN protocol listeners (ports 7800, 11122)")
	nsmHost := flag.String("nsm-host", "0.0.0.0", "NSM/NACN listen address")
	nsmKeyLen := flag.Uint("nsm-keylen", 128, "minimum negotiated NSM AES key length in bits (0, 128, 192, or 256)")
	otpFlag := flag.String("otp", "pepe00,netscreen-ssp-otp-default", "comma-separated candidate OTPs for hello verification")
	flag.Parse()

	if !nsp.ValidSymKeyBits(uint32(*nsmKeyLen)) {
		log.Fatalf("invalid -nsm-keylen %d (must be 0, 128, 192, or 256)", *nsmKeyLen)
	}
	nsp.DefaultSymKeyBits = uint32(*nsmKeyLen)

	logf := func(f string, a ...any) { log.Printf(f, a...) }

	abs, _ := filepath.Abs(*dbPath)
	db, err := fw.OpenDB(abs)
	if err != nil {
		log.Fatalf("db: %v", err)
	}
	db.SetLogger(logf)

	reg := fw.NewRegistry()
	// Repopulate from devices saved (with their passwords) in an earlier run.
	for _, c := range db.Credentials() {
		reg.Restore(c.Host, c.User, c.Password, c.Status, c.Product, c.Version)
	}
	ops := fw.NewOps(reg, db)
	mon := fw.NewMonitor(reg, logf)
	mon.Start()
	sched := fw.NewScheduler(reg, db, logf)
	sched.Start()

	nsp.MetricSink = func(m nsp.Metric) {
		db.SaveNSMMetric(fw.NSMMetric{Time: m.Time, IP: m.IP, Kind: m.Kind,
			Subject: m.Subject, Severity: m.Severity, Summary: m.Summary})
	}
	srv := web.New(reg, db, ops, mon, sched)
	srv.Retrier().Start()

	// Initialize authentication - RADIUS or local credentials
	radiusCfg, err := web.NewRADIUSConfig()
	if err != nil {
		log.Fatalf("auth config: %v", err)
	}
	
	localAuth := radiusCfg.Enabled && radiusCfg.Server != ""

	authCfg := &web.AuthConfig{
		Enabled:          localAuth || radiusCfg.Enabled,
		SecretKey:        web.GenerateSecretKey(),
		SessionTimeout:   60,
		MaxAttempts:      3,
		LockoutDuration:  5,
		DefaultRedirect:  "/",
	}

	srv.SetAuthConfig(authCfg)
	log.Printf("[*] web UI authentication %s", 
		map[bool]string{true: "enabled", false: "disabled"}[authCfg.Enabled])

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		log.Printf("[*] web UI on https://%s", *addr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("web: %v", err)
		}
	}()

	var cspSrv *nsp.CSPServer
	if *nsm {
		otps := strings.Split(*otpFlag, ",")
		if err := nsp.LoadDefaultServerKey(); err != nil {
			logf("server key: %v", err)
		}
		// Persist paired ScreenOS device RSA public keys inside fw_data.db so
		// Nth-connects (message #3) survive restarts without a separate key file.
		nsp.DefaultDeviceKeysFile = ""
		restored := 0
		for _, k := range db.NSMDeviceKeys() {
			idBytes, err := hex.DecodeString(k.DeviceID)
			if err != nil || len(idBytes) != nsp.DeviceIDLen {
				continue
			}
			pubBytes, err := hex.DecodeString(k.DevicePubHex)
			if err != nil {
				continue
			}
			pub, err := nsp.ParseNetScreenPublicKey(pubBytes)
			if err != nil {
				continue
			}
			var id [nsp.DeviceIDLen]byte
			copy(id[:], idBytes)
			nsp.DeviceKeys.Put(&nsp.DeviceKeyRecord{
				ID:         id,
				IP:         k.IP,
				OTP:        k.OTP,
				DevicePub:  pub,
				ServerPriv: nsp.ServerKey,
				PairedAt:   time.Unix(0, int64(k.PairedAt*1e9)),
			})
			restored++
		}
		nsp.DeviceKeys.SetOnPut(func(rec nsp.DeviceKeyRecord) {
			if rec.DevicePub == nil {
				return
			}
			db.SaveNSMDeviceKey(
				hex.EncodeToString(rec.ID[:]),
				rec.IP,
				rec.OTP,
				hex.EncodeToString(rec.DevicePub.Marshal()),
				rec.PairedAt,
			)
		})
		if _, err := nacn.ListenAndServe(*nsmHost, nacn.NewRegistry(), logf); err != nil {
			log.Printf("nacn: %v", err)
		}
		if cspSrv, err = nsp.ListenCSP(*nsmHost, 7800, otps, logf); err != nil {
			log.Printf("csp: %v", err)
		} else {
			log.Printf("[*] NSM/CSP responder on %s:7800 (AES-%d minimum, %d paired device(s) from DB)", *nsmHost, nsp.DefaultSymKeyBits, restored)
		}
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Println("[*] shutting down…")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(ctx); err != nil {
		logf("http shutdown: %v", err)
	}
	sched.Stop()
	mon.Stop()
	if cspSrv != nil {
		cspSrv.Close()
	}
	if err := db.Close(); err != nil {
		logf("db close: %v", err)
	}
	log.Println("[*] bye")
}
