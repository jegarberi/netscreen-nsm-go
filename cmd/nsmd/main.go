// nsmd is the NSM-compatible server: it runs the NACN phone-home listener and
// the ScreenOS nsCryptoMTMPlug + nsNthConnPlug/NSP responder on port 7800.
//
// Supported handshake & tunnel flow (verified against .devSvrManager):
//
//	PET 0x81000102 -> #1 EX_ASYM_KEY_MSG (OTP HMAC + device RSA pubkey)
//	               <- #2 EX_ASYM_KEY_ACK_MSG (server RSA pubkey + OTP HMAC)
//	               -> #3 EX_SYM_KEY_MSG (RSA-signed & RSA-encrypted keylen + 48B rand)
//	               <- #4 EX_SYM_KEY_ACK_MSG (RSA-signed & RSA-encrypted keylen + 48B rand)
//	               <-> #5 EX_DATA_MSG (stateful AES-CBC + HMAC-SHA1 tunnel carrying NthConn/NSP)
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"juniper/internal/nacn"
	"juniper/internal/nsp"
)

func main() {
	host := flag.String("host", "0.0.0.0", "listen address")
	cspPort := flag.Int("csp-port", 7800, "device NSM/CSP port")
	otpFlag := flag.String("otp", "pepe00,netscreen-ssp-otp-default", "comma-separated candidate OTPs for hello verification")
	keyLen := flag.Uint("keylen", 128, "minimum negotiated AES key length in bits (0, 128, 192, or 256)")
	keysFile := flag.String("keys", nsp.DefaultDeviceKeysFile, "JSON file for persisting paired device RSA public keys (empty disables persistence)")
	flag.Parse()

	if !nsp.ValidSymKeyBits(uint32(*keyLen)) {
		fmt.Fprintf(os.Stderr, "invalid -keylen %d (must be 0, 128, 192, or 256)\n", *keyLen)
		os.Exit(1)
	}
	nsp.DefaultSymKeyBits = uint32(*keyLen)
	nsp.DefaultDeviceKeysFile = *keysFile

	logf := func(format string, a ...any) { log.Printf(format, a...) }
	otps := strings.Split(*otpFlag, ",")
	if err := nsp.LoadDefaultServerKey(); err != nil {
		logf("server key: %v", err)
	}

	reg := nacn.NewRegistry()
	if _, err := nacn.ListenAndServe(*host, reg, logf); err != nil {
		fmt.Fprintln(os.Stderr, "nacn:", err)
		os.Exit(1)
	}

	srv, err := nsp.ListenCSP(*host, *cspPort, otps, logf)
	if err != nil {
		fmt.Fprintln(os.Stderr, "csp:", err)
		os.Exit(1)
	}
	log.Printf("[*] NSM/CryptoMTM responder on %s (AES-%d minimum)", srv.Addr(), nsp.DefaultSymKeyBits)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Println("[*] bye")
}
