// fwtool reads a ScreenOS device over SSH and prints the result as JSON.
//
//	FW_PASSWORD=... fwtool -host 192.168.1.1 -user netscreen interfaces|addresses|policies|services|system|nsmgmt
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"juniper/internal/screenos"
)

func main() {
	host := flag.String("host", "", "device address")
	user := flag.String("user", "netscreen", "admin user")
	port := flag.Int("port", 22, "SSH port")
	exec := flag.String("exec", "", "run one raw CLI command and print its output")
	help := flag.String("help-probe", "", "type '<prefix> ?' for help, kill the line, then prove the prompt is clean")
	walk := flag.Bool("walk", false, "crawl the '?' help to every level and print the command catalog as JSON")
	walkRoots := flag.String("walk-roots", "", "comma-separated roots to crawl (default: the whole top-level tree)")
	walkDepth := flag.Int("walk-depth", 6, "maximum command depth (tokens) to expand")
	walkMax := flag.Int("walk-max", 4000, "maximum number of '?' queries (safety cap)")
	flag.Parse()
	if *host == "" || (*exec == "" && *help == "" && !*walk && flag.NArg() != 1) {
		fmt.Fprintln(os.Stderr, "usage: fwtool -host ADDR [-user U] [-port P] interfaces|addresses|policies|services|system|nsmgmt")
		fmt.Fprintln(os.Stderr, "       fwtool -host ADDR -exec 'CLI command'")
		os.Exit(2)
	}
	pw := os.Getenv("FW_PASSWORD")
	if pw == "" {
		fmt.Fprintln(os.Stderr, "set FW_PASSWORD")
		os.Exit(2)
	}
	c, err := screenos.Connect(*host, *user, pw, *port)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer c.Close()

	if *exec != "" {
		out, err := c.Run(*exec)
		must(err)
		fmt.Println(out)
		return
	}

	if *help != "" {
		c.Run("set console page 0") // disable the pager for a clean crawl
		raw, err := c.Help(*help)
		must(err)
		fmt.Printf("=== raw help for %q ===\n%s\n", *help, raw)
		fmt.Println("=== parsed options ===")
		for _, it := range screenos.ParseHelp(raw) {
			fmt.Printf("  %-20s %s\n", it.Token, it.Desc)
		}
		// Prove the line was killed: a known command must run cleanly right after.
		out, err := c.Run("get system | include Product")
		must(err)
		fmt.Printf("=== clean-prompt check (get system) ===\n%s\n", out)
		return
	}

	if *walk {
		var roots []string
		if *walkRoots != "" {
			roots = strings.Split(*walkRoots, ",")
		}
		sys, _ := c.Run("get system | include Version")
		logf := func(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }
		logf("[*] crawling %s (depth %d, cap %d)...", *host, *walkDepth, *walkMax)
		cmds := c.Crawl(roots, *walkDepth, *walkMax, logf)
		doc := map[string]any{
			"generated": time.Now().UTC().Format(time.RFC3339),
			"device":    strings.TrimSpace(sys),
			"commands":  cmds,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		must(enc.Encode(doc))
		return
	}

	var result any
	switch flag.Arg(0) {
	case "interfaces":
		text, err := c.Run("get interface")
		must(err)
		result = screenos.ParseInterfaces(text)
	case "addresses":
		text, err := c.Run("get address")
		must(err)
		result = screenos.ParseAddresses(text)
	case "policies":
		text, err := c.Run("get policy all")
		must(err)
		result = screenos.ParsePolicies(text)
	case "services":
		text, err := c.Run("get service")
		must(err)
		result = screenos.ParseServices(text)
	case "system", "nsmgmt":
		cmd := map[string]string{"system": "get system", "nsmgmt": "get nsmgmt"}[flag.Arg(0)]
		text, err := c.Run(cmd)
		must(err)
		result = text
	default:
		fmt.Fprintln(os.Stderr, "unknown report:", flag.Arg(0))
		os.Exit(2)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	must(enc.Encode(result))
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
