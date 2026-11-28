package screenos

import (
	"io"
	"regexp"
	"strings"
	"time"
)

// HelpItem is one next-token option the device's '?' help lists.
type HelpItem struct {
	Token string // the next word, e.g. "address" under "get"
	Desc  string // its description text
}

// readQuiet returns output once it has been silent for two polls, or at the read
// limit. Unlike readUntilPrompt it does not require a trailing prompt, because the
// '?' help redraws the typed line without finishing a command.
func (c *Client) readQuiet() string {
	var out strings.Builder
	deadline := time.Now().Add(c.limit())
	quiet := 0
	for time.Now().Before(deadline) {
		time.Sleep(pollWait)
		if got := c.take(); got != "" {
			out.WriteString(got)
			quiet = 0
		} else if quiet++; quiet >= 2 && out.Len() > 0 {
			break
		}
	}
	return out.String()
}

// Help types "<prefix> ?" to list the next tokens, then KILLS the input line with
// Ctrl-U so the partial command is never executed. It returns the raw help text.
// prefix is the command typed so far (e.g. "get" or "set nsmgmt report"); the
// trailing space before '?' is added here.
func (c *Client) Help(prefix string) (string, error) {
	c.cmdMu.Lock()
	defer c.cmdMu.Unlock()
	c.take() // drop leftovers
	q := "?"
	if prefix != "" {
		q = prefix + " ?"
	}
	if _, err := io.WriteString(c.in, q); err != nil {
		return "", err
	}
	raw := c.readQuiet()
	// Flush any pager (if the caller did not disable paging with "set console
	// page 0"): feed spaces until the "--- more ---" prompt stops appearing.
	for strings.Contains(raw, morePage) {
		if _, err := io.WriteString(c.in, " "); err != nil {
			return "", err
		}
		raw = strings.ReplaceAll(raw, morePage, "") + c.readQuiet()
	}
	// Kill the typed line (Ctrl-U) so the partial command is never executed, then
	// resync on the clean prompt.
	if _, err := io.WriteString(c.in, "\x15"); err != nil {
		return "", err
	}
	c.readUntilPrompt() // resync on the clean prompt, best-effort
	return strings.ReplaceAll(raw, morePage, ""), nil
}

var helpRe = regexp.MustCompile(`^(\S+)\s{2,}(.*\S)\s*$`)

// ParseHelp turns raw '?' output into the listed next-token options. It drops the
// echoed command line, the redrawn prompt, and the "<return>" terminal marker.
func ParseHelp(raw string) []HelpItem {
	raw = strings.ReplaceAll(raw, "\r", "")
	raw = strings.ReplaceAll(raw, "\x08", "")
	var items []HelpItem
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, " \t")
		m := helpRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		tok, desc := m[1], m[2]
		// Skip the echoed prompt/command and terminal markers.
		if strings.ContainsAny(tok, "->#>") || strings.HasPrefix(tok, "<") {
			continue
		}
		if seen[tok] {
			continue
		}
		seen[tok] = true
		items = append(items, HelpItem{Token: tok, Desc: desc})
	}
	return items
}

// CommandDoc is one command path and its description.
type CommandDoc struct {
	Cmd  string `json:"cmd"`
	Desc string `json:"desc"`
}

// Crawl walks the '?' help to every level, starting from each root (""/nil means
// the top-level prompt), and returns every discovered command path with its
// description. It disables the pager first and only ever types "<prefix> ?" then
// Ctrl-U, so no command is executed. maxDepth bounds how many tokens deep it
// expands; maxNodes bounds how many '?' queries it runs (a safety valve).
func (c *Client) Crawl(roots []string, maxDepth, maxNodes int, logf func(string, ...any)) []CommandDoc {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	c.Run("set console page 0") // one clean, unpaged session
	if len(roots) == 0 {
		roots = []string{""} // the top-level prompt lists every root command
	}
	type node struct {
		path  string
		desc  string
		depth int
	}
	queue := make([]node, 0, len(roots))
	for _, r := range roots {
		queue = append(queue, node{path: r, depth: depthOf(r)})
	}
	var out []CommandDoc
	seen := map[string]bool{}
	queries := 0
	for len(queue) > 0 && queries < maxNodes {
		n := queue[0]
		queue = queue[1:]
		if n.path != "" {
			if seen[n.path] {
				continue
			}
			seen[n.path] = true
			out = append(out, CommandDoc{Cmd: n.path, Desc: n.desc})
		}
		if n.depth >= maxDepth {
			continue
		}
		raw, err := c.Help(n.path)
		if err != nil {
			logf("    help %q failed: %v", n.path, err)
			break
		}
		queries++
		for _, k := range ParseHelp(raw) {
			child := strings.TrimSpace(n.path + " " + k.Token)
			if seen[child] {
				continue
			}
			queue = append(queue, node{path: child, desc: k.Desc, depth: n.depth + 1})
		}
		if queries%25 == 0 {
			logf("    crawl: %d queries, %d commands, %d queued (last %q)", queries, len(out), len(queue), n.path)
		}
	}
	logf("    crawl done: %d queries, %d commands", queries, len(out))
	return out
}

func depthOf(path string) int {
	if path == "" {
		return 0
	}
	return len(strings.Fields(path))
}
