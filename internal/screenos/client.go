// Package screenos talks to a ScreenOS device over SSH using the legacy algorithms the NS5GT offers
// (diffie-hellman-group1-sha1, ssh-dss host key, 3des-cbc, hmac-sha1). Commands run in an interactive
// shell without a pty, because the device closes the channel for exec or pty requests.
package screenos

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	pollWait  = 300 * time.Millisecond
	readLimit = 60 * time.Second
	morePage  = "--- more ---"
)

// Client is one interactive CLI session on a device.
type Client struct {
	conn   *ssh.Client
	sess   *ssh.Session
	in     io.WriteCloser
	mu     sync.Mutex // guards buf + readErr
	buf    bytes.Buffer
	cmdMu  sync.Mutex // serializes Run/Help so their reads don't interleave
	Banner string
	// ReadLimit caps how long a single read waits; 0 uses the default. The help
	// crawler sets it low so a desynced '?' query fails fast instead of blocking.
	ReadLimit time.Duration
	// done is closed when the output streams end (remote closed/EOF); readErr holds
	// the first read error. A read that ends without a prompt returns an error
	// rather than silently truncating (which would be saved as a "good" backup).
	done     chan struct{}
	doneOnce sync.Once
	readErr  error
}

func (c *Client) limit() time.Duration {
	if c.ReadLimit > 0 {
		return c.ReadLimit
	}
	return readLimit
}

// closed reports whether the output streams have ended.
func (c *Client) closed() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

// Connect opens the session and waits for the first prompt.
func Connect(host, user, password string, port int) (*Client, error) {
	cfg := &ssh.ClientConfig{
		User:              user,
		Auth:              []ssh.AuthMethod{ssh.Password(password)},
		HostKeyCallback:   ssh.InsecureIgnoreHostKey(), // the lab device presents a DSS key that is not in any known_hosts
		HostKeyAlgorithms: []string{"ssh-dss", "ssh-rsa"},
		Timeout:           20 * time.Second,
		Config: ssh.Config{
			KeyExchanges: []string{"diffie-hellman-group1-sha1"},
			Ciphers:      []string{"3des-cbc", "aes128-cbc"},
			MACs:         []string{"hmac-sha1"},
		},
	}
	conn, err := ssh.Dial("tcp", fmt.Sprintf("%s:%d", host, port), cfg)
	if err != nil {
		return nil, fmt.Errorf("ssh: %w", err)
	}
	sess, err := conn.NewSession()
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("session: %w", err)
	}
	c := &Client{conn: conn, sess: sess, done: make(chan struct{})}
	if c.in, err = sess.StdinPipe(); err != nil {
		c.Close()
		return nil, err
	}
	out, err := sess.StdoutPipe()
	if err != nil {
		c.Close()
		return nil, err
	}
	errOut, _ := sess.StderrPipe()
	go c.pump(out)
	go c.pump(errOut)
	if err := sess.Shell(); err != nil {
		c.Close()
		return nil, fmt.Errorf("shell: %w", err)
	}
	c.Banner, _ = c.readUntilPrompt()
	return c, nil
}

func (c *Client) pump(r io.Reader) {
	chunk := make([]byte, 4096)
	for {
		n, err := r.Read(chunk)
		if n > 0 {
			c.mu.Lock()
			c.buf.Write(chunk[:n])
			c.mu.Unlock()
		}
		if err != nil {
			c.mu.Lock()
			if c.readErr == nil {
				c.readErr = err
			}
			c.mu.Unlock()
			// Both pumps (stdout, stderr) end when the session closes; signal once.
			c.doneOnce.Do(func() { close(c.done) })
			return
		}
	}
}

// take returns and clears what has arrived so far.
func (c *Client) take() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.buf.String()
	c.buf.Reset()
	return s
}

// promptEnd reports whether text ends in a CLI prompt (-> # >) or the pager line.
func promptEnd(text string) bool {
	text = strings.TrimRight(text, " \t\r\n")
	if text == "" {
		return false
	}
	lines := strings.Split(text, "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	return strings.HasSuffix(last, "->") || strings.HasSuffix(last, "#") ||
		strings.HasSuffix(last, ">") || strings.HasSuffix(last, morePage)
}

// readUntilPrompt waits until the output ends in a prompt and has been quiet for
// two polls, or until c.limit(). It returns an error on timeout or if the SSH
// session closes before a prompt — so a truncated read is never mistaken for
// complete output (which would otherwise be stored as a "successful" backup).
func (c *Client) readUntilPrompt() (string, error) {
	var out strings.Builder
	deadline := time.Now().Add(c.limit())
	quiet := 0
	for time.Now().Before(deadline) {
		time.Sleep(pollWait)
		if got := c.take(); got != "" {
			out.WriteString(got)
			quiet = 0
		} else {
			quiet++
		}
		if promptEnd(out.String()) && quiet >= 2 {
			return out.String(), nil
		}
		if c.closed() {
			out.WriteString(c.take()) // drain whatever arrived with the close
			if promptEnd(out.String()) {
				return out.String(), nil
			}
			c.mu.Lock()
			err := c.readErr
			c.mu.Unlock()
			if err == nil || err == io.EOF {
				err = fmt.Errorf("ssh session closed before prompt")
			}
			return out.String(), err
		}
	}
	return out.String(), fmt.Errorf("timed out after %s waiting for device prompt", c.limit())
}

// maxPages bounds the "--- more ---" pagination loop so a device that keeps
// paging cannot spin forever.
const maxPages = 500

// Run sends one CLI command and returns its output, without the echo and the
// trailing prompt. It serializes with other Run/Help calls on this client.
func (c *Client) Run(command string) (string, error) {
	c.cmdMu.Lock()
	defer c.cmdMu.Unlock()
	c.take() // drop anything left from earlier commands
	if _, err := io.WriteString(c.in, command+"\n"); err != nil {
		return "", err
	}
	text, err := c.readUntilPrompt()
	if err != nil {
		return "", err
	}
	for pages := 0; strings.HasSuffix(strings.TrimRight(text, " \t\r\n"), morePage); pages++ {
		if pages >= maxPages {
			return "", fmt.Errorf("pager did not end after %d pages", maxPages)
		}
		text = strings.TrimRight(text, " \t\r\n")
		text = text[:len(text)-len(morePage)]
		if _, werr := io.WriteString(c.in, " "); werr != nil {
			return "", werr
		}
		more, merr := c.readUntilPrompt()
		if merr != nil {
			return "", merr
		}
		text += more
	}
	text = strings.ReplaceAll(text, morePage, "")
	text = strings.ReplaceAll(text, "\x08", "")
	lines := strings.Split(strings.ReplaceAll(text, "\r", ""), "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " \t")
	}
	if len(lines) > 0 && strings.TrimSpace(lines[0]) == command {
		lines = lines[1:]
	}
	// Strip trailing prompt lines (ScreenOS "->", or "#"/">" on other builds).
	for len(lines) > 0 {
		last := strings.TrimSpace(lines[len(lines)-1])
		if strings.HasSuffix(last, "->") || strings.HasSuffix(last, "#") || strings.HasSuffix(last, ">") {
			lines = lines[:len(lines)-1]
		} else {
			break
		}
	}
	return strings.TrimSpace(strings.Join(lines, "\n")), nil
}

// Close leaves the CLI and closes the connection.
func (c *Client) Close() error {
	if c.in != nil {
		io.WriteString(c.in, "exit\n")
	}
	if c.sess != nil {
		c.sess.Close()
	}
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}
