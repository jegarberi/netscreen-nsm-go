package screenos

import (
	"io"
	"testing"
	"time"
)

// A read that ends when the session closes without ever seeing a prompt must
// return an error, so truncated output is never treated as a complete result.
func TestReadUntilPromptClosedNoPrompt(t *testing.T) {
	c := &Client{done: make(chan struct{}), ReadLimit: 2 * time.Second}
	c.buf.WriteString("set foo\nset bar") // partial output, no prompt
	c.readErr = io.EOF
	close(c.done)
	out, err := c.readUntilPrompt()
	if err == nil {
		t.Fatalf("expected an error on a closed session without a prompt; got %q", out)
	}
}

// When a prompt is present, a closed session still returns the output with no error.
func TestReadUntilPromptClosedWithPrompt(t *testing.T) {
	c := &Client{done: make(chan struct{}), ReadLimit: 2 * time.Second}
	c.buf.WriteString("output line\nns5gt-wlan-> ")
	close(c.done)
	out, err := c.readUntilPrompt()
	if err != nil {
		t.Fatalf("prompt present should not error: %v", err)
	}
	if out == "" {
		t.Fatal("expected the buffered output")
	}
}

// A timeout (no prompt, session still open) returns an error rather than blocking
// or returning truncated output silently.
func TestReadUntilPromptTimeout(t *testing.T) {
	c := &Client{done: make(chan struct{}), ReadLimit: 700 * time.Millisecond}
	c.buf.WriteString("partial, no prompt")
	if _, err := c.readUntilPrompt(); err == nil {
		t.Fatal("expected a timeout error")
	}
}

func TestPromptEnd(t *testing.T) {
	for _, s := range []string{"x\nns-> ", "x\nfoo#", "x\nbar>", "x\n" + morePage} {
		if !promptEnd(s) {
			t.Errorf("promptEnd(%q) should be true", s)
		}
	}
	for _, s := range []string{"", "set address x", "no prompt here"} {
		if promptEnd(s) {
			t.Errorf("promptEnd(%q) should be false", s)
		}
	}
}
