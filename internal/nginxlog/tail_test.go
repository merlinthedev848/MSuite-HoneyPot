package nginxlog

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func expectLine(t *testing.T, lines <-chan string, want string, timeout time.Duration) {
	t.Helper()
	select {
	case got := <-lines:
		if got != want {
			t.Fatalf("line = %q, want %q", got, want)
		}
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for %q", want)
	}
}

func appendFile(t *testing.T, path, content string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(content); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestFollowLogTailsAppendsTruncationAndRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	if err := os.WriteFile(path, []byte("history line\n"), 0600); err != nil {
		t.Fatal(err)
	}

	lines := make(chan string, 20)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go FollowLog(ctx, path, 10*time.Millisecond, func(line string) { lines <- line })

	// Existing content is not replayed on startup.
	select {
	case line := <-lines:
		t.Fatalf("replayed history: %q", line)
	case <-time.After(100 * time.Millisecond):
	}

	appendFile(t, path, "first new line\nsecond ")
	expectLine(t, lines, "first new line", 2*time.Second)

	// A partial line must not be emitted until its newline arrives.
	select {
	case line := <-lines:
		t.Fatalf("partial line emitted: %q", line)
	case <-time.After(100 * time.Millisecond):
	}
	appendFile(t, path, "half\n")
	expectLine(t, lines, "second half", 2*time.Second)

	// Truncation: a shorter file is read again from the start.
	if err := os.WriteFile(path, []byte("after truncate\n"), 0600); err != nil {
		t.Fatal(err)
	}
	expectLine(t, lines, "after truncate", 2*time.Second)

	// Rotation: rename the file away and create a replacement.
	// Windows cannot rename a file that another process keeps open.
	if runtime.GOOS != "windows" {
		if err := os.Rename(path, path+".1"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("after rotate\n"), 0600); err != nil {
			t.Fatal(err)
		}
		expectLine(t, lines, "after rotate", 2*time.Second)
	}

	cancel()
}

func TestFollowLogWaitsForMissingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "late.log")
	lines := make(chan string, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go FollowLog(ctx, path, 10*time.Millisecond, func(line string) { lines <- line })

	time.Sleep(50 * time.Millisecond)
	if err := os.WriteFile(path, []byte("appeared later\n"), 0600); err != nil {
		t.Fatal(err)
	}
	expectLine(t, lines, "appeared later", 2*time.Second)
}
