package nginxlog

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestFollowSSHStreamsRemoteLines(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the ssh stub is a shell script")
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "fake-ssh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho 'first line'\necho 'second line'\nexit 1\n"), 0755); err != nil {
		t.Fatal(err)
	}
	old := sshBinary
	sshBinary = script
	defer func() { sshBinary = old }()

	lines := make(chan string, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go FollowSSH(ctx, "root@example", "", "/var/log/nginx/access.log", func(line string) { lines <- line })

	for _, want := range []string{"first line", "second line"} {
		select {
		case got := <-lines:
			if got != want {
				t.Fatalf("line = %q, want %q", got, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for %q", want)
		}
	}
}
