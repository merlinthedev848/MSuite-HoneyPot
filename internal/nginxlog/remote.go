package nginxlog

import (
	"bufio"
	"context"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"
)

// sshBinary is the ssh client used by FollowSSH. Tests replace it with a stub.
var sshBinary = "ssh"

// FollowSSH tails a remote file over the system ssh client and calls handle for
// every complete line. Key-based auth must already work for the service user;
// BatchMode prevents a password prompt from hanging the service. The connection
// is restarted if it drops, and ctx stops it.
func FollowSSH(ctx context.Context, target, key, path string, handle func(line string)) {
	if strings.TrimSpace(target) == "" || strings.TrimSpace(path) == "" || handle == nil {
		return
	}
	for ctx.Err() == nil {
		args := []string{
			"-o", "BatchMode=yes",
			"-o", "StrictHostKeyChecking=accept-new",
			"-o", "ConnectTimeout=8",
			"-o", "ServerAliveInterval=15",
		}
		if strings.TrimSpace(key) != "" {
			args = append(args, "-i", strings.TrimSpace(key))
		}
		args = append(args, target, "tail", "-n", "0", "-F", path)

		cmd := exec.CommandContext(ctx, sshBinary, args...)
		cmd.Stderr = os.Stderr
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			log.Printf("[Nginx Tail] ssh pipe for %s:%s failed: %v", target, path, err)
			return
		}
		if err := cmd.Start(); err != nil {
			log.Printf("[Nginx Tail] could not start ssh to %s: %v", target, err)
			sleepOrDone(ctx, 10*time.Second)
			continue
		}
		log.Printf("[Nginx Tail] Following %s:%s over ssh", target, path)

		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			line := strings.TrimRight(sc.Text(), "\r")
			if strings.TrimSpace(line) != "" {
				handle(line)
			}
		}
		_ = cmd.Wait()
		if ctx.Err() != nil {
			return
		}
		log.Printf("[Nginx Tail] ssh to %s ended; reconnecting in 5s", target)
		sleepOrDone(ctx, 5*time.Second)
	}
}

func sleepOrDone(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}
