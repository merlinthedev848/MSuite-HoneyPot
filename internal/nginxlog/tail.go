package nginxlog

import (
	"context"
	"io"
	"log"
	"os"
	"strings"
	"time"
)

// FollowLog watches path for appended lines and calls handle for every
// complete line. It starts at the end of an existing file, then handles
// truncation and rotation (both copy-truncate and rename-recreate) by
// reopening and reading the replacement from the start. A missing file is not
// an error: it keeps waiting. FollowLog returns when ctx is done.
func FollowLog(ctx context.Context, path string, poll time.Duration, handle func(line string)) {
	if poll <= 0 {
		poll = 2 * time.Second
	}
	if handle == nil {
		return
	}

	var (
		file    *os.File
		offset  int64
		pending string
		warned  bool
		first   = true
	)
	defer func() {
		if file != nil {
			_ = file.Close()
		}
	}()

	for {
		if file == nil {
			f, err := os.Open(path)
			if err != nil {
				// The file was absent at startup: when it appears, read it from
				// the beginning instead of skipping its first lines.
				first = false
				if !warned {
					log.Printf("[Nginx Tail] Waiting for %s: %v", path, err)
					warned = true
				}
			} else {
				warned = false
				file = f
				pending = ""
				offset = 0
				if first {
					// Do not replay history on service start; the one-shot
					// import tab exists for that.
					if info, statErr := f.Stat(); statErr == nil {
						offset = info.Size()
					}
				}
				first = false
				if _, err := f.Seek(offset, io.SeekStart); err != nil {
					_ = f.Close()
					file = nil
				} else {
					log.Printf("[Nginx Tail] Following %s", path)
				}
			}
		}

		if file != nil {
			// Detect truncation or rotation: the path must still be the same
			// file and it must not have shrunk below our read offset.
			reopen := false
			if cur, err := file.Stat(); err == nil {
				if latest, err := os.Stat(path); err != nil || !os.SameFile(cur, latest) || latest.Size() < offset {
					reopen = true
				}
			}
			if reopen {
				_ = file.Close()
				file = nil
				offset = 0
				pending = ""
				continue // reopen immediately, reading the new file from 0
			}

			buf := make([]byte, 64*1024)
			for {
				n, err := file.Read(buf)
				if n > 0 {
					offset += int64(n)
					pending += string(buf[:n])
					for {
						idx := strings.IndexByte(pending, '\n')
						if idx < 0 {
							break
						}
						line := strings.TrimRight(pending[:idx], "\r")
						pending = pending[idx+1:]
						if strings.TrimSpace(line) != "" {
							handle(line)
						}
					}
					// A binary or unterminated file must not grow without bound.
					if len(pending) > 1<<20 {
						pending = ""
					}
				}
				if err != nil {
					if err != io.EOF {
						_ = file.Close()
						file = nil
						offset = 0
						pending = ""
					}
					break
				}
			}
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(poll):
		}
	}
}
