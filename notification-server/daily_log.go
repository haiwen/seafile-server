package main

// Kept in sync with fileserver/utils/daily_log.go so the two Go modules
// can still be built independently.

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	logDateFormat    = "2006-01-02"
	logRetentionDays = 7
)

// dailyLog keeps the active log at path. It must be the only rotator for that path.
type dailyLog struct {
	path     string
	redirect *os.File // optional descriptor, e.g. stderr for the main log

	mu   sync.Mutex
	file *os.File
	day  string
}

// startDailyLog opens a process-lifetime writer that rotates at local midnight.
func startDailyLog(path string, redirect *os.File) (io.Writer, error) {
	writer, err := openDailyLog(path, redirect, time.Now())
	if err != nil {
		return nil, err
	}
	go writer.run()
	return writer, nil
}

func openDailyLog(path string, redirect *os.File, now time.Time) (*dailyLog, error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0644)
	if err != nil {
		return nil, err
	}
	r := &dailyLog{path: path, redirect: redirect, file: file, day: now.Format(logDateFormat)}
	info, err := file.Stat()
	if err == nil {
		// Catch up if the service was stopped at midnight. Reuse empty files.
		day := info.ModTime().In(now.Location()).Format(logDateFormat)
		if info.Size() > 0 && day < r.day {
			r.day = day
			err = r.rotate(now)
		} else {
			err = r.redirectTo(file)
		}
	}
	if err != nil {
		_ = r.file.Close()
		return nil, err
	}
	return r, nil
}

func (r *dailyLog) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.file.Write(p)
}

func (r *dailyLog) redirectTo(file *os.File) error {
	if r.redirect != nil {
		if err := Dup(int(file.Fd()), int(r.redirect.Fd())); err != nil {
			return fmt.Errorf("redirect log descriptor: %w", err)
		}
	}
	return nil
}

func nextMidnight(now time.Time) time.Time {
	year, month, day := now.Date()
	next := time.Date(year, month, day+1, 0, 0, 0, 0, now.Location())
	if next.Day() == day {
		// If the clock skips midnight and Date resolves backward, use the
		// offset transition that starts the new day instead.
		_, next = next.ZoneBounds()
	}
	return next
}

func (r *dailyLog) run() {
	for {
		now := time.Now()
		next := nextMidnight(now)
		if err := r.maintain(now); err != nil {
			fmt.Fprintf(os.Stderr, "Maintain log %s: %v\n", r.path, err)
			next = now.Add(time.Minute)
		}
		time.Sleep(time.Until(next))
	}
}

func (r *dailyLog) maintain(now time.Time) error {
	if err := r.rotate(now); err != nil {
		return fmt.Errorf("rotate: %w", err)
	}
	if err := r.prune(now); err != nil {
		return fmt.Errorf("prune: %w", err)
	}
	return nil
}

func (r *dailyLog) rotate(now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	day := now.Format(logDateFormat)
	if day == r.day {
		return nil
	}
	archive, err := r.archivePath()
	if err != nil {
		return err
	}
	if err := os.Rename(r.path, archive); err != nil {
		return err
	}
	file, err := os.OpenFile(r.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|os.O_EXCL, 0644)
	if err == nil {
		err = r.redirectTo(file)
	}
	if err != nil {
		if file != nil {
			_ = file.Close()
		}
		// The old file is still open. Restore its path before retrying.
		if restoreErr := os.Rename(archive, r.path); restoreErr != nil {
			return fmt.Errorf("%v; restore active log: %w", err, restoreErr)
		}
		return err
	}
	old := r.file
	r.file, r.day = file, day
	return old.Close()
}

func (r *dailyLog) archivePath() (string, error) {
	base := r.path + "." + r.day
	for seq := 0; ; seq++ {
		path := base
		if seq != 0 {
			path = fmt.Sprintf("%s.%06d", base, seq)
		}
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			return path, nil
		} else if err != nil {
			return "", err
		}
	}
}

func (r *dailyLog) prune(now time.Time) error {
	dir, base := filepath.Dir(r.path), filepath.Base(r.path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	cutoff := now.AddDate(0, 0, -logRetentionDays).Format(logDateFormat)
	prefix := base + "."
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !strings.HasPrefix(entry.Name(), prefix) {
			continue
		}
		parts := strings.SplitN(strings.TrimPrefix(entry.Name(), prefix), ".", 2)
		date := parts[0]
		if _, err := time.Parse(logDateFormat, date); err != nil || date >= cutoff {
			continue
		}
		if len(parts) == 2 {
			seq := parts[1]
			if n, err := strconv.ParseUint(seq, 10, 32); len(seq) < 6 || err != nil || n == 0 {
				continue
			}
		}
		if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}
