package event

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	DefaultMaxBytes       int64         = 10 * 1024 * 1024
	DefaultMaxBackups     int           = 3
	DefaultErrLogInterval time.Duration = 60 * time.Second
)

type Writer struct {
	path       string
	maxBytes   int64
	maxBackups int

	mu             sync.Mutex
	file           *os.File
	size           int64
	errLog         *log.Logger
	errLogInterval time.Duration
	lastErrLog     time.Time
	suppressedErrs int
}

func NewWriter(path string, maxBytes int64, maxBackups int) (*Writer, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	if maxBackups < 0 {
		maxBackups = DefaultMaxBackups
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create log dir: %w", err)
	}
	w := &Writer{
		path:           path,
		maxBytes:       maxBytes,
		maxBackups:     maxBackups,
		errLog:         log.Default(),
		errLogInterval: DefaultErrLogInterval,
	}
	if err := w.openLocked(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *Writer) SetErrorLogger(l *log.Logger, interval time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.errLog = l
	if interval > 0 {
		w.errLogInterval = interval
	}
}

func (w *Writer) Emit(ev Event) error {
	if ev.TS.IsZero() {
		ev.TS = time.Now().UTC()
	} else {
		ev.TS = ev.TS.UTC()
	}
	ev.Meta = SanitizeMeta(ev.Meta)

	line, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("marshal event: %w", err)
	}
	line = append(line, '\n')

	w.mu.Lock()
	defer w.mu.Unlock()

	if w.file == nil {
		if err := w.openLocked(); err != nil {
			w.reportErrLocked(err)
			return err
		}
	}
	if w.size+int64(len(line)) > w.maxBytes && w.size > 0 {
		if err := w.rotateLocked(); err != nil {
			w.reportErrLocked(err)
			return err
		}
	}
	n, err := w.file.Write(line)
	if err != nil {
		werr := fmt.Errorf("write event: %w", err)
		w.reportErrLocked(werr)
		return werr
	}
	w.size += int64(n)
	return nil
}

func (w *Writer) reportErrLocked(err error) {
	if w.errLog == nil {
		return
	}
	now := time.Now()
	if !w.lastErrLog.IsZero() && now.Sub(w.lastErrLog) < w.errLogInterval {
		w.suppressedErrs++
		return
	}
	if w.suppressedErrs > 0 {
		w.errLog.Printf("event log error (%s, %d suppressed): %v", w.path, w.suppressedErrs, err)
		w.suppressedErrs = 0
	} else {
		w.errLog.Printf("event log error (%s): %v", w.path, err)
	}
	w.lastErrLog = now
}

func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

func (w *Writer) openLocked() error {
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("open log file %s: %w", w.path, err)
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return fmt.Errorf("stat log file %s: %w", w.path, err)
	}
	w.file = f
	w.size = info.Size()
	return nil
}

func (w *Writer) rotateLocked() error {
	if w.file != nil {
		if err := w.file.Close(); err != nil {
			return err
		}
		w.file = nil
	}
	if w.maxBackups == 0 {
		_ = os.Remove(w.path)
		return w.openLocked()
	}
	oldest := fmt.Sprintf("%s.%d", w.path, w.maxBackups)
	_ = os.Remove(oldest)
	for i := w.maxBackups - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", w.path, i)
		dst := fmt.Sprintf("%s.%d", w.path, i+1)
		_ = os.Rename(src, dst)
	}
	if err := os.Rename(w.path, fmt.Sprintf("%s.1", w.path)); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("rotate log file: %w", err)
	}
	return w.openLocked()
}
