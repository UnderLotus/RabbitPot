package event

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

type FileCursor struct {
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
}

type State struct {
	Files map[string]FileCursor `json:"files"`
}

type Tailer struct {
	logDir    string
	statePath string
	state     State
}

func NewTailer(logDir, statePath string) (*Tailer, error) {
	t := &Tailer{
		logDir:    logDir,
		statePath: statePath,
		state:     State{Files: make(map[string]FileCursor)},
	}
	if statePath != "" {
		if err := t.loadState(); err != nil {
			return nil, err
		}
	}
	return t, nil
}

func (t *Tailer) Poll() ([]Event, error) {
	events, changed, err := t.PollNoSave()
	if changed && t.statePath != "" {
		if serr := t.SaveState(); serr != nil {
			return events, serr
		}
	}
	return events, err
}

func (t *Tailer) PollNoSave() ([]Event, bool, error) {
	files, err := t.discoverFiles()
	if err != nil {
		return nil, false, err
	}

	var events []Event
	changed := false

	for _, path := range files {
		info, err := os.Stat(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return events, changed, err
		}
		inode := fileInode(info)
		cur, exists := t.state.Files[path]

		if exists && cur.Inode != 0 && cur.Inode != inode {
			// File was rotated; drain remaining bytes from "<path>.1" if it matches the previous inode.
			backup := path + ".1"
			if binfo, err := os.Stat(backup); err == nil && fileInode(binfo) == cur.Inode && binfo.Size() > cur.Offset {
				drained, _, err := readEventsFrom(backup, cur.Offset)
				if err == nil {
					events = append(events, drained...)
				}
			}
			cur = FileCursor{Inode: inode, Offset: 0}
			changed = true
		} else if exists && info.Size() < cur.Offset {
			// Truncated in place.
			cur = FileCursor{Inode: inode, Offset: 0}
			changed = true
		} else if !exists {
			cur = FileCursor{Inode: inode, Offset: 0}
			changed = true
		}

		if info.Size() > cur.Offset {
			evs, nextOffset, err := readEventsFrom(path, cur.Offset)
			if err != nil {
				return events, changed, err
			}
			events = append(events, evs...)
			if nextOffset != cur.Offset {
				cur.Offset = nextOffset
				changed = true
			}
		}

		cur.Inode = inode
		t.state.Files[path] = cur
	}

	return events, changed, nil
}

func (t *Tailer) SaveState() error {
	if t.statePath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(t.statePath), 0o755); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	data, err := json.MarshalIndent(t.state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	tmp := t.statePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf("write temp state: %w", err)
	}
	if err := os.Rename(tmp, t.statePath); err != nil {
		return fmt.Errorf("commit state: %w", err)
	}
	return nil
}

func (t *Tailer) loadState() error {
	data, err := os.ReadFile(t.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read state %s: %w", t.statePath, err)
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("parse state %s: %w", t.statePath, err)
	}
	if s.Files == nil {
		s.Files = make(map[string]FileCursor)
	}
	t.state = s
	return nil
}

func (t *Tailer) discoverFiles() ([]string, error) {
	var paths []string
	err := filepath.WalkDir(t.logDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasSuffix(d.Name(), ".jsonl") {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	return paths, nil
}

func readEventsFrom(path string, offset int64) ([]Event, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, offset, err
	}
	defer f.Close()

	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, offset, err
	}

	reader := bufio.NewReader(f)
	var events []Event
	pos := offset

	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 && line[len(line)-1] == '\n' {
			pos += int64(len(line))
			trimmed := strings.TrimSpace(string(line))
			if trimmed != "" {
				var ev Event
				if uerr := json.Unmarshal([]byte(trimmed), &ev); uerr == nil {
					events = append(events, ev)
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return events, pos, err
		}
	}
	return events, pos, nil
}

func fileInode(info os.FileInfo) uint64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}
