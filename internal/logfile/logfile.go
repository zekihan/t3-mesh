// Package logfile is a size-capped log file for platforms without a system log
// that captures a service's output (Windows). It keeps one rotated copy.
package logfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

const (
	dirMode  = 0o755
	fileMode = 0o644
)

// File appends to path and, once a write would take it past maxSize bytes,
// renames it to path.1 (replacing any older copy) and starts a new one.
type File struct {
	file    *os.File
	path    string
	maxSize int64
	size    int64
	mu      sync.Mutex
}

// Open opens or creates path for appending.
func Open(path string, maxSize int64) (*File, error) {
	err := os.MkdirAll(filepath.Dir(path), dirMode)
	if err != nil {
		return nil, fmt.Errorf("logfile: create dir: %w", err)
	}

	log := &File{path: path, maxSize: maxSize}

	err = log.open()
	if err != nil {
		return nil, err
	}

	return log, nil
}

// Write appends data, rotating first when it would not fit. A single write
// larger than maxSize is written whole to a fresh file.
func (log *File) Write(data []byte) (int, error) {
	log.mu.Lock()
	defer log.mu.Unlock()

	if log.file == nil {
		return 0, os.ErrClosed
	}

	if log.size > 0 && log.size+int64(len(data)) > log.maxSize {
		err := log.rotate()
		if err != nil {
			return 0, err
		}
	}

	written, err := log.file.Write(data)
	log.size += int64(written)

	if err != nil {
		return written, fmt.Errorf("logfile: write: %w", err)
	}

	return written, nil
}

// Close closes the file.
func (log *File) Close() error {
	log.mu.Lock()
	defer log.mu.Unlock()

	if log.file == nil {
		return nil
	}

	err := log.file.Close()
	log.file = nil

	if err != nil {
		return fmt.Errorf("logfile: close: %w", err)
	}

	return nil
}

func (log *File) open() error {
	file, err := os.OpenFile(log.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, fileMode)
	if err != nil {
		return fmt.Errorf("logfile: open: %w", err)
	}

	info, err := file.Stat()
	if err != nil {
		_ = file.Close()

		return fmt.Errorf("logfile: stat: %w", err)
	}

	log.file, log.size = file, info.Size()

	return nil
}

func (log *File) rotate() error {
	err := log.file.Close()
	log.file = nil

	if err != nil {
		return fmt.Errorf("logfile: close: %w", err)
	}

	err = os.Rename(log.path, log.path+".1")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		// Keep logging to the same file rather than lose output.
		openErr := log.open()

		return errors.Join(fmt.Errorf("logfile: rotate: %w", err), openErr)
	}

	return log.open()
}
