package filelock

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"syscall"
)

// WithExclusive acquires an advisory exclusive flock on lockPath, runs fn,
// and releases the lock before returning.
func WithExclusive(lockPath string, fn func() error) error {
	return withLock(lockPath, true, fn)
}

// WithShared acquires an advisory shared flock on lockPath, runs fn,
// and releases the lock before returning.
func WithShared(lockPath string, fn func() error) error {
	return withLock(lockPath, false, fn)
}

func withLock(lockPath string, exclusive bool, fn func() error) error {
	cleanPath := filepath.Clean(lockPath)
	//nolint:gosec // G304: lockPath is derived from an operator-configured local store path
	f, err := os.OpenFile(cleanPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		if !exclusive && (os.IsPermission(err) || errors.Is(err, syscall.EROFS)) {
			// On read-only mounts (e.g. CLI list), try locking an existing lockfile read-only.
			//nolint:gosec // G304: lockPath is derived from an operator-configured local store path
			rf, rErr := os.Open(cleanPath)
			if rErr != nil {
				// Writers replace store files atomically via os.Rename, so reading without
				// a lockfile still observes a complete snapshot.
				return fn()
			}
			f = rf
		} else {
			return fmt.Errorf("open lock file %q: %w", cleanPath, err)
		}
	}
	defer func() {
		_ = f.Close()
	}()

	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}
	if err := flockFile(f, how); err != nil {
		return fmt.Errorf("acquire file lock %q: %w", cleanPath, err)
	}
	defer func() {
		_ = flockFile(f, syscall.LOCK_UN)
	}()

	return fn()
}

func flockFile(f *os.File, how int) error {
	rawFD := f.Fd()
	if rawFD > math.MaxInt {
		return fmt.Errorf("invalid file descriptor: %d", rawFD)
	}
	//nolint:gosec // G115: rawFD is explicitly bounds-checked against math.MaxInt above
	fd := int(rawFD)
	for {
		err := syscall.Flock(fd, how)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return err
	}
}
