package runtime

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"encrypt-platform/client-runtime/internal/config"
)

// ErrSupervisorAlreadyRunning indicates another supervisor already holds the deployment lock.
var ErrSupervisorAlreadyRunning = errors.New("another supervisor is already running for this deployment")

// SupervisorLock represents an exclusive non-blocking flock held per deployment slug.
type SupervisorLock struct {
	path string
	file *os.File
}

func SupervisorLockPath(cfg *config.Config, slug string) string {
	return filepath.Join(cfg.RunRoot, "apps", slug, "supervisor.lock")
}

// AcquireSupervisorLock prevents concurrent supervisors for the same deployment slug
// while leaving unrelated deployments completely independent.
func AcquireSupervisorLock(cfg *config.Config, slug string) (*SupervisorLock, error) {
	if err := ValidateSlug(slug); err != nil {
		return nil, err
	}
	lockPath := SupervisorLockPath(cfg, slug)
	if err := os.MkdirAll(filepath.Dir(lockPath), 0700); err != nil {
		return nil, fmt.Errorf("failed creating supervisor lock directory: %w", err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("failed opening supervisor lock %s: %w", lockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, fmt.Errorf("%w (%s)", ErrSupervisorAlreadyRunning, slug)
		}
		return nil, fmt.Errorf("failed acquiring supervisor lock %s: %w", lockPath, err)
	}
	_ = f.Truncate(0)
	_, _ = f.Seek(0, 0)
	_, _ = f.WriteString(strconv.Itoa(os.Getpid()) + "\n")
	return &SupervisorLock{path: lockPath, file: f}, nil
}

// Release releases the exclusive flock and closes the underlying descriptor.
// The lock file inode itself is kept in place so concurrent acquires cannot race on unlink.
func (l *SupervisorLock) Release() error {
	if l == nil || l.file == nil {
		return nil
	}
	unlockErr := syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	closeErr := l.file.Close()
	l.file = nil
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}
