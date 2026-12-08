package sessiondir

import (
	"context"
	"os"
	"sync"
)

// LockFile takes the exclusive lock on the file at path, creating it 0600
// when there is none, and waits for it until ctx ends. release gives the
// lock up; the file stays.
func LockFile(ctx context.Context, path string) (release func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := waitLock(ctx, f, "the file lock "+path); err != nil {
		_ = f.Close()
		return nil, err
	}
	var once sync.Once
	return func() { once.Do(func() { releaseRegistry(f) }) }, nil
}
