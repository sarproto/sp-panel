package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func lockState(dir string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, ".state.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.New("panel state is in use; stop its running instance first")
		}
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}
