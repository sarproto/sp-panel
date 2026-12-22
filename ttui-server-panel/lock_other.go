//go:build !linux

package main

import (
	"errors"
	"os"
	"path/filepath"
)

func lockState(dir string) (func(), error) {
	path := filepath.Join(dir, ".state.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if errors.Is(err, os.ErrExist) {
		return nil, errors.New("panel state is in use or has a stale development lock")
	}
	if err != nil {
		return nil, err
	}
	return func() { _ = f.Close(); _ = os.Remove(path) }, nil
}
