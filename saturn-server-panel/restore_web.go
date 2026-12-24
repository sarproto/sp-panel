package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

const stateSelection = "active-state.json"

var restoreName = regexp.MustCompile("^restore-[0-9a-f]{24}$")

func activeStateDirectory(root string) (string, error) {
	b, err := readBounded(filepath.Join(root, stateSelection), 1024)
	if errors.Is(err, os.ErrNotExist) {
		return root, nil
	}
	if err != nil {
		return "", err
	}
	var name string
	if json.Unmarshal(b, &name) != nil || !restoreName.MatchString(name) {
		return "", errors.New("invalid active state selection")
	}
	path := filepath.Join(root, name)
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		return "", errors.New("active state directory is unavailable")
	}
	return path, nil
}

func (p *panel) restoreOnlineBackup(ctx context.Context, archive string, data backupData) error {
	checkpoint, err := p.createOnlineBackup(ctx, time.Now())
	if err != nil {
		return fmt.Errorf("create restore point: %w", err)
	}
	root := p.stateRoot()
	name := "restore-" + random(12)
	dir := filepath.Join(root, name)
	data.State.audit("backup.restored", filepath.Base(archive))
	data.State.audit("backup.restore_point", checkpoint)
	if err := writeRestoredBackup(dir, data); err != nil {
		return err
	}

	candidate := &panel{dir: dir, root: root, binary: p.binary, data: data.State, usage: data.Usage, endpoints: make(map[string]*endpoint)}
	running := make(map[string]bool, len(p.endpoints))
	for id, e := range p.endpoints {
		running[id] = e.running()
		e.stop()
	}
	rollback := func(cause error) error {
		candidate.close()
		_ = os.RemoveAll(dir)
		for _, i := range p.data.Inbounds {
			e := p.endpoints[i.ID]
			if running[i.ID] && !p.requiresRevocation(i, e, time.Now()) {
				if err := e.start(p.binary, i); err != nil {
					cause = errors.Join(cause, fmt.Errorf("restart prior Endpoint: %w", err))
				}
			}
		}
		return cause
	}
	for _, i := range candidate.data.Inbounds {
		if err := candidate.start(i, time.Now()); err != nil {
			return rollback(err)
		}
	}
	if err := writeJSON(root, stateSelection, name); err != nil {
		return rollback(err)
	}

	for _, e := range p.endpoints {
		_ = os.RemoveAll(e.root)
	}
	p.root, p.dir = root, dir
	p.data, p.usage, p.endpoints = candidate.data, candidate.usage, candidate.endpoints
	if p.block != nil {
		_ = p.block.Close()
	}
	p.block = candidate.block
	p.usageDirty = false
	clear(p.sessions)
	clear(p.portalSessions)
	p.totpPending = totpSetup{}
	clear(p.attempts)
	return nil
}
