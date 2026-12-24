package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"time"
)

var backupName = regexp.MustCompile("^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}\\.backup$")

type backupRow struct {
	Name  string
	Bytes int64
}

func (p *panel) backupIndex(w http.ResponseWriter, s session, status int, message string) {
	data := page{View: "backups", CSRF: s.csrf, Message: message, BackupHours: p.data.BackupHours, NextBackup: p.data.NextBackup}
	entries, err := os.ReadDir(filepath.Join(p.stateRoot(), "backups"))
	if err != nil && !os.IsNotExist(err) {
		data.Error = "Could not list backups."
		render(w, 500, data)
		return
	}
	for _, entry := range entries {
		if !backupName.MatchString(entry.Name()) || !entry.Type().IsRegular() {
			continue
		}
		info, err := entry.Info()
		if err == nil && info.Mode().IsRegular() {
			data.Backups = append(data.Backups, backupRow{entry.Name(), info.Size()})
		}
	}
	slices.Reverse(data.Backups)
	if status >= 400 {
		data.Error, data.Message = message, ""
	}
	render(w, status, data)
}

func (p *panel) webBackup(w http.ResponseWriter, r *http.Request, s session) {
	dir := filepath.Join(p.stateRoot(), "backups")
	if r.URL.Path == "/backups/schedule" {
		hours, err := strconv.Atoi(r.PostForm.Get("hours"))
		if err != nil || hours != 0 && hours != 24 && hours != 168 {
			p.backupIndex(w, s, 400, "Select a valid backup schedule.")
			return
		}
		data := p.data
		data.BackupHours = hours
		data.NextBackup = time.Time{}
		if hours > 0 {
			data.NextBackup = time.Now().UTC().Add(time.Duration(hours) * time.Hour)
		}
		data.audit("backup.schedule_changed", "")
		if err := atomicWrite(p.dir, data); err != nil {
			p.backupIndex(w, s, 409, "Could not save the backup schedule.")
			return
		}
		p.data = data
		http.Redirect(w, r, "/backups", http.StatusSeeOther)
		return
	}
	if r.URL.Path == "/backups/import" {
		file, _, err := r.FormFile("archive")
		if err != nil {
			p.backupIndex(w, s, 400, "Select a backup archive to import.")
			return
		}
		defer file.Close()
		name, err := importBackup(dir, file)
		if err != nil {
			log.Printf("import backup: %v", err)
			p.backupIndex(w, s, 400, "The backup could not be imported. Check its format and integrity.")
			return
		}
		p.recordAudit("backup.imported", name)
		http.Redirect(w, r, "/backups", http.StatusSeeOther)
		return
	}
	if r.URL.Path == "/backups" {
		name, err := p.createOnlineBackup(r.Context(), time.Now())
		if err != nil {
			log.Printf("create panel backup: %v", err)
			p.backupIndex(w, s, 409, "Could not create the backup.")
			return
		}
		p.recordAudit("backup.created", name)
		http.Redirect(w, r, "/backups", http.StatusSeeOther)
		return
	}
	name := r.URL.Query().Get("name")
	if r.Method == "POST" {
		name = r.PostForm.Get("name")
	}
	if !backupName.MatchString(name) {
		http.NotFound(w, r)
		return
	}
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	switch r.URL.Path {
	case "/backups/restore":
		if r.PostForm.Get("confirm") != "yes" {
			p.backupIndex(w, s, 400, "Confirm backup restoration.")
			return
		}
		backup, err := readBackup(path)
		if err != nil || !adminAllowed(backup.State.AdminNetworks, r.RemoteAddr) {
			p.backupIndex(w, s, 409, "The backup is invalid or its IP allowlist excludes this connection.")
			return
		}
		if err := p.restoreOnlineBackup(r.Context(), name, backup); err != nil {
			log.Printf("restore panel backup: %v", err)
			p.backupIndex(w, s, 409, "Could not restore the backup. The previous settings were kept.")
			return
		}
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	case "/backups/download":
		f, err := os.Open(path)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
		http.ServeContent(w, r, name, info.ModTime(), f)
	case "/backups/verify":
		if _, err := readBackup(path); err != nil {
			p.backupIndex(w, s, 409, "Backup integrity check failed.")
			return
		}
		p.backupIndex(w, s, 200, "Backup integrity check passed.")
	case "/backups/delete":
		if r.PostForm.Get("confirm") != "yes" {
			p.backupIndex(w, s, 400, "Confirm backup deletion.")
			return
		}
		if err := os.Remove(path); err != nil {
			p.backupIndex(w, s, 409, "Could not delete the backup.")
			return
		}
		p.recordAudit("backup.deleted", name)
		http.Redirect(w, r, "/backups", http.StatusSeeOther)
	}
}

func (p *panel) createOnlineBackup(ctx context.Context, now time.Time) (string, error) {
	dir := filepath.Join(p.stateRoot(), "backups")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	p.sampleRunningUsage(ctx)
	p.saveUsage()
	if p.usageDirty {
		return "", errors.New("could not save traffic counters before backup")
	}
	name := now.UTC().Format("20060102T150405Z") + "-" + random(6) + ".backup"
	return name, createBackup(p.dir, filepath.Join(dir, name))
}

func (p *panel) runScheduledBackup(ctx context.Context, now time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	hours := p.data.BackupHours
	if ctx.Err() != nil || hours != 24 && hours != 168 || p.data.NextBackup.After(now) {
		return nil
	}
	data := p.data
	data.NextBackup = now.UTC().Add(time.Duration(hours) * time.Hour)
	name, err := p.createOnlineBackup(ctx, now)
	if err != nil {
		return err
	}
	data.audit("backup.created_on_schedule", name)
	if err := atomicWrite(p.dir, data); err != nil {
		return errors.Join(err, os.Remove(filepath.Join(p.stateRoot(), "backups", name)))
	}
	p.data = data
	pruneScheduledBackups(filepath.Join(p.stateRoot(), "backups"), 7)
	return nil
}

func pruneScheduledBackups(dir string, keep int) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var names []string
	for _, entry := range entries {
		if backupName.MatchString(entry.Name()) && entry.Type().IsRegular() {
			names = append(names, entry.Name())
		}
	}
	slices.Sort(names)
	if len(names) <= keep {
		return
	}
	for _, old := range names[:len(names)-keep] {
		_ = os.Remove(filepath.Join(dir, old))
	}
}

func importBackup(dir string, input io.Reader) (string, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, ".upload-")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	size, err := io.Copy(f, io.LimitReader(input, maxBackupBytes+1))
	if err != nil || size > maxBackupBytes {
		_ = f.Close()
		return "", errors.New("invalid or oversized backup upload")
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return "", err
	}
	if _, err := readBackup(f.Name()); err != nil {
		return "", err
	}
	name := time.Now().UTC().Format("20060102T150405Z") + "-" + random(6) + ".backup"
	// Publish only a complete, verified archive and never replace an existing one.
	if err := os.Link(f.Name(), filepath.Join(dir, name)); err != nil {
		return "", err
	}
	return name, nil
}
