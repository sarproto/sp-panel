package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestBackupIntegrityAndRestoreDestination(t *testing.T) {
	root := t.TempDir()
	s := state{Login: "admin", Salt: []byte("at-least-16-byte-salt"), Hash: make([]byte, 32)}
	if err := atomicWrite(root, s); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "backup")
	if err := createBackup(root, archive); err != nil {
		t.Fatal(err)
	}
	if err := createBackup(root, archive); !os.IsExist(err) {
		t.Fatal("backup unexpectedly overwrote an existing archive", err)
	}
	if err := restoreBackup(root, archive); !os.IsExist(err) {
		t.Fatal("restore unexpectedly reused an existing directory", err)
	}
	raw, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	var b backupEnvelope
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	b.Digest = "modified"
	forged := filepath.Join(root, "forged")
	if err := writeJSON(root, "forged", b); err != nil {
		t.Fatal(err)
	}
	if _, err := readBackup(forged); err == nil {
		t.Fatal("backup accepted a bad digest")
	}
	s.Inbounds = []inbound{{ID: "../../outside", Bind: "127.0.0.1", Host: "localhost", Port: 5432}}
	b.Data, err = json.Marshal(backupData{State: s})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b.Data)
	b.Digest = hex.EncodeToString(sum[:])
	if err := writeJSON(root, "forged", b); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "new-state")
	if err := restoreBackup(target, forged); err == nil {
		t.Fatal("backup accepted an unsafe Inbound identifier")
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("invalid import created a target directory")
	}
}
