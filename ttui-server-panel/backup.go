package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
)

const maxBackupBytes = 32 << 20

var stateID = regexp.MustCompile("^[0-9a-f]{24}$")
var certRevision = regexp.MustCompile("^[0-9a-f]{16}$")
var backupLogin = regexp.MustCompile("^vpn-[0-9a-f]{16}$")
var backupPassword = regexp.MustCompile("^[0-9a-f]{48}$")

type certificateBackup struct {
	Chain []byte
	Key   []byte
}

type backupData struct {
	State        state
	Usage        map[string]map[string]traffic
	Certificates map[string]certificateBackup
}

type backupEnvelope struct {
	Version int
	Digest  string
	Data    json.RawMessage
}

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("file exceeds the backup size limit")
	}
	return data, nil
}

func validBackupState(data state) bool {
	if data.Login == "" || len(data.Hash) != 32 || len(data.Salt) < 16 {
		return false
	}
	ids := make(map[string]bool)
	outbounds := map[string]bool{"": true, blockOutboundID: true}
	for _, o := range data.Outbounds {
		if !stateID.MatchString(o.ID) || outbounds[o.ID] || !validProxyAddress(o.Address) {
			return false
		}
		outbounds[o.ID] = true
	}
	logins := make(map[string]bool)
	for _, i := range data.Inbounds {
		if !outbounds[i.OutboundID] {
			return false
		}
		if !stateID.MatchString(i.ID) || ids[i.ID] || i.CertRevision != "" && !certRevision.MatchString(i.CertRevision) {
			return false
		}
		if net.ParseIP(i.Bind) == nil || !validHost(i.Host) || i.Port < 1024 || i.Port > 65535 {
			return false
		}
		for _, c := range i.Clients {
			if logins[c.Login] || !backupLogin.MatchString(c.Login) || !backupPassword.MatchString(c.Password) {
				return false
			}
			logins[c.Login] = true
		}
		ids[i.ID] = true
	}
	return true
}

func createBackup(dir, path string) error {
	var payload backupData
	raw, err := readBounded(filepath.Join(dir, "state.json"), maxBackupBytes)
	if err != nil {
		return err
	}
	if json.Unmarshal(raw, &payload.State) != nil || !validBackupState(payload.State) {
		return errors.New("invalid panel state")
	}
	raw, err = readBounded(filepath.Join(dir, "usage.json"), maxBackupBytes)
	if !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &payload.Usage); err != nil {
			return err
		}
	}
	payload.Certificates = make(map[string]certificateBackup)
	p := &panel{dir: dir}
	for _, i := range payload.State.Inbounds {
		root := p.certDirectory(i)
		chain, err := readBounded(filepath.Join(root, "cert.pem"), 1<<20)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		key, err := readBounded(filepath.Join(root, "key.pem"), 1<<20)
		if err != nil {
			return err
		}
		payload.Certificates[i.ID] = certificateBackup{chain, key}
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(encoded)
	raw, err = json.Marshal(backupEnvelope{1, hex.EncodeToString(sum[:]), encoded})
	if err != nil {
		return err
	}
	if len(raw) > maxBackupBytes {
		return errors.New("backup exceeds the size limit")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(raw)
	err = errors.Join(writeErr, f.Sync(), f.Close())
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

func readBackup(path string) (backupData, error) {
	var data backupData
	raw, err := readBounded(path, maxBackupBytes)
	if err != nil {
		return data, err
	}
	var envelope backupEnvelope
	if json.Unmarshal(raw, &envelope) != nil || envelope.Version != 1 {
		return data, errors.New("invalid backup format or version")
	}
	sum := sha256.Sum256(envelope.Data)
	if hex.EncodeToString(sum[:]) != envelope.Digest {
		return data, errors.New("backup digest mismatch")
	}
	if json.Unmarshal(envelope.Data, &data) != nil || !validBackupState(data.State) {
		return data, errors.New("invalid backup state")
	}
	known := make(map[string]bool)
	for _, i := range data.State.Inbounds {
		known[i.ID] = true
		if cert, ok := data.Certificates[i.ID]; ok {
			pair, err := tls.X509KeyPair(cert.Chain, cert.Key)
			if err != nil || pair.Leaf == nil || pair.Leaf.VerifyHostname(i.tlsName()) != nil {
				return data, errors.New("invalid Inbound certificate in backup")
			}
		}
	}
	for id := range data.Certificates {
		if !known[id] {
			return data, errors.New("backup certificate has no matching Inbound")
		}
	}
	return data, nil
}

func restoreBackup(dir, path string) error {
	data, err := readBackup(path)
	if err != nil {
		return err
	}
	data.State.audit("backup.restored_locally", "")
	return writeRestoredBackup(dir, data)
}

func writeRestoredBackup(dir string, data backupData) error {
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			_ = os.RemoveAll(dir)
		}
	}()
	p := &panel{dir: dir}
	for _, i := range data.State.Inbounds {
		cert, ok := data.Certificates[i.ID]
		if !ok {
			continue
		}
		root := p.certDirectory(i)
		if err := os.Mkdir(root, 0700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(root, "cert.pem"), cert.Chain, 0600); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(root, "key.pem"), cert.Key, 0600); err != nil {
			return err
		}
	}
	if err := writeJSON(dir, "usage.json", data.Usage); err != nil {
		return err
	}
	if err := atomicWrite(dir, data.State); err != nil {
		return err
	}
	done = true
	return nil
}
