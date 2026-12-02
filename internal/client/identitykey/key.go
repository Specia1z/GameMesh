// Package identitykey loads or creates a device-bound Ed25519 identity key.
// The file is kept under the current user's private configuration directory.
package identitykey

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
)

func LoadOrCreate(path string) (ed25519.PrivateKey, error) {
	if path == "" {
		return nil, errors.New("identity key path required")
	}
	if raw, err := os.ReadFile(path); err == nil {
		private, openErr := openKey(raw)
		if openErr != nil || len(private) != ed25519.PrivateKeySize {
			return nil, errors.New("stored identity key has invalid size or protection")
		}
		return ed25519.PrivateKey(private), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	sealed, err := sealKey(private)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil, readErr
		}
		decoded, readErr := openKey(raw)
		if readErr != nil || len(decoded) != ed25519.PrivateKeySize {
			return nil, errors.New("stored identity key has invalid size or protection")
		}
		return ed25519.PrivateKey(decoded), nil
	}
	if err != nil {
		return nil, err
	}
	if _, err = file.Write(sealed); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return nil, err
	}
	if err = file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return nil, err
	}
	if err = file.Close(); err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	return private, nil
}
