//go:build !windows

package identitykey

import "errors"

func sealKey(key []byte) ([]byte, error) {
	return nil, errors.New("secure device identity key storage is supported on Windows DPAPI only")
}
func openKey(value []byte) ([]byte, error) {
	return nil, errors.New("secure device identity key storage is supported on Windows DPAPI only")
}
