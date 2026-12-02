//go:build windows

package identitykey

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

func sealKey(key []byte) ([]byte, error) {
	if len(key) == 0 {
		return nil, errors.New("empty identity key")
	}
	in := windows.DataBlob{Size: uint32(len(key)), Data: &key[0]}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	sealed := append([]byte(nil), unsafe.Slice(out.Data, int(out.Size))...)
	return append([]byte("LMK1"), sealed...), nil
}

func openKey(value []byte) ([]byte, error) {
	if len(value) < 5 || string(value[:4]) != "LMK1" {
		return nil, errors.New("identity key file is not DPAPI protected")
	}
	data := value[4:]
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, int(out.Size))...), nil
}
