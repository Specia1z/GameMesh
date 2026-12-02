//go:build !windows

package virtualif

func openNative(Config) (Device, error) { return nil, ErrNativeUnavailable }
