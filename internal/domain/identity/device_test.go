package identity

import (
	"errors"
	"testing"
)

func TestNormalizeDeviceName(t *testing.T) {
	if got, err := NormalizeDeviceName("  Gaming PC  "); err != nil || got != "Gaming PC" {
		t.Fatalf("got %q, %v", got, err)
	}
	for _, name := range []string{"", "  ", string([]byte{0xff}), "console\nname"} {
		if _, err := NormalizeDeviceName(name); !errors.Is(err, ErrInvalidDeviceName) {
			t.Errorf("NormalizeDeviceName(%q) error = %v", name, err)
		}
	}
	long := make([]rune, 65)
	for i := range long {
		long[i] = 'x'
	}
	if _, err := NormalizeDeviceName(string(long)); !errors.Is(err, ErrInvalidDeviceName) {
		t.Fatalf("expected overlong name rejection, got %v", err)
	}
}
