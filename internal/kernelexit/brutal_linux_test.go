//go:build linux && cgo

package kernelexit

import (
	"encoding/hex"
	"testing"

	"tailscale.com/types/key"
)

// The module reads a packed little-endian struct {u64 rate; u32 cwnd_gain;
// u64 group_id}, i.e. Python's struct.pack("<QIQ", ...) from its README.
func TestBrutalParamsLayout(t *testing.T) {
	got := hex.EncodeToString([]byte(brutalParams(10_000_000, 20, 0x0102030405060708)))
	want := "8096980000000000" + "14000000" + "0807060504030201"
	if got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestBrutalGroupPerDevice(t *testing.T) {
	a, b := key.NewNode().Public(), key.NewNode().Public()
	if brutalGroup(a) == 0 || brutalGroup(a) != brutalGroup(a) || brutalGroup(a) == brutalGroup(b) {
		t.Fatal("group ids must be stable, non-zero and differ per device")
	}
}
