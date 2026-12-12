package bridge

import (
	"net/netip"
	"testing"
)

type recordingDevice struct {
	single  [][]byte
	batches [][][]byte
}

func (r *recordingDevice) ReadPacket([]byte) (int, error) { select {} }
func (r *recordingDevice) WritePacket(p []byte) error {
	r.single = append(r.single, p)
	return nil
}
func (r *recordingDevice) WritePackets(p [][]byte) error {
	r.batches = append(r.batches, append([][]byte(nil), p...))
	return nil
}

func ipv4To(dst netip.Addr) []byte {
	p := make([]byte, 20)
	p[0] = 0x45
	p[9] = 6
	a := dst.As4()
	copy(p[16:], a[:])
	return p
}

// A batch keeps WritePacket's rule that only packets addressed to the WARP
// interface enter the stack, and reaches the device as one batch.
func TestRoutedDeviceWritePacketsFiltersBatch(t *testing.T) {
	local := netip.MustParseAddr("172.16.0.2")
	rec := &recordingDevice{}
	d := &routedDevice{TunnelDevice: rec, local: [2]netip.Addr{local, netip.MustParseAddr("fd00::2")}}
	a, other, b := ipv4To(local), ipv4To(netip.MustParseAddr("192.0.2.9")), ipv4To(local)
	if err := d.WritePackets([][]byte{a, other, b, {0x45}}); err != nil {
		t.Fatal(err)
	}
	if len(rec.batches) != 1 || len(rec.batches[0]) != 2 || &rec.batches[0][0][0] != &a[0] || &rec.batches[0][1][0] != &b[0] || len(rec.single) != 0 {
		t.Fatalf("batches=%d single=%d", len(rec.batches), len(rec.single))
	}
	// A lone survivor takes the single-packet path.
	if err := d.WritePackets([][]byte{other, a}); err != nil {
		t.Fatal(err)
	}
	if len(rec.batches) != 1 || len(rec.single) != 1 {
		t.Fatalf("batches=%d single=%d", len(rec.batches), len(rec.single))
	}
}
