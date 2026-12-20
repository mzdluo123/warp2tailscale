//go:build linux && cgo

package kernelexit

import (
	"os"
	"path/filepath"
	"testing"
)

// A run that dies after turning on host forwarding leaves a record; the next
// start restores what it changed, but not values someone else changed since.
func TestNATRecovery(t *testing.T) {
	root := t.TempDir() + "/"
	old := sysctlRoot
	sysctlRoot = root
	t.Cleanup(func() { sysctlRoot = old })
	files := map[string]string{
		"ipv4/ip_forward":                    "0",
		"ipv6/conf/all/forwarding":           "0",
		"ipv6/conf/all/accept_ra":            "1",
		"ipv6/conf/default/accept_ra":        "1",
		"ipv6/conf/eth0/accept_ra":           "1",
		"ipv6/conf/lo/accept_ra":             "0",
		"ipv6/conf/w2a1b2c3d4e5f6/accept_ra": "1",
	}
	for p, v := range files {
		if err := os.MkdirAll(filepath.Dir(root+p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(root+p, []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	record := filepath.Join(t.TempDir(), "kernel.json.nat")
	l := &natLink{name: "w2a1b2c3d4e5f6"}
	var err error
	if l.changes, err = forwardingPlan(true, true, l.name); err != nil {
		t.Fatal(err)
	}
	if err := l.writeRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := l.enableForwarding(); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"ipv4/ip_forward": "1", "ipv6/conf/all/forwarding": "1", "ipv6/conf/all/accept_ra": "1",
		"ipv6/conf/default/accept_ra": "2", "ipv6/conf/eth0/accept_ra": "2", "ipv6/conf/lo/accept_ra": "0",
		"ipv6/conf/w2a1b2c3d4e5f6/accept_ra": "1",
	}
	for p, v := range want {
		if got := readNetSysctl(p); got != v {
			t.Errorf("running: %s=%s want %s", p, got, v)
		}
	}
	// Crash: no close. An administrator changes one value meanwhile.
	if err := writeNetSysctl("ipv6/conf/default/accept_ra", "0"); err != nil {
		t.Fatal(err)
	}
	recoverNAT(record)
	want["ipv4/ip_forward"], want["ipv6/conf/all/forwarding"], want["ipv6/conf/eth0/accept_ra"] = "0", "0", "1"
	want["ipv6/conf/default/accept_ra"] = "0"
	for p, v := range want {
		if got := readNetSysctl(p); got != v {
			t.Errorf("recovered: %s=%s want %s", p, got, v)
		}
	}
	if _, err := os.Stat(record); !os.IsNotExist(err) {
		t.Fatalf("record left behind: %v", err)
	}
	// A record with an unsafe link name is discarded without touching anything.
	if err := os.WriteFile(record, []byte(`{"Link":"w2; flush ruleset","Sysctls":[{"Path":"ipv4/ip_forward","Old":"9","New":"0"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	recoverNAT(record)
	if got := readNetSysctl("ipv4/ip_forward"); got != "0" {
		t.Fatalf("invalid record changed ip_forward to %s", got)
	}
	if _, err := os.Stat(record); !os.IsNotExist(err) {
		t.Fatal("invalid record left behind")
	}
}
