//go:build linux && cgo

package kernelexit

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const testNATLink = "w2a1b2c3d4e5f6"

// Keep recovery tests independent of host forwarding and nftables, even
// when the test binary is run with network administration privileges.
func natTestState(t *testing.T) string {
	t.Helper()
	if _, err := net.InterfaceByName(testNATLink); err == nil {
		t.Skip("test NAT link already exists")
	}
	root := t.TempDir() + "/"
	old := sysctlRoot
	sysctlRoot = root
	t.Cleanup(func() { sysctlRoot = old })
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	const nft = `#!/bin/sh
read -r add && read -r del &&
[ "$add" = "add table inet w2a1b2c3d4e5f6" ] &&
[ "$del" = "delete table inet w2a1b2c3d4e5f6" ] &&
[ -z "$FAIL_NFT" ]
`
	t.Setenv("FAIL_NFT", "")
	if err := os.WriteFile(filepath.Join(bin, "nft"), []byte(nft), 0700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(t.TempDir(), "kernel.json")
}

func testSysctl(t *testing.T, path string) string {
	t.Helper()
	got, err := readNetSysctl(path)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// A run that dies after turning on host forwarding leaves a record; the next
// start restores what it changed, but not values someone else changed since.
func TestNATRecovery(t *testing.T) {
	record := natRecordPath(natTestState(t))
	root := sysctlRoot
	files := map[string]string{
		reservedPorts:                        "",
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
	l := &natLink{name: testNATLink, six: true}
	if _, _, err := l.planForwarding(); err != nil {
		t.Fatal(err)
	}
	ports, err := reservePorts(40000, 49999)
	if err != nil {
		t.Fatal(err)
	}
	l.changes = append(l.changes, ports)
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
		if got := testSysctl(t, p); got != v {
			t.Errorf("running: %s=%s want %s", p, got, v)
		}
	}
	// Crash: no close. An administrator changes one value meanwhile.
	if err := writeNetSysctl("ipv6/conf/default/accept_ra", "0"); err != nil {
		t.Fatal(err)
	}
	if err := recoverNAT(record); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(root + reservedPorts); err != nil || string(b) != "\n" {
		t.Fatalf("empty reserved ports not restored: %q, %v", b, err)
	}
	want["ipv4/ip_forward"], want["ipv6/conf/all/forwarding"], want["ipv6/conf/eth0/accept_ra"] = "0", "0", "1"
	want["ipv6/conf/default/accept_ra"] = "0"
	for p, v := range want {
		if got := testSysctl(t, p); got != v {
			t.Errorf("recovered: %s=%s want %s", p, got, v)
		}
	}
	if _, err := os.Stat(record); !os.IsNotExist(err) {
		t.Fatalf("record left behind: %v", err)
	}
	// Invalid records must not be executed or replaced by a new run.
	for _, data := range []string{
		`{"Link":"w2; flush ruleset","Sysctls":[{"Path":"ipv4/ip_forward","Old":"9","New":"0"}]}`,
		`{"Link":"w2a1b2c3d4e5f6","Sysctls":[{"Path":"ipv6/conf/../accept_ra"}]}`,
		`{"Link":`,
	} {
		if err := os.WriteFile(record, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if err := recoverNAT(record); err == nil {
			t.Fatal("invalid record accepted")
		}
		if got := testSysctl(t, forward4); got != "0" {
			t.Fatalf("invalid record changed ip_forward to %s", got)
		}
		if b, err := os.ReadFile(record); err != nil || string(b) != data {
			t.Fatalf("invalid record lost: %q, %v", b, err)
		}
	}
}

func TestNATRetry(t *testing.T) {
	record := natRecordPath(natTestState(t))
	l := &natLink{name: testNATLink}
	if _, _, err := l.planForwarding(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing forwarding sysctl: %v", err)
	}
	if _, err := reservePorts(40000, 49999); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing port sysctl: %v", err)
	}
	if err := os.Mkdir(sysctlRoot+"ipv4", 0700); err != nil {
		t.Fatal(err)
	}
	put := func(path, value string) {
		t.Helper()
		if err := os.WriteFile(sysctlRoot+path, []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put(forward4, "1")
	l.changes = []sysctlChange{
		{forward4, "0", "1"},
		{reservedPorts, "50000,65535", "50000,65535,40000-49999"},
	}
	if err := l.writeRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := recoverNAT(record); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing sysctl during recovery: %v", err)
	}
	if got := testSysctl(t, forward4); got != "0" {
		t.Fatalf("other sysctl not restored: %s", got)
	}
	// The administrator turns forwarding on after its successful restore.
	put(forward4, "1")
	put(reservedPorts, "40000-50000,65535")
	t.Setenv("FAIL_NFT", "1")
	if err := recoverNAT(record); err == nil {
		t.Fatal("nft failure not reported")
	}
	if got := testSysctl(t, reservedPorts); got != "50000,65535" {
		t.Fatalf("normalized ports not recovered: %s", got)
	}
	if _, err := os.Stat(record); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAIL_NFT", "")
	if err := recoverNAT(record); err != nil {
		t.Fatal(err)
	}
	if got := testSysctl(t, forward4); got != "1" {
		t.Fatal("retry overwrote administrator change")
	}
	if _, err := os.Stat(record); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected record after retry: %v", err)
	}
}

func TestNATRecoveryBeforeLogin(t *testing.T) {
	state := natTestState(t)
	record := natRecordPath(state)
	l := &natLink{name: testNATLink}
	if err := l.writeRecord(record); err != nil {
		t.Fatal(err)
	}
	// An unreadable identity for the control client must not delay cleanup.
	if err := os.WriteFile(state, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	lock, err := lockState(state)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{State: state}
	if err := run(t.Context(), cfg); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatalf("second instance: %v", err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAIL_NFT", "1")
	if err := run(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "recover NAT") {
		t.Fatalf("failed recovery did not block startup: %v", err)
	}
	t.Setenv("FAIL_NFT", "")
	if err := run(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "invalid identity") {
		t.Fatalf("expected identity error after recovery: %v", err)
	}
	if _, err := os.Stat(record); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("record not cleaned before login: %v", err)
	}
}
