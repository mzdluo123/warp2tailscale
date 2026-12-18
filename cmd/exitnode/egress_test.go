package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tailscale.com/tsnet"
)

func TestEgressConfiguration(t *testing.T) {
	ctx := context.Background()
	example, err := os.ReadFile("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// Permission for ICMP sockets depends on the test host.
	contents := strings.Replace(string(example), "icmp: true", "icmp: false", 1)
	warp := strings.Replace(contents, "mode: direct", "mode: warp", 1)
	direct := strings.Replace(contents, contents[strings.Index(contents, "\n  warp:"):strings.Index(contents, "\ndns:")], "", 1)
	omitted := strings.Replace(direct, direct[strings.Index(direct, "\negress:"):strings.Index(direct, "\ndns:")], "", 1)

	for _, tc := range []struct {
		name string
		yaml string
		mode string
	}{
		{"default direct", omitted, egressDirect},
		{"explicit WARP", warp, egressWarp},
		{"direct without WARP settings", direct, egressDirect},
		{"invalid mode", strings.Replace(direct, "mode: direct", "mode: unknown", 1), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(tc.yaml), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := load(path)
			if err != nil {
				t.Fatal(err)
			}
			if tc.mode == "" {
				if err := cfg.validate(); err == nil {
					t.Fatal("accepted unknown egress mode")
				}
				return
			}
			if err := cfg.validate(); err != nil {
				t.Fatal(err)
			}
			if mode := cfg.egressMode(); mode != tc.mode {
				t.Fatalf("mode = %q, want %q", mode, tc.mode)
			}
			server := new(tsnet.Server)
			if tc.mode == egressWarp {
				cfg.Egress.Warp.ConfigPath = filepath.Join(t.TempDir(), "missing.json")
				t.Setenv("QUIC_GO_HTTP3_DATAGRAM_RING", "false")
				if _, err := configureEgress(ctx, cfg, server, nil); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("WARP startup with missing credentials returned %v", err)
				}
				return
			}
			backend, err := configureEgress(ctx, cfg, server, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer backend.close()
			if !backend.ready() || backend.dialTCP == nil || backend.dialUDP == nil {
				t.Fatal("direct egress is missing its host dialers")
			}
			if server.ExitPacket == nil || server.NormalizeExitPacket == nil {
				t.Fatal("unexpected direct packet hooks for ICMP disabled")
			}
		})
	}
}
