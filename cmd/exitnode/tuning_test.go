package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"

	"warp2tailscale/internal/proxy"
)

func TestUDPGSOConfig(t *testing.T) {
	for _, tc := range []struct {
		setting string
		value   bool
	}{{"", false}, {"  udp_gso: false\n", false}, {"  udp_gso: true\n", true}} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte("runtime:\n  max_procs: 1\n"+tc.setting), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := load(path)
		if err != nil {
			t.Fatal(err)
		}
		gso := cfg.Runtime.UDPGSO
		if (gso == nil) != (tc.setting == "") || (gso != nil && *gso != tc.value) {
			t.Fatalf("unexpected UDP GSO setting for %q", tc.setting)
		}
	}
}

func TestTuningConfiguration(t *testing.T) {
	cfg, err := load("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, cc := range []string{"bbr", "cubic", "reno"} {
		cfg.Congestion.Type = cc
		cfg.TCP.Send = 4194304
		cfg.TCP.Receive = 2097152
		if err := cfg.validate(); err != nil {
			t.Fatal(cc, err)
		}
	}
	cfg.TCP.Send = 4095
	if err := cfg.validate(); err == nil {
		t.Fatal("accepted undersized send buffer")
	}
	cfg.TCP.Send = 0
	cfg.TCP.Receive = 1 + (64 << 20)
	if err := cfg.validate(); err == nil {
		t.Fatal("accepted oversized receive buffer")
	}
	cfg.TCP.Receive = 0
	cfg.Congestion.Type = "unknown"
	if err := cfg.validate(); err == nil {
		t.Fatal("accepted unsupported CC")
	}
}

func TestRoutingAndPacingConfiguration(t *testing.T) {
	example, err := load("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if example.Policy.UDP != "all" || !example.Policy.ICMP {
		t.Fatal("example must enable public UDP and ICMP")
	}
	for _, tc := range []struct {
		name  string
		set   func(*config)
		valid bool
	}{
		{"default BBR profile", func(c *config) { c.Congestion.BBR.Profile = "" }, true},
		{"conservative BBR profile", func(c *config) { c.Congestion.BBR.Profile = "Conservative" }, true},
		{"aggressive BBR profile", func(c *config) { c.Congestion.BBR.Profile = "aggressive" }, true},
		{"unknown BBR profile", func(c *config) { c.Congestion.BBR.Profile = "fast" }, false},
		{"legacy DNS only", func(c *config) { c.Policy.UDP = "dns-only"; c.Policy.ICMP = false }, true},
		{"unknown UDP policy", func(c *config) { c.Policy.UDP = "other" }, false},
		{"automatic runtime and queue", func(c *config) { c.Runtime.MaxProcs = 0; c.Egress.Mode = "warp"; c.Egress.Warp.PacketQueue = 0 }, true},
		{"client send buffer", func(c *config) { c.TCP.ClientSend = 196608 }, true},
		{"undersized client send buffer", func(c *config) { c.TCP.ClientSend = 4095 }, false},
		{"negative procs", func(c *config) { c.Runtime.MaxProcs = -1 }, false},
		{"WARP without credentials path", func(c *config) { c.Egress.Mode = "warp"; c.Egress.Warp.ConfigPath = "" }, false},
		{"oversized WARP queue", func(c *config) { c.Egress.Mode = "warp"; c.Egress.Warp.PacketQueue = 257 }, false},
		{"WARP receive queue", func(c *config) { c.Egress.Mode = "warp"; c.Egress.Warp.ReceiveQueue = 4096 }, true},
		{"short WARP receive queue", func(c *config) { c.Egress.Mode = "warp"; c.Egress.Warp.ReceiveQueue = 31 }, false},
		{"oversized WARP receive queue", func(c *config) { c.Egress.Mode = "warp"; c.Egress.Warp.ReceiveQueue = 65537 }, false},
		{"oversized pacing burst", func(c *config) { c.Congestion.BBR.PacingBurst = 33 }, false},
		{"oversized burst window", func(c *config) { c.Congestion.BBR.BurstWindow = 11 * time.Millisecond }, false},
		{"pacing rate", func(c *config) { c.Congestion.BBR.MaxPacing = 200 }, true},
		{"undersized pacing rate", func(c *config) { c.Congestion.BBR.MaxPacing = 0.4 }, false},
		{"negative pacing rate", func(c *config) { c.Congestion.BBR.MaxPacing = -1 }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := example
			tc.set(&c)
			if err := c.validate(); (err == nil) != tc.valid {
				t.Fatalf("validation error %v, want valid=%v", err, tc.valid)
			}
		})
	}
}

func TestHTTP3ReceiveRingConfig(t *testing.T) {
	for _, tc := range []struct {
		data string
		want bool
	}{{"egress:\n  warp: {}\n", false}, {"egress:\n  warp:\n    http3_receive_ring: false\n", false}, {"egress:\n  warp:\n    http3_receive_ring: true\n", true}} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(tc.data), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := load(path)
		if err != nil || cfg.Egress.Warp.HTTP3ReceiveRing != tc.want {
			t.Fatalf("load(%q): ring=%t, err=%v", tc.data, cfg.Egress.Warp.HTTP3ReceiveRing, err)
		}
	}
}

func TestBrutalConfig(t *testing.T) {
	cfg, err := load("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Congestion.Type = "brutal"
	cfg.Congestion.BBR.Profile = ""
	cfg.Congestion.Brutal.ServerUpload = 0
	cfg.Congestion.Brutal.ClientDownload = 0
	for _, tc := range []struct {
		target, gain float64
		valid        bool
	}{
		{0, 2, false}, {0.5, 0.5, true}, {500, 2, true}, {1000000, 8, true}, {1000001, 2, false}, {500, 1.55, false}, {500, 0, false},
	} {
		cfg.Congestion.Brutal.Target = tc.target
		cfg.Congestion.Brutal.Gain = &tc.gain
		if err := cfg.validate(); (err == nil) != tc.valid {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

func TestProxyConfiguration(t *testing.T) {
	example, err := load("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if example.Proxy.Enabled || example.Proxy.Listen != ":1080" || example.Proxy.CopyMode != "none" {
		t.Fatal(example.Proxy)
	}
	for _, tc := range []struct {
		mode proxy.CopyMode
		ok   bool
	}{{"", true}, {"none", true}, {"repair", true}, {"redundant", true}, {"speed-repair", false}, {"unknown", false}} {
		cfg := example
		cfg.Proxy.Enabled = true
		cfg.Proxy.CopyMode = tc.mode
		if err := cfg.validate(); (err == nil) != tc.ok {
			t.Errorf("copy mode %q: %v", tc.mode, err)
		}
	}
	for _, tc := range []struct {
		listen string
		limit  float64
		idle   time.Duration
		ok     bool
	}{
		{":1080", 0, 0, true}, {"[::]:65535", 0.5, time.Minute, true}, {"100.64.0.1:1", 1e6, 0, true},
		{"", 1, 0, false}, {":0", 0, 0, false}, {":65536", 0, 0, false}, {":http", 0, 0, false}, {"invalid:12", 0, 0, false},
		{":1080", -1, 0, false}, {":1080", 0.49, 0, false}, {":1080", 1e6 + 1, 0, false}, {":1080", 0, -1, false},
	} {
		cfg := example
		cfg.Proxy.Enabled = true
		cfg.Proxy.Listen = tc.listen
		cfg.Proxy.Congestion = "" // keep the default Brutal rate out of the ceiling checks
		cfg.Proxy.MaxMbps = tc.limit
		cfg.Proxy.UDPIdleTimeout = tc.idle
		if err := cfg.validate(); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	for _, tc := range []struct {
		cc                   string
		mbps, download, want float64
		ok                   bool
	}{
		{"", 0, 0, 0, true}, {"cubic", 0, 0, 0, true}, {"reno", 0, 0, 0, true},
		{"bbr", 50, 0, 0, false}, {"vegas", 0, 0, 0, false},
		{"brutal", 50, 80, 50, true}, {"brutal", 0, 80, 80, true},
		{"brutal", 0, 0, 0, false}, {"brutal", 1001, 0, 0, false}, {"brutal", 0.4, 0, 0, false},
	} {
		cfg := example
		cfg.Proxy.Enabled = true
		cfg.Proxy.Congestion = tc.cc
		cfg.Proxy.BrutalMbps = tc.mbps
		cfg.Congestion.Brutal.ClientDownload = tc.download
		if err := cfg.validate(); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc, err)
		}
		if tc.ok && tc.cc == "brutal" && cfg.proxyBrutalMbps() != tc.want {
			t.Errorf("%+v: rate %g", tc, cfg.proxyBrutalMbps())
		}
	}
}

func TestBrutalLineRates(t *testing.T) {
	cfg, err := load("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Congestion.Type = "brutal"
	b := &cfg.Congestion.Brutal
	b.ServerUpload = 1000
	b.ClientDownload = 80
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	if target := cfg.brutalTarget(); target != 80 {
		t.Fatal("download target", target)
	}
	b.Target = 50
	if target := cfg.brutalTarget(); target != 50 {
		t.Fatal(target)
	}
	b.Target, b.ClientDownload = 0, 0
	if target := cfg.brutalTarget(); target != 1000 {
		t.Fatal("upload target", target)
	}
	// Proxy ceilings are not line rates.
	b.ServerUpload = 0
	cfg.Proxy.Enabled = true
	cfg.Proxy.MaxMbps = 80
	if cfg.validate() == nil {
		t.Fatal("proxy ceiling used as Brutal target")
	}
	for _, rate := range []float64{-1, 0.49, 1000001} {
		b.ClientDownload = rate
		if cfg.validate() == nil {
			t.Fatalf("accepted download %v", rate)
		}
		b.ClientDownload = 80
		b.ServerUpload = rate
		if cfg.validate() == nil {
			t.Fatalf("accepted upload %v", rate)
		}
		b.ServerUpload = 1000
	}
}

func TestBrutalLineYAML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	const data = `congestion:
  type: bbr
  brutal:
    server_upload_mbps: 1000
    client_download_mbps: 80
proxy:
  enabled: true
`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := load(path)
	if err != nil {
		t.Fatal(err)
	}
	if b := cfg.Congestion.Brutal; b.ServerUpload != 1000 || b.ClientDownload != 80 {
		t.Fatal(b)
	}
}

func TestWarpReceiveQueueDefault(t *testing.T) {
	cfg, err := load("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if q := cfg.warpReceiveQueue(); q != defaultWarpReceiveQueue {
		t.Fatalf("example config receive queue = %d", q)
	}
	cfg.Egress.Warp.ReceiveQueue = 64
	if q := cfg.warpReceiveQueue(); q != 64 {
		t.Fatalf("explicit receive queue = %d", q)
	}
}

func TestTCPRACKDefault(t *testing.T) {
	cfg, err := load("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.TCP.RACKLossDetection {
		t.Fatal("expected rack_loss_detection enabled in example config")
	}
	dir := t.TempDir()
	omitted := filepath.Join(dir, "omitted.yaml")
	if err := os.WriteFile(omitted, []byte("congestion:\n  type: bbr\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = load(omitted)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.TCP.RACKLossDetection {
		t.Fatal("expected rack_loss_detection to default to true when omitted")
	}
	disabled := filepath.Join(dir, "disabled.yaml")
	if err := os.WriteFile(disabled, []byte("tcp:\n  rack_loss_detection: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = load(disabled)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TCP.RACKLossDetection {
		t.Fatal("expected explicit rack_loss_detection: false to disable RACK")
	}
}

func TestTailCopyConfig(t *testing.T) {
	example, err := load("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if c := example.tailCopies(); c.Packets != 0 {
		t.Fatalf("example config enables tail copies: %+v", c)
	}
	const base = `tailscale: {hostname: a, state_dir: b}
policy: {udp: all}
congestion: {type: bbr}
`
	want := tcp.TailCopySettings{Packets: 10, Delay: 15 * time.Millisecond, SharePercent: 5, MaxCopies: 1, MaxRate: 1_250_000}
	observe := want
	observe.ObserveOnly = true
	for _, tc := range []struct {
		yaml string
		want tcp.TailCopySettings
		ok   bool
	}{
		{"", tcp.TailCopySettings{}, true},
		{"tcp: {tail_copies: {delay: 20ms}}", tcp.TailCopySettings{}, true},
		{"tcp: {tail_copies: {enabled: true}}", want, true},
		{"tcp: {tail_copies: {enabled: true, delay: 20ms, max_packets: 4, share_percent: 0, max_copies: 2, max_mbps_per_peer: 0}}", tcp.TailCopySettings{Packets: 4, Delay: 20 * time.Millisecond, MaxCopies: 2}, true},
		{"tcp: {tail_copies: {enabled: true, observe_only: true}}", observe, true},
		{"tcp: {tail_copies: {enabled: true, max_mbps_per_peer: -1}}", want, false},
		{"tcp: {tail_copies: {enabled: true, max_mbps_per_peer: 1000001}}", want, false},
		{"tcp: {tail_copies: {enabled: true, delay: 0s}}", want, false},
		{"tcp: {tail_copies: {enabled: true, delay: 101ms}}", want, false},
		{"tcp: {tail_copies: {enabled: true, max_packets: 0}}", want, false},
		{"tcp: {tail_copies: {enabled: true, max_packets: 257}}", want, false},
		{"tcp: {tail_copies: {enabled: true, share_percent: 101}}", want, false},
		{"tcp: {tail_copies: {enabled: true, max_copies: 0}}", want, false},
		{"tcp: {tail_copies: {enabled: true, max_copies: 4}}", want, false},
		{"mode: kernel\ntcp: {tail_copies: {enabled: true}}", want, false},
	} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(base+tc.yaml+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := load(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.validate(); (err == nil) != tc.ok {
			t.Errorf("%q: %v", tc.yaml, err)
		} else if tc.ok && cfg.tailCopies() != tc.want {
			t.Errorf("%q: %+v", tc.yaml, cfg.tailCopies())
		} else if err != nil && !strings.Contains(err.Error(), "tail_copies") {
			t.Errorf("%q: unrelated error %v", tc.yaml, err)
		}
	}
}
