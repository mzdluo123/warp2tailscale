package main

import (
	"os"
	"testing"
	"time"
)

func TestExecutionModes(t *testing.T) {
	for _, path := range []string{"../../config.example.yaml", "../../config.kernel.example.yaml"} {
		cfg, err := load(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{"", "userspace", "kernel", "typo"} {
			c := cfg
			c.Mode = mode
			want := mode != "typo"
			if err := c.validate(); (err == nil) != want {
				t.Errorf("%s mode %q: %v", path, mode, err)
			}
		}
	}
}

func TestKernelConfig(t *testing.T) {
	c, err := load("../../config.kernel.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c.Tailscale.Port = 51820
	k := c.kernelConfig()
	if c.Mode != "kernel" || k.Hostname != "w2-kernel" || k.Port != 51820 || k.Idle != time.Hour || k.State != "./state/kernel.json" || k.Endpoint != "auto" || k.PortRotation != 0 || !k.HolePunch || k.CC != "bbr" {
		t.Fatalf("unexpected kernel options: %+v", k)
	}
	for _, edit := range []func(*config){
		func(c *config) { c.Proxy.Enabled = true; c.Proxy.Listen = "127.0.0.1:1080" },
		func(c *config) { c.Egress.Mode = "warp" },
		func(c *config) { c.Kernel.CC = "brutal"; c.Congestion.Brutal.ClientDownload = 0 },
		func(c *config) { c.Kernel.CC = "reno" },
		func(c *config) { c.Kernel.Endpoint = "::1" },
		func(c *config) { c.Kernel.PortRotation = time.Second },
		func(c *config) { c.Kernel.PortRotation = -time.Hour },
		func(c *config) { c.TCP.IdleTimeout = -time.Second },
	} {
		bad := c
		edit(&bad)
		if bad.validate() == nil {
			t.Errorf("accepted invalid configuration: %+v", bad)
		}
	}
	gain := 1.5
	c.Kernel.CC, c.Congestion.Brutal.ClientDownload, c.Congestion.Brutal.Gain = "brutal", 80, &gain
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	if k := c.kernelConfig(); k.CC != "brutal" || k.BrutalRate != 10_000_000 || k.BrutalGain != 15 {
		t.Fatalf("brutal options: rate=%d gain=%d", k.BrutalRate, k.BrutalGain)
	}
}

func TestKernelServices(t *testing.T) {
	c, err := load("../../config.kernel.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c.Kernel.Endpoint = "2001:db8::1"
	c.Kernel.NAT, c.Kernel.Sockmap = true, true
	c.Proxy.Enabled = true
	c.Policy.UDP = "dns-only"
	c.DNS.Upstreams = []string{"[2606:4700:4700::1111]:53"}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	k := c.kernelConfig()
	if !k.NAT || !k.Sockmap || !k.ICMP || !k.DNSOnly || k.ProxyPort != 1080 || len(k.DNS) != 1 || k.DNS[0].String() != c.DNS.Upstreams[0] {
		t.Fatalf("service options: %+v", k)
	}
	c.Proxy.Listen = ":52525"
	if c.validate() == nil {
		t.Fatal("accepted reserved PeerAPI port")
	}
}

func TestKernelIOUringConflict(t *testing.T) {
	path := t.TempDir() + "/config.yaml"
	if err := os.WriteFile(path, []byte("mode: kernel\ntailscale: {hostname: test}\nkernel: {io_uring: true}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	c.Kernel.Sockmap = true
	if c.validate() == nil {
		t.Fatal("accepted kernel.io_uring and kernel.sockmap together")
	}
}

func TestKernelDiscoveryDefaults(t *testing.T) {
	for _, tc := range []struct {
		yaml     string
		enabled  bool
		interval time.Duration
	}{
		{"{}", true, 0},
		{"{port_rotation: 6h}", true, 6 * time.Hour},
		{"{hole_punch: false, port_rotation: 0s}", false, 0},
	} {
		path := t.TempDir() + "/config.yaml"
		if err := os.WriteFile(path, []byte("mode: kernel\nkernel: "+tc.yaml), 0600); err != nil {
			t.Fatal(err)
		}
		c, err := load(path)
		if err != nil {
			t.Fatal(err)
		}
		k := c.kernelConfig()
		if k.HolePunch != tc.enabled || k.PortRotation != tc.interval || k.Port != 0 {
			t.Fatalf("unexpected discovery configuration %+v", k)
		}
	}
}
