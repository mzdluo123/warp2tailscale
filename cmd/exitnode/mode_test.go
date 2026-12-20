package main

import (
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
			want := mode != "typo" && (mode != "kernel" || cfg.Kernel.Endpoint != "")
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
	if c.Mode != "kernel" || k.Hostname != "w2-kernel" || k.Port != 51820 || k.Idle != time.Hour || k.State != "./state/kernel.json" || k.Endpoint != "192.0.2.1" || k.CC != "bbr" {
		t.Fatalf("unexpected kernel options: %+v", k)
	}
	for _, edit := range []func(*config){
		func(c *config) { c.Proxy.Enabled = true },
		func(c *config) { c.Egress.Mode = "warp" },
		func(c *config) { c.Kernel.CC = "brutal" },
		func(c *config) { c.Kernel.Endpoint = "::1" },
		func(c *config) { c.TCP.IdleTimeout = -time.Second },
	} {
		bad := c
		edit(&bad)
		if bad.validate() == nil {
			t.Errorf("accepted invalid configuration: %+v", bad)
		}
	}
}
