package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"tailscale.com/ipn"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tsnet"

	"warp2tailscale/internal/exit"
	"warp2tailscale/internal/kernelexit"
	"warp2tailscale/internal/policy"
	"warp2tailscale/internal/proxy"
)

const (
	egressWarp   = "warp"
	egressDirect = "direct"
)

type config struct {
	Mode   string
	Kernel struct {
		PortRotation    time.Duration `yaml:"port_rotation"`
		HolePunch       bool          `yaml:"hole_punch"`
		IOUring         bool          `yaml:"io_uring"`
		NAT             bool
		FullCone        bool          `yaml:"fullcone"`
		FullConePorts   string        `yaml:"fullcone_ports"`
		FullConeTimeout time.Duration `yaml:"fullcone_timeout"`
		Endpoint        string
		CC              string
		StateFile       string `yaml:"state_file"`
		Control         string
	}
	Tailscale struct {
		Hostname string
		Port     uint16
		StateDir string `yaml:"state_dir"`
	}
	Egress struct {
		Mode string
		Warp struct {
			ConfigPath       string `yaml:"config_path"`
			PacketQueue      int    `yaml:"packet_queue_packets"`
			ReceiveQueue     int    `yaml:"receive_queue_datagrams"`
			HTTP3ReceiveRing bool   `yaml:"http3_receive_ring"`
		}
	}
	DNS struct {
		Upstreams    []string
		CacheEntries int `yaml:"cache_entries"`
	}
	// Congestion applies to client-facing TCP of Exit Node flows.
	Congestion struct {
		Type string
		BBR  struct {
			Profile     string
			InitialCwnd int           `yaml:"initial_cwnd_packets"`
			PacingBurst int           `yaml:"pacing_burst_packets"`
			BurstWindow time.Duration `yaml:"pacing_burst_window"`
			MaxPacing   float64       `yaml:"max_pacing_mbps"`
		}
		Brutal struct {
			ServerUpload   float64  `yaml:"server_upload_mbps"`
			ClientDownload float64  `yaml:"client_download_mbps"`
			Target         float64  `yaml:"target_mbps_per_peer"`
			Gain           *float64 `yaml:"cwnd_gain"`
		}
	}
	TCP struct {
		RACKLossDetection bool          `yaml:"rack_loss_detection"`
		Send              int           `yaml:"send_buffer_bytes"`
		Receive           int           `yaml:"receive_buffer_bytes"`
		ClientSend        int           `yaml:"client_send_buffer_bytes"`
		IdleTimeout       time.Duration `yaml:"idle_timeout"`
		ShutdownGrace     time.Duration `yaml:"shutdown_grace_period"`
		TailCopies        struct {
			Enabled      bool
			Delay        time.Duration
			MaxPackets   int  `yaml:"max_packets"`
			SharePercent int  `yaml:"share_percent"`
			MaxCopies    int  `yaml:"max_copies"`
			MaxMbps      int  `yaml:"max_mbps_per_peer"`
			ObserveOnly  bool `yaml:"observe_only"`
		} `yaml:"tail_copies"`
	}
	Policy struct {
		UDP          string
		BlockQUIC443 bool `yaml:"block_quic_443"`
		ICMP         bool
	}
	Proxy struct {
		Enabled        bool
		Listen         string
		Congestion     string
		BrutalMbps     float64        `yaml:"brutal_mbps"`
		CopyMode       proxy.CopyMode `yaml:"brutal_copy_mode"`
		MaxMbps        float64        `yaml:"max_brutal_mbps"`
		PeerMbps       float64        `yaml:"max_brutal_mbps_per_peer"`
		PeerGroups     int            `yaml:"max_brutal_groups_per_peer"`
		UDPIdleTimeout time.Duration  `yaml:"udp_idle_timeout"`
	}
	Logging struct {
		QuietFlows bool `yaml:"quiet_flows"`
	}
	Runtime struct {
		MaxProcs int   `yaml:"max_procs"`
		UDPGSO   *bool `yaml:"udp_gso"`
	}
}

func load(path string) (config, error) {
	var cfg config
	cfg.Kernel.PortRotation = kernelexit.DefaultPortRotation
	cfg.Kernel.HolePunch = true
	cfg.TCP.RACKLossDetection = true
	tail := tcp.DefaultTailCopies()
	cfg.TCP.TailCopies.Delay = tail.Delay
	cfg.TCP.TailCopies.MaxPackets = tail.Packets
	cfg.TCP.TailCopies.SharePercent = tail.SharePercent
	cfg.TCP.TailCopies.MaxCopies = tail.MaxCopies
	cfg.TCP.TailCopies.MaxMbps = int(tail.MaxRate / 125_000)
	cfg.Policy.BlockQUIC443 = true
	cfg.Proxy.Listen = ":1080"
	f, e := os.Open(path)
	if e != nil {
		return cfg, e
	}
	defer f.Close()
	d := yaml.NewDecoder(f)
	d.KnownFields(true)
	if e = d.Decode(&cfg); e != nil {
		return cfg, fmt.Errorf("%s: %w (the layout changed in v0.2.0; see config.example.yaml)", path, e)
	}
	if e = d.Decode(new(any)); e != io.EOF {
		return cfg, errors.New("expected one YAML document")
	}
	return cfg, nil
}
func (cfg config) egressMode() string {
	if cfg.Egress.Mode == "" {
		return egressDirect
	}
	return cfg.Egress.Mode
}

// dnsUpstreams parses dns.upstreams; an empty list selects the defaults.
func (cfg config) dnsUpstreams() ([]netip.AddrPort, error) {
	var out []netip.AddrPort
	for _, u := range cfg.DNS.Upstreams {
		ap, err := netip.ParseAddrPort(u)
		if err != nil || !policy.Allowed(ap) {
			return nil, fmt.Errorf("dns.upstreams: %q must be a public IP:port", u)
		}
		out = append(out, ap)
	}
	return out, nil
}

// defaultWarpReceiveQueue is the WARP datagram receive depth when
// warp.receive_queue_datagrams is 0. Bursts from the MASQUE peer that arrive
// while the reader is not scheduled wait here; a shallow queue dropped up to
// 40% of inbound data in the 2-core benchmark in docs/single-core.md.
const defaultWarpReceiveQueue = 1024

func (cfg config) warpReceiveQueue() int {
	return cmp.Or(cfg.Egress.Warp.ReceiveQueue, defaultWarpReceiveQueue)
}

// brutalTarget is the per-device payload rate of Exit Node Brutal flows.
func (cfg config) brutalTarget() float64 {
	b := cfg.Congestion.Brutal
	return cmp.Or(b.Target, b.ClientDownload, b.ServerUpload)
}

// proxyBrutalMbps is the rate for proxy requests without speed credentials
// when proxy.congestion is brutal. The server upload and the max_brutal_mbps
// ceilings are line limits, never a default target.
func (cfg config) proxyBrutalMbps() float64 {
	b := cfg.Congestion.Brutal
	return cmp.Or(cfg.Proxy.BrutalMbps, b.Target, b.ClientDownload)
}

// tailCopies returns zero settings, which send no copies, unless enabled.
func (cfg config) tailCopies() tcp.TailCopySettings {
	c := cfg.TCP.TailCopies
	if !c.Enabled {
		return tcp.TailCopySettings{}
	}
	return tcp.TailCopySettings{
		Packets: c.MaxPackets, Delay: c.Delay, SharePercent: c.SharePercent, MaxCopies: c.MaxCopies,
		MaxRate: int64(c.MaxMbps) * 125_000, ObserveOnly: c.ObserveOnly,
	}
}

func (cfg config) kernelConfig() kernelexit.Config {
	dns, _ := cfg.dnsUpstreams()
	var port uint64
	if cfg.Proxy.Enabled {
		_, str, _ := net.SplitHostPort(cfg.Proxy.Listen)
		port, _ = strconv.ParseUint(str, 10, 16)
	}
	// kernel.cc brutal: per-device rate and gain for the tcp-brutal module.
	b := cfg.Congestion.Brutal
	gain := uint32(20)
	if b.Gain != nil {
		gain = uint32(math.Round(*b.Gain * 10))
	}
	// An invalid range leaves zeros for Validate to reject.
	var ports [2]uint16
	lo, hi, found := strings.Cut(cmp.Or(cfg.Kernel.FullConePorts, "40000-49999"), "-")
	if a, e1 := strconv.ParseUint(lo, 10, 16); e1 == nil && found {
		if z, e2 := strconv.ParseUint(hi, 10, 16); e2 == nil {
			ports = [2]uint16{uint16(a), uint16(z)}
		}
	}
	return kernelexit.Config{
		BrutalRate: uint64(math.Round(cmp.Or(b.Target, b.ClientDownload) * 125000)), BrutalGain: gain,
		PortRotation: cfg.Kernel.PortRotation, HolePunch: cfg.Kernel.HolePunch,
		IOUring: cfg.Kernel.IOUring, NAT: cfg.Kernel.NAT,
		FullCone: cfg.Kernel.FullCone, FullConePorts: ports, FullConeTimeout: cmp.Or(cfg.Kernel.FullConeTimeout, 5*time.Minute),
		DNS: dns, CacheEntries: cfg.DNS.CacheEntries,
		DNSOnly: cfg.Policy.UDP == "dns-only", BlockQUIC: cfg.Policy.BlockQUIC443, ICMP: cfg.Policy.ICMP,
		ProxyPort: uint16(port), ProxyIdle: cfg.Proxy.UDPIdleTimeout, Quiet: cfg.Logging.QuietFlows,
		Endpoint: cfg.Kernel.Endpoint, CC: cmp.Or(cfg.Kernel.CC, "bbr"),
		State:    cmp.Or(cfg.Kernel.StateFile, "./state/kernel.json"),
		Control:  cmp.Or(cfg.Kernel.Control, kernelexit.DefaultControl),
		Hostname: cfg.Tailscale.Hostname, Port: cfg.Tailscale.Port,
		Idle: cmp.Or(cfg.TCP.IdleTimeout, exit.DefaultTCPIdleTimeout),
	}
}

func (cfg config) validate() error {
	switch cfg.Mode {
	case "", "userspace":
	case "kernel":
		if cfg.egressMode() != egressDirect {
			return errors.New("kernel mode requires direct egress")
		}
		if cfg.Runtime.MaxProcs < 0 {
			return errors.New("runtime.max_procs must be non-negative")
		}
		if _, err := cfg.dnsUpstreams(); err != nil {
			return err
		}
		if cfg.DNS.CacheEntries < -1 || cfg.DNS.CacheEntries > 1<<20 {
			return errors.New("invalid dns.cache_entries")
		}
		if cfg.Policy.UDP != "" && cfg.Policy.UDP != "all" && cfg.Policy.UDP != "dns-only" {
			return errors.New("policy.udp must be all or dns-only")
		}
		if cfg.Proxy.Enabled {
			host, port, err := net.SplitHostPort(cfg.Proxy.Listen)
			num, e := strconv.ParseUint(port, 10, 16)
			if err != nil || host != "" || e != nil || num == 0 {
				return errors.New("kernel proxy.listen must be :port")
			}
			if cfg.Proxy.CopyMode != "" && cfg.Proxy.CopyMode != proxy.CopyNone {
				return errors.New("kernel mode does not support proxy data copies")
			}
		}
		if cfg.TCP.TailCopies.Enabled {
			return errors.New("kernel mode does not support tcp.tail_copies")
		}
		return cfg.kernelConfig().Validate()
	default:
		return fmt.Errorf("mode must be userspace or kernel, got %q", cfg.Mode)
	}
	switch cfg.egressMode() {
	case egressWarp:
		w := cfg.Egress.Warp
		if w.ConfigPath == "" {
			return errors.New("egress.warp.config_path is required in WARP mode")
		}
		if w.PacketQueue < 0 || w.PacketQueue > 256 {
			return errors.New("egress.warp.packet_queue_packets must be 0..256")
		}
		if q := w.ReceiveQueue; q != 0 && (q < 32 || q > 65536) {
			return errors.New("egress.warp.receive_queue_datagrams must be 0 or 32..65536")
		}
	case egressDirect:
	default:
		return fmt.Errorf("unsupported egress.mode %q (expected warp or direct)", cfg.Egress.Mode)
	}

	if _, err := cfg.dnsUpstreams(); err != nil {
		return err
	}
	if cfg.DNS.CacheEntries < -1 || cfg.DNS.CacheEntries > 1<<20 {
		return errors.New("dns.cache_entries must be -1 (off), 0 (default) or up to 1048576")
	}
	if cfg.Proxy.Enabled {
		host, port, err := net.SplitHostPort(cfg.Proxy.Listen)
		n, perr := strconv.ParseUint(port, 10, 16)
		if err != nil || perr != nil || n == 0 {
			return errors.New("proxy.listen requires a valid TCP port")
		}
		if host != "" {
			ip, err := netip.ParseAddr(host)
			if err != nil || !(ip.IsUnspecified() || tsaddr.IsTailscaleIP(ip)) {
				return errors.New("proxy.listen requires a Tailnet IP or wildcard")
			}
		}
	}
	if m := cfg.Proxy.MaxMbps; m != 0 && !(m >= 0.5 && m <= 1e6) {
		return errors.New("proxy.max_brutal_mbps must be 0 or 0.5..1000000")
	}
	if m := cfg.Proxy.PeerMbps; m != 0 && !(m >= 0.5 && m <= 1e6) {
		return errors.New("proxy.max_brutal_mbps_per_peer must be 0 or 0.5..1000000")
	}
	if g := cfg.Proxy.PeerGroups; g < 0 || g > 64 {
		return errors.New("proxy.max_brutal_groups_per_peer must be 0..64")
	}
	switch cfg.Proxy.CopyMode {
	case "", proxy.CopyNone, proxy.CopyRepair, proxy.CopyRedundant:
	default:
		return errors.New("proxy.brutal_copy_mode must be none, repair or redundant")
	}
	if cfg.Proxy.UDPIdleTimeout < 0 {
		return errors.New("proxy.udp_idle_timeout must be nonnegative")
	}
	switch cfg.Proxy.Congestion {
	case "", "bbr", "cubic", "reno":
		if cfg.Proxy.BrutalMbps != 0 {
			return errors.New("proxy.brutal_mbps requires proxy.congestion: brutal")
		}
	case "brutal":
		if !cfg.Proxy.Enabled {
			break
		}
		rate := cfg.proxyBrutalMbps()
		limit := cmp.Or(cfg.Proxy.PeerMbps, cfg.Proxy.MaxMbps, 1e6)
		if m := cfg.Proxy.MaxMbps; m != 0 {
			limit = min(limit, m)
		}
		if !(rate >= .5 && rate <= limit) {
			return fmt.Errorf("proxy.congestion: brutal needs proxy.brutal_mbps (or congestion.brutal.target_mbps_per_peer / client_download_mbps) in 0.5..%g", limit)
		}
	default:
		return fmt.Errorf("unsupported proxy.congestion %q (expected bbr, cubic, reno or brutal)", cfg.Proxy.Congestion)
	}
	if cfg.TCP.IdleTimeout < 0 {
		return errors.New("tcp.idle_timeout must be nonnegative")
	}
	if cfg.TCP.ShutdownGrace < 0 {
		return errors.New("tcp.shutdown_grace_period must be nonnegative")
	}
	if cfg.TCP.TailCopies.Enabled {
		if cfg.TCP.TailCopies.MaxPackets == 0 {
			return errors.New("tcp.tail_copies.max_packets must be 1..256; use enabled: false to turn copies off")
		}
		if cfg.TCP.TailCopies.MaxCopies == 0 {
			return errors.New("tcp.tail_copies.max_copies must be 1..3; use enabled: false to turn copies off")
		}
		if m := cfg.TCP.TailCopies.MaxMbps; m < 0 || m > 1_000_000 {
			return errors.New("tcp.tail_copies.max_mbps_per_peer must be 0..1000000")
		}
		if err := cfg.tailCopies().Validate(); err != nil {
			return fmt.Errorf("tcp.tail_copies: %w", err)
		}
	}
	if cfg.Runtime.MaxProcs < 0 {
		return errors.New("runtime.max_procs must be nonnegative")
	}
	bbr := cfg.Congestion.BBR
	if iw := bbr.InitialCwnd; iw != 0 && (iw < 4 || iw > 128) {
		return errors.New("congestion.bbr.initial_cwnd_packets must be 4..128 or 0 for default")
	}
	if burst := bbr.PacingBurst; burst < 0 || burst > 32 {
		return errors.New("congestion.bbr.pacing_burst_packets must be 1..32 or 0 for default")
	}
	if m := bbr.MaxPacing; m != 0 && !(m >= .5 && m <= 1e6) {
		return errors.New("congestion.bbr.max_pacing_mbps must be 0 or 0.5..1000000")
	}
	if window := bbr.BurstWindow; window < 0 || window > 10*time.Millisecond {
		return errors.New("congestion.bbr.pacing_burst_window must be 0..10ms")
	}
	for _, size := range []int{cfg.TCP.Send, cfg.TCP.Receive, cfg.TCP.ClientSend} {
		if size != 0 && (size < 4096 || size > 64<<20) {
			return fmt.Errorf("TCP buffer must be 0 or 4096..67108864 bytes (got %d)", size)
		}
	}
	b := cfg.Congestion.Brutal
	if m := b.ServerUpload; m != 0 && !(m >= .5 && m <= 1e6) {
		return errors.New("congestion.brutal.server_upload_mbps must be 0 or 0.5..1000000")
	}
	if m := b.ClientDownload; m != 0 && !(m >= .5 && m <= 1e6) {
		return errors.New("congestion.brutal.client_download_mbps must be 0 or 0.5..1000000")
	}
	if cfg.Congestion.Type == "brutal" || cfg.Proxy.Enabled {
		if g := cfg.Congestion.Brutal.Gain; g != nil && (!(*g >= .5 && *g <= 8) || math.Round(*g*10) != *g*10) {
			return errors.New("brutal.cwnd_gain must be 0.5..8.0 in tenths")
		}
	}
	if _, err := tcp.ParseBBRProfile(bbr.Profile); err != nil {
		return err
	}
	switch cfg.Congestion.Type {
	case "brutal":
		if t := cfg.brutalTarget(); !(t >= .5 && t <= 1e6) {
			return errors.New("congestion.brutal requires a target or line rate of 0.5..1000000 Mbps")
		}
	case "bbr", "cubic", "reno":
	default:
		return fmt.Errorf("unsupported congestion.type %q", cfg.Congestion.Type)
	}
	if cfg.Tailscale.Hostname == "" || cfg.Tailscale.StateDir == "" {
		return errors.New("tailscale.hostname and tailscale.state_dir are required")
	}
	if cfg.Policy.UDP != "dns-only" && cfg.Policy.UDP != "all" {
		return errors.New("policy.udp must be all or dns-only")
	}
	return nil
}
func run(ctx context.Context, cfg config) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	if cfg.Runtime.MaxProcs > 0 {
		runtime.GOMAXPROCS(cfg.Runtime.MaxProcs)
	}
	if cfg.Mode == "kernel" {
		return kernelexit.Run(ctx, cfg.kernelConfig())
	}
	if cfg.Runtime.UDPGSO != nil {
		// Both libraries probe each socket and handle unsupported interfaces.
		// Apply the process setting before either transport opens its sockets.
		disable := strconv.FormatBool(!*cfg.Runtime.UDPGSO)
		for _, key := range []string{"TS_DEBUG_DISABLE_UDP_GSO", "QUIC_GO_DISABLE_GSO"} {
			if err := os.Setenv(key, disable); err != nil {
				return err
			}
		}
	}
	gain := 20
	if g := cfg.Congestion.Brutal.Gain; g != nil {
		gain = int(math.Round(*g * 10))
	}
	brutal := cfg.Congestion.Brutal
	s := &tsnet.Server{
		Hostname:             cfg.Tailscale.Hostname,
		Port:                 cfg.Tailscale.Port,
		Dir:                  cfg.Tailscale.StateDir,
		AuthKey:              os.Getenv("TS_AUTHKEY"),
		ExitTCPCC:            cfg.Congestion.Type,
		ExitTCPRACK:          cfg.TCP.RACKLossDetection,
		ExitBrutalUpload:     int64(math.Round(brutal.ServerUpload * 125000)),
		ExitBrutalDownload:   int64(math.Round(brutal.ClientDownload * 125000)),
		ExitBrutalRate:       int64(math.Round(cfg.brutalTarget() * 125000)),
		ExitBrutalGain:       gain,
		ExitBBRProfile:       cfg.Congestion.BBR.Profile,
		ExitBBRQuiet:         cfg.Logging.QuietFlows,
		ExitBBRInitialCwnd:   cfg.Congestion.BBR.InitialCwnd,
		ExitBBRPacingBurst:   cfg.Congestion.BBR.PacingBurst,
		ExitBBRBurstWindow:   cfg.Congestion.BBR.BurstWindow,
		ExitBBRRateLimit:     int64(math.Round(cfg.Congestion.BBR.MaxPacing * 125000)),
		ExitTCPSendBuffer:    cmp.Or(cfg.TCP.ClientSend, cfg.TCP.Send),
		ExitTCPReceiveBuffer: cfg.TCP.Receive,
		ExitTailCopies:       cfg.tailCopies(),
	}
	up := make(chan struct{})
	// Keep flow contexts alive until the Tailnet stack has issued its resets.
	flowCtx, stopFlows := context.WithCancel(context.WithoutCancel(ctx))
	defer stopFlows()
	backend, e := configureEgress(flowCtx, cfg, s, up)
	if e != nil {
		return e
	}
	defer s.Close()
	if backend.close != nil {
		defer backend.close()
	}
	var proxyDone chan error
	defer func() {
		if ctx.Err() != nil {
			count := s.BeginExitTCPShutdown()
			grace := cfg.TCP.ShutdownGrace
			if grace == 0 {
				grace = 2 * time.Second
			}
			log.Printf("shutting down TCP: aborting %d endpoints, allowing %s for delivery", count, grace)
			// Keep servicing peer ACKs and new SYNs during this window as well.
			time.Sleep(grace)
		}
		stopFlows()
		if proxyDone != nil {
			<-proxyDone
		}
	}()
	upstreams, _ := cfg.dnsUpstreams()
	dns := exit.NewResolver(backend.dialTCP, upstreams, cfg.DNS.CacheEntries)
	defer dns.Close()
	registerEgressHandlers(flowCtx, cfg, s, backend, dns)
	if _, e = s.Up(ctx); e != nil {
		return e
	}
	close(up)
	lc, e := s.LocalClient()
	if e != nil {
		return e
	}
	_, e = lc.EditPrefs(ctx, &ipn.MaskedPrefs{AdvertiseRoutesSet: true, Prefs: ipn.Prefs{AdvertiseRoutes: tsaddr.ExitRoutes()}})
	if e != nil {
		return fmt.Errorf("advertise exit routes: %w", e)
	}
	watchTestCC(ctx, s)
	log.Printf("advertised exit routes hostname=%s egress=%s cc=%s", cfg.Tailscale.Hostname, cfg.egressMode(), cfg.Congestion.Type)
	if cfg.Proxy.Enabled {
		ln, err := s.Listen("tcp", cfg.Proxy.Listen)
		if err != nil {
			return err
		}
		server := &proxy.Server{
			DialTCP:      backend.dialTCP,
			DialUDP:      backend.dialUDP,
			DNS:          dns.Exchange,
			Ready:        backend.ready,
			ListenPacket: s.ListenPacket,
			PeerID: func(ctx context.Context, src netip.AddrPort) string {
				peer, err := lc.WhoIsProto(ctx, "tcp", src.String())
				if err == nil && peer.Node != nil {
					return string(peer.Node.StableID)
				}
				return ""
			},
			MaxMbps:                cfg.Proxy.MaxMbps,
			DefaultCC:              cfg.Proxy.Congestion,
			DefaultBrutalRate:      int64(math.Round(cfg.proxyBrutalMbps() * 125000)),
			MaxMbpsPerPeer:         cfg.Proxy.PeerMbps,
			MaxBrutalGroupsPerPeer: cfg.Proxy.PeerGroups,
			CopyMode:               cfg.Proxy.CopyMode,
			Gain:                   gain,
			IdleTimeout:            cfg.Proxy.UDPIdleTimeout,
			TCPIdleTimeout:         cfg.TCP.IdleTimeout,
			DNSOnly:                cfg.Policy.UDP == "dns-only",
			BlockQUIC:              cfg.Policy.BlockQUIC443,
			Quiet:                  cfg.Logging.QuietFlows,
		}
		proxyDone = make(chan error, 1)
		go func() { defer close(proxyDone); proxyDone <- server.Serve(flowCtx, ln) }()
		if cfg.Proxy.Congestion == "brutal" {
			log.Printf("Tailnet HTTP/SOCKS5 proxy listening on %s cc=brutal brutal_mbps=%g", ln.Addr(), cfg.proxyBrutalMbps())
		} else {
			log.Printf("Tailnet HTTP/SOCKS5 proxy listening on %s cc=%s", ln.Addr(), cmp.Or(cfg.Proxy.Congestion, "bbr"))
		}
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-proxyDone:
		return err
	}
}
func main() {
	path := flag.String("config", "config.example.yaml", "YAML configuration")
	cc := flag.String("cc", "", "client-facing TCP congestion control: bbr, cubic, reno, brutal")
	ioUring := flag.Bool("io-uring", false, "use io_uring splice for kernel TCP tunnels")
	send := flag.Int("tcp-send-buffer", 0, "per-connection send buffer bytes on the Tailscale and WARP stacks (0 = native defaults)")
	receive := flag.Int("tcp-receive-buffer", 0, "per-connection receive buffer bytes on the Tailscale and WARP stacks (0 = native defaults)")
	iw := flag.Int("bbr-initial-cwnd", 0, "BBR initial window in MSS (default 32)")
	burst := flag.Int("bbr-pacing-burst", 0, "BBR maximum pacing quantum in MSS (default 1)")
	flag.Parse()
	cfg, err := load(*path)
	if err != nil {
		log.Fatal(err)
	}
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "bbr-initial-cwnd":
			cfg.Congestion.BBR.InitialCwnd = *iw
		case "bbr-pacing-burst":
			cfg.Congestion.BBR.PacingBurst = *burst
		case "cc":
			cfg.Congestion.Type = *cc
			cfg.Kernel.CC = *cc
		case "io-uring":
			cfg.Kernel.IOUring = *ioUring
		case "tcp-send-buffer":
			cfg.TCP.Send = *send
		case "tcp-receive-buffer":
			cfg.TCP.Receive = *receive
		}
	})

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	if e := run(ctx, cfg); e != nil && !errors.Is(e, context.Canceled) {
		log.Fatal(e)
	}
}
