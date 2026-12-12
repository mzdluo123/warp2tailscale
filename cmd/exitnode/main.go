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
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"tailscale.com/ipn"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tsnet"

	"warp2tailscale/internal/exit"
	"warp2tailscale/internal/policy"
	"warp2tailscale/internal/proxy"
)

const (
	egressWarp   = "warp"
	egressDirect = "direct"
)

type config struct {
	Proxy struct {
		Enabled     bool
		Listen      string
		MaxMbps     float64        `yaml:"max_brutal_mbps"`
		CopyMode    proxy.CopyMode `yaml:"brutal_copy_mode"`
		PeerMbps    float64        `yaml:"max_brutal_mbps_per_peer"`
		PeerGroups  int            `yaml:"max_brutal_groups_per_peer"`
		IdleTimeout time.Duration  `yaml:"idle_timeout"`
	}
	Egress struct {
		Mode string
	}
	DNS struct {
		Upstreams    []string
		CacheEntries int `yaml:"cache_entries"`
	}
	Logging struct {
		QuietFlows bool `yaml:"quiet_flows"`
	}
	Runtime struct {
		MaxProcs int   `yaml:"max_procs"`
		UDPGSO   *bool `yaml:"udp_gso"`
	}
	TCP struct {
		RACKLossDetection bool          `yaml:"rack_loss_detection"`
		Send              int           `yaml:"send_buffer_bytes"`
		Receive           int           `yaml:"receive_buffer_bytes"`
		ShutdownGrace     time.Duration `yaml:"shutdown_grace_period"`
		IdleTimeout       time.Duration `yaml:"idle_timeout"`
	}
	Tailscale struct {
		Hostname      string
		Port          uint16
		StateDir      string `yaml:"state_dir"`
		TCPSendBuffer int    `yaml:"tcp_send_buffer_bytes"`
	}
	Warp struct {
		ConfigPath       string `yaml:"config_path"`
		Transport        string
		PacketQueue      int  `yaml:"packet_queue_packets"`
		ReceiveQueue     int  `yaml:"receive_queue_datagrams"`
		HTTP3ReceiveRing bool `yaml:"http3_receive_ring"`
		MTU              int
		ReconnectDelay   time.Duration `yaml:"reconnect_delay"`
		FailClosed       bool          `yaml:"fail_closed"`
	}
	Congestion struct {
		Brutal struct {
			ServerUpload   float64  `yaml:"server_upload_mbps"`
			ClientDownload *float64 `yaml:"client_download_mbps"`
			Target         float64  `yaml:"target_mbps_per_peer"`
			Gain           *float64 `yaml:"cwnd_gain"`
		}
		Type        string
		Profile     string        `yaml:"bbrProfile"`
		InitialCwnd int           `yaml:"initial_cwnd_packets"`
		PacingBurst int           `yaml:"pacing_burst_packets"`
		RateLimit   int64         `yaml:"max_pacing_bytes_per_second"`
		BurstWindow time.Duration `yaml:"pacing_burst_window"`
	}
	Policy struct {
		UDP          string
		BlockQUIC443 bool `yaml:"block_quic_443"`
		ICMP         bool
		IPv4, IPv6   bool
	}
}

func load(path string) (config, error) {
	var cfg config
	cfg.TCP.RACKLossDetection = true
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
		return cfg, e
	}
	if e = d.Decode(new(any)); e != io.EOF {
		return cfg, errors.New("expected one YAML document")
	}
	return cfg, nil
}
func (cfg config) egressMode() string {
	if cfg.Egress.Mode == "" {
		return egressWarp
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
	return cmp.Or(cfg.Warp.ReceiveQueue, defaultWarpReceiveQueue)
}

// brutalRates separates line capacity from the requested payload target.
// Existing proxy-only configurations can supply just max_brutal_mbps.
// An explicit zero download limit opts out of that fallback.
func (cfg config) brutalRates() (upload, download, target float64) {
	b := cfg.Congestion.Brutal
	upload = b.ServerUpload
	if b.ClientDownload != nil {
		download = *b.ClientDownload
	} else if cfg.Proxy.Enabled {
		download = cmp.Or(cfg.Proxy.PeerMbps, cfg.Proxy.MaxMbps)
	}
	return upload, download, cmp.Or(b.Target, download, upload)
}

func (cfg config) validate() error {
	switch cfg.egressMode() {
	case egressWarp:
		if cfg.Warp.ConfigPath == "" || cfg.Warp.Transport != "masque-h3" || cfg.Warp.MTU != 1280 || cfg.Warp.ReconnectDelay != time.Second || !cfg.Warp.FailClosed {
			return errors.New("unsupported WARP configuration; see config.example.yaml")
		}
		if cfg.Warp.PacketQueue < 0 || cfg.Warp.PacketQueue > 256 {
			return errors.New("WARP packet queue must be 0..256")
		}
		if q := cfg.Warp.ReceiveQueue; q != 0 && (q < 32 || q > 65536) {
			return errors.New("warp.receive_queue_datagrams must be 0 or 32..65536")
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
	if cfg.Proxy.IdleTimeout < 0 {
		return errors.New("proxy.idle_timeout must be nonnegative")
	}
	if cfg.TCP.IdleTimeout < 0 {
		return errors.New("tcp.idle_timeout must be nonnegative")
	}
	if cfg.TCP.ShutdownGrace < 0 {
		return errors.New("tcp.shutdown_grace_period must be nonnegative")
	}
	if cfg.Runtime.MaxProcs < 0 {
		return errors.New("runtime.max_procs must be nonnegative")
	}
	if iw := cfg.Congestion.InitialCwnd; iw != 0 && (iw < 4 || iw > 128) {
		return errors.New("BBR initial cwnd must be 4..128 packets or 0 for default")
	}
	if burst := cfg.Congestion.PacingBurst; burst < 0 || burst > 32 {
		return errors.New("BBR pacing burst must be 1..32 packets or 0 for default")
	}
	if cfg.Congestion.RateLimit < 0 {
		return errors.New("negative max pacing rate")
	}
	if window := cfg.Congestion.BurstWindow; window < 0 || window > 10*time.Millisecond {
		return errors.New("BBR pacing burst window must be 0..10ms")
	}
	for _, size := range []int{cfg.TCP.Send, cfg.TCP.Receive, cfg.Tailscale.TCPSendBuffer} {
		if size != 0 && (size < 4096 || size > 64<<20) {
			return fmt.Errorf("TCP buffer must be 0 or 4096..67108864 bytes (got %d)", size)
		}
	}
	upload, download, target := cfg.brutalRates()
	if upload != 0 && !(upload >= .5 && upload <= 1e6) {
		return errors.New("congestion.brutal.server_upload_mbps must be 0 or 0.5..1000000")
	}
	if download != 0 && !(download >= .5 && download <= 1e6) {
		return errors.New("congestion.brutal.client_download_mbps must be 0 or 0.5..1000000")
	}
	if cfg.Congestion.Type == "brutal" || cfg.Proxy.Enabled {
		if g := cfg.Congestion.Brutal.Gain; g != nil && (!(*g >= .5 && *g <= 8) || math.Round(*g*10) != *g*10) {
			return errors.New("brutal.cwnd_gain must be 0.5..8.0 in tenths")
		}
	}
	if _, err := tcp.ParseBBRProfile(cfg.Congestion.Profile); err != nil {
		return err
	}
	switch cfg.Congestion.Type {
	case "brutal":
		if !(target >= .5 && target <= 1e6) {
			return errors.New("congestion.brutal requires a target or line rate of 0.5..1000000 Mbps")
		}
	case "bbr", "cubic", "reno":
	default:
		return fmt.Errorf("unsupported congestion.type %q", cfg.Congestion.Type)
	}
	if cfg.Tailscale.Hostname == "" || cfg.Tailscale.StateDir == "" || (cfg.Policy.UDP != "dns-only" && cfg.Policy.UDP != "all") || !cfg.Policy.IPv4 || !cfg.Policy.IPv6 {
		return errors.New("unsupported configuration; see config.example.yaml")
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
	upload, download, target := cfg.brutalRates()
	s := &tsnet.Server{
		Hostname:             cfg.Tailscale.Hostname,
		Port:                 cfg.Tailscale.Port,
		Dir:                  cfg.Tailscale.StateDir,
		AuthKey:              os.Getenv("TS_AUTHKEY"),
		ExitTCPCC:            cfg.Congestion.Type,
		ExitTCPRACK:          cfg.TCP.RACKLossDetection,
		ExitBrutalUpload:     int64(math.Round(upload * 125000)),
		ExitBrutalDownload:   int64(math.Round(download * 125000)),
		ExitBrutalRate:       int64(math.Round(target * 125000)),
		ExitBrutalGain:       gain,
		ExitBBRProfile:       cfg.Congestion.Profile,
		ExitBBRQuiet:         cfg.Logging.QuietFlows,
		ExitBBRInitialCwnd:   cfg.Congestion.InitialCwnd,
		ExitBBRPacingBurst:   cfg.Congestion.PacingBurst,
		ExitBBRBurstWindow:   cfg.Congestion.BurstWindow,
		ExitBBRRateLimit:     cfg.Congestion.RateLimit,
		ExitTCPSendBuffer:    cmp.Or(cfg.Tailscale.TCPSendBuffer, cfg.TCP.Send),
		ExitTCPReceiveBuffer: cfg.TCP.Receive,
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
			MaxMbpsPerPeer:         cfg.Proxy.PeerMbps,
			MaxBrutalGroupsPerPeer: cfg.Proxy.PeerGroups,
			CopyMode:               cfg.Proxy.CopyMode,
			Gain:                   gain,
			IdleTimeout:            cfg.Proxy.IdleTimeout,
			TCPIdleTimeout:         cfg.TCP.IdleTimeout,
			DNSOnly:                cfg.Policy.UDP == "dns-only",
			BlockQUIC:              cfg.Policy.BlockQUIC443,
			Quiet:                  cfg.Logging.QuietFlows,
		}
		proxyDone = make(chan error, 1)
		go func() { defer close(proxyDone); proxyDone <- server.Serve(flowCtx, ln) }()
		log.Printf("Tailnet HTTP/SOCKS5 proxy listening on %s", ln.Addr())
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
			cfg.Congestion.InitialCwnd = *iw
		case "bbr-pacing-burst":
			cfg.Congestion.PacingBurst = *burst
		case "cc":
			cfg.Congestion.Type = *cc
		case "tcp-send-buffer":
			cfg.TCP.Send = *send
		case "tcp-receive-buffer":
			cfg.TCP.Receive = *receive
		}
	})

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	if e := run(ctx, cfg); e != nil {
		log.Fatal(e)
	}
}
