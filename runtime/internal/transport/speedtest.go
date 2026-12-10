package transport

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"time"

	"github.com/MyHeartRaces/FLR/runtime/internal/contract"
	dnsbroker "github.com/MyHeartRaces/FLR/runtime/internal/dns"
	"github.com/MyHeartRaces/FLR/runtime/internal/health"
	"github.com/MyHeartRaces/FLR/runtime/internal/native"
	"github.com/MyHeartRaces/FLR/runtime/internal/profile"
	"github.com/MyHeartRaces/FLR/runtime/internal/socks"
	mdns "github.com/miekg/dns"
)

const (
	speedSampleBytes = 4 << 20
	speedSampleLimit = 8 * time.Second
	speedHost        = "speed.cloudflare.com"
)

// MeasureDownload estimates Mbps from a single bounded HTTPS download. A nil
// standby uses the caller's current channel. Otherwise an isolated HY2 engine
// carries the sample without changing system or FLR routing state.
func MeasureDownload(ctx context.Context, channel contract.Channel, standby *profile.Profile, wan string) (float64, error) {
	ctx, cancel := context.WithTimeout(ctx, speedSampleLimit)
	defer cancel()
	if standby != nil {
		return measureSpeedStandby(ctx, *standby, wan)
	}
	if channel == contract.AWG {
		return measureSpeedHTTP(ctx, speedAWGDial)
	}
	if proxy := health.Proxy(channel); proxy != "" {
		return measureSpeedHTTP(ctx, func(ctx context.Context, target string) (net.Conn, error) {
			return socks.DialContext(ctx, proxy, target)
		})
	}
	return 0, fmt.Errorf("download route unavailable")
}

func measureSpeedHTTP(ctx context.Context, dial func(context.Context, string) (net.Conn, error)) (float64, error) {
	t := &http.Transport{
		DialContext:       func(_ context.Context, _, target string) (net.Conn, error) { return dial(ctx, target) },
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true, DisableCompression: true, ForceAttemptHTTP2: true,
		MaxResponseHeaderBytes: 16 << 10,
	}
	defer t.CloseIdleConnections()
	return downloadSample(ctx, t)
}

func downloadSample(ctx context.Context, transport http.RoundTripper) (float64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+speedHost+"/__down?bytes="+strconv.Itoa(speedSampleBytes), nil)
	if err != nil {
		return 0, fmt.Errorf("cannot create download request")
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("download request failed")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("download HTTP status %d", res.StatusCode)
	}
	if res.Header.Get("Content-Type") != "application/octet-stream" || (res.ContentLength != -1 && res.ContentLength != speedSampleBytes) {
		return 0, fmt.Errorf("unexpected download response")
	}
	if encoding := res.Header.Get("Content-Encoding"); encoding != "" && encoding != "identity" {
		return 0, fmt.Errorf("unexpected download encoding")
	}
	start := time.Now()
	n, err := io.CopyN(io.Discard, res.Body, speedSampleBytes)
	if err != nil || n != speedSampleBytes || ctx.Err() != nil {
		return 0, fmt.Errorf("download sample incomplete")
	}
	elapsed := time.Since(start)
	if elapsed <= 0 {
		return 0, fmt.Errorf("download sample duration unavailable")
	}
	return float64(n*8) / elapsed.Seconds() / 1e6, nil
}

func speedAWGDial(ctx context.Context, target string) (net.Conn, error) {
	if target != net.JoinHostPort(speedHost, "443") {
		return nil, fmt.Errorf("unexpected download address")
	}
	device := health.Device(contract.AWG)
	mark := contract.ChannelMark(contract.AWG) | contract.ProbeMark
	query := new(mdns.Msg).SetQuestion(speedHost+".", mdns.TypeA)
	reply, err := dnsbroker.Plain(ctx, query, "1.1.1.1:53", mark, device)
	if err != nil || reply.Rcode != mdns.RcodeSuccess {
		return nil, fmt.Errorf("download DNS unavailable through AWG")
	}
	addresses, err := dnsbroker.AnswerRecords(reply)
	if err != nil {
		return nil, fmt.Errorf("invalid download DNS response")
	}
	for _, record := range addresses {
		ip := record.IP
		if ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() {
			return dnsbroker.DialMarked(ctx, "tcp4", net.JoinHostPort(ip.String(), "443"), mark|contract.ClassMark(contract.General), device)
		}
	}
	return nil, fmt.Errorf("no IPv4 download address through AWG")
}

func measureSpeedStandby(ctx context.Context, p profile.Profile, wan string) (float64, error) {
	if !p.Enabled || p.UserDisabled || p.Engine != "sing-box" || p.Family != "hy2" || p.Detour != nil || profile.ValidateStored(p) != nil {
		return 0, fmt.Errorf("standby download requires an eligible Hysteria2 profile")
	}
	if err := requireRandomSNICapability(ctx, p); err != nil {
		return 0, fmt.Errorf("standby engine capability unavailable")
	}
	dir, err := os.MkdirTemp("", "flr-speedtest-")
	if err != nil {
		return 0, fmt.Errorf("cannot create private download directory")
	}
	defer os.RemoveAll(dir)
	free, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("cannot reserve download listener")
	}
	defer free.Close()
	port := free.Addr().(*net.TCPAddr).Port
	r, err := renderSpeedStandby(ctx, p, wan, dir, port, KernelWAN{})
	if err != nil {
		return 0, err
	}
	if err := writeRendered(dir, r); err != nil {
		return 0, fmt.Errorf("cannot store private standby configuration")
	}
	if err := free.Close(); err != nil {
		return 0, fmt.Errorf("cannot release download listener reservation")
	}
	childCtx, stop := context.WithCancel(ctx)
	defer stop()
	cmd := exec.CommandContext(childCtx, "sing-box", r.SingBoxArgs...)
	cmd.Dir = dir
	native.HardenChild(cmd)
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("cannot start isolated standby engine")
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	defer func() { stop(); <-done }()
	checks := time.NewTicker(100 * time.Millisecond)
	defer checks.Stop()
	var inode string
	for inode == "" {
		select {
		case <-done:
			return 0, fmt.Errorf("standby engine exited before listening")
		case <-ctx.Done():
			return 0, fmt.Errorf("standby listener unavailable")
		case <-checks.C:
			inode, _ = native.LoopbackListenerInode(cmd.Process.Pid, port)
		}
	}
	mbps, err := measureSpeedHTTP(ctx, func(ctx context.Context, target string) (net.Conn, error) {
		return socks.DialContext(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), target)
	})
	if err != nil {
		return 0, err
	}
	if current, err := native.LoopbackListenerInode(cmd.Process.Pid, port); err != nil || current != inode {
		return 0, fmt.Errorf("standby engine lost its download listener")
	}
	return mbps, nil
}

func renderSpeedStandby(ctx context.Context, p profile.Profile, wan, dir string, port int, adapter WANAdapter) (profile.Rendered, error) {
	// The resolver pins only a private profile clone. No native route change
	// or journal is needed for sing-box's WAN-bound outbound.
	p.Outbound = maps.Clone(p.Outbound)
	if tls, ok := p.Outbound["tls"].(map[string]any); ok {
		p.Outbound["tls"] = maps.Clone(tls)
	}
	pinned, _, err := pinnedProfile(ctx, p, wan, adapter)
	if err != nil {
		return profile.Rendered{}, fmt.Errorf("cannot resolve standby endpoint over WAN")
	}
	r, err := profile.Render(pinned, wan, dir)
	if err != nil {
		return profile.Rendered{}, fmt.Errorf("cannot render isolated standby profile")
	}
	var cfg map[string]json.RawMessage
	if err := json.Unmarshal(r.SingBox, &cfg); err != nil {
		return profile.Rendered{}, fmt.Errorf("invalid standby engine configuration")
	}
	cfg["log"] = json.RawMessage(`{"disabled":true}`)
	cfg["inbounds"] = json.RawMessage(fmt.Sprintf(`[{"type":"socks","tag":"speed-test","listen":"127.0.0.1","listen_port":%d}]`, port))
	r.SingBox, err = json.Marshal(cfg)
	if err != nil {
		return profile.Rendered{}, fmt.Errorf("cannot encode isolated standby configuration")
	}
	return r, nil
}
