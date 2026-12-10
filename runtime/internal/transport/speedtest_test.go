package transport

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/MyHeartRaces/FLR/runtime/internal/contract"
	"github.com/MyHeartRaces/FLR/runtime/internal/profile"
)

type speedRoundTrip func(*http.Request) (*http.Response, error)

func (f speedRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type speedBody struct {
	remaining int64
	read      int64
	closed    bool
}

func TestDownloadSampleOverLoopbackHTTPS(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback is unavailable: %v", err)
	}
	var requests atomic.Int32
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n := requests.Add(1); n == 1 {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", "4194304")
			_, _ = io.Copy(w, &speedBody{remaining: 4194304})
			return
		}
		http.Redirect(w, r, "https://redirect.example/payload", http.StatusTemporaryRedirect)
	})}}
	server.StartTLS()
	defer server.Close()
	transport := server.Client().Transport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", listener.Addr().String())
	}
	transport.TLSClientConfig.ServerName = "127.0.0.1"
	if got, err := downloadSample(context.Background(), transport); got <= 0 || err != nil {
		t.Fatalf("complete TLS sample rejected: %v %v", got, err)
	}
	if got, err := downloadSample(context.Background(), transport); got != 0 || err == nil || requests.Load() != 2 {
		t.Fatalf("redirect was accepted or followed: %v %v, %d requests", got, err, requests.Load())
	}
}

func (b *speedBody) Read(buf []byte) (int, error) {
	if b.remaining == 0 {
		return 0, io.EOF
	}
	n := int(min(int64(len(buf)), b.remaining))
	b.remaining -= int64(n)
	b.read += int64(n)
	return n, nil
}

func (b *speedBody) Close() error { b.closed = true; return nil }

func TestDownloadSampleCapsResponseAndRejectsBadStatusOrSize(t *testing.T) {
	const limit = 4 << 20
	for _, test := range []struct {
		name, contentType    string
		status               int
		advertised, supplied int64
		wantRead             int64
		ok                   bool
	}{
		{"exact body", "application/octet-stream", 200, limit, limit, limit, true},
		{"unknown length bounded", "application/octet-stream", 200, -1, limit + 1, limit, true},
		{"oversized advertised body", "application/octet-stream", 200, limit + 1, limit + 1, 0, false},
		{"short body", "application/octet-stream", 200, -1, 16, 16, false},
		{"redirect", "application/octet-stream", 302, -1, 16, 0, false},
		{"unauthorized", "text/plain", 401, -1, 16, 0, false},
		{"unexpected media type", "text/html", 200, -1, limit, 0, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := &speedBody{remaining: test.supplied}
			var requests int
			transport := speedRoundTrip(func(req *http.Request) (*http.Response, error) {
				requests++
				if req.Method != http.MethodGet || req.URL.String() != "https://speed.cloudflare.com/__down?bytes=4194304" {
					t.Fatalf("unexpected probe request: %s %s", req.Method, req.URL)
				}
				header := http.Header{"Content-Type": {test.contentType}}
				if test.status == http.StatusFound {
					header.Set("Location", "https://other.example/probe")
				}
				return &http.Response{StatusCode: test.status, Header: header, Body: body, ContentLength: test.advertised}, nil
			})
			mbps, err := downloadSample(context.Background(), transport)
			if test.ok != (err == nil && mbps > 0) || requests != 1 || body.read != test.wantRead || !body.closed {
				t.Fatalf("mbps %v, error %v, requests %d, bytes %d, closed %t", mbps, err, requests, body.read, body.closed)
			}
		})
	}
}

type speedWAN struct{ testing *testing.T }

func (w speedWAN) Resolve(_ context.Context, wan, host string) (string, error) {
	if wan != "eth1" || host != "relay.example.com" {
		w.testing.Fatalf("unexpected endpoint resolution: %s %s", wan, host)
	}
	return "203.0.113.10", nil
}

func (w speedWAN) Pin(context.Context, string, string) (func() error, error) {
	w.testing.Fatal("standby speed sample attempted to install a system route")
	return nil, nil
}

func TestStandbySpeedProfileContainsOneLoopbackInbound(t *testing.T) {
	profiles, err := profile.Parse([]byte("hy2://PUBLIC_TEST_PASSWORD@relay.example.com:443/?obfs=salamander&obfs-password=PUBLIC_TEST_OBFS&sni=relay.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	p := profiles[0]
	rendered, err := renderSpeedStandby(context.Background(), p, "eth1", t.TempDir(), 41042, speedWAN{t})
	if err != nil {
		t.Fatal(err)
	}
	var conf struct {
		Inbounds  []map[string]any
		Outbounds []map[string]any
		Route     map[string]any
	}
	if err := json.Unmarshal(rendered.SingBox, &conf); err != nil {
		t.Fatal(err)
	}
	if len(conf.Inbounds) != 1 || conf.Inbounds[0]["type"] != "socks" || conf.Inbounds[0]["listen"] != "127.0.0.1" || conf.Inbounds[0]["listen_port"] != float64(41042) {
		t.Fatal("standby probe config can open a non-isolated listener")
	}
	if len(conf.Outbounds) != 1 || conf.Outbounds[0]["type"] != "hysteria2" || conf.Route["final"] != "proxy" {
		t.Fatal("standby probe config can fall back to another outbound")
	}
	out := conf.Outbounds[0]
	tls, ok := out["tls"].(map[string]any)
	if !ok || tls["server_name"] != "relay.example.com" || out["server"] != "203.0.113.10" || out["bind_interface"] != "eth1" || out["routing_mark"] != float64(contract.OuterMark) || p.Outbound["server"] != "relay.example.com" {
		t.Fatal("standby probe did not pin the bearer while preserving the original profile and TLS name")
	}
	if len(rendered.SingBoxArgs) != 3 || !strings.HasSuffix(rendered.SingBoxArgs[2], "/proxy-sing-box.json") || len(rendered.Xray)+len(rendered.Sidecar) != 0 {
		t.Fatal("standby probe should run one engine with one private config")
	}
}

func TestDownloadSampleRefusesUnavailableRoutes(t *testing.T) {
	for _, channel := range []contract.Channel{contract.Down, contract.Continuity, "unknown"} {
		if got, err := MeasureDownload(context.Background(), channel, nil, "eth1"); err == nil || got != 0 {
			t.Fatalf("route %s was unexpectedly usable: %v %v", channel, got, err)
		}
	}
	unsupported := &profile.Profile{Family: "vless", Engine: "sing-box"}
	if got, err := MeasureDownload(context.Background(), contract.Gecko, unsupported, "eth1"); err == nil || got != 0 {
		t.Fatalf("standby profile was unexpectedly usable: %v %v", got, err)
	}
}
