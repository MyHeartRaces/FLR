package dataplane

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/MyHeartRaces/FLR/runtime/internal/contract"
	"github.com/MyHeartRaces/FLR/runtime/internal/lan"
	"github.com/MyHeartRaces/FLR/runtime/internal/policy"
)

func TestDiscordMediaOnlyInTunnel(t *testing.T) {
	base := mustPolicy(t)
	o := Options{
		LAN: "br-lan", WAN: "eth1", DNSPort: "1054",
		Selection:           contract.Selection{General: contract.AWG, Games: contract.Gecko},
		Net:                 lan.LAN{Addr: netip.MustParseAddr("10.240.5.1"), Prefix: netip.MustParsePrefix("10.240.5.0/24")},
		DiscordMediaClients: []string{"10.240.5.20", "10.240.5.1", "10.240.6.20", "10.240.5.0", "10.240.5.255"},
	}
	const clients = "set discord_media_clients4 { type ipv4_addr; flags interval;"
	const endpointSet = "discord_media_endpoints4"
	for _, mode := range []string{policy.ModeTunnel, policy.ModeSplit, policy.ModeDirect, policy.ModeProxy, policy.ModeFullDomestic, policy.ModeFull} {
		t.Run(mode, func(t *testing.T) {
			view := base.ForMode(mode)
			if mode == policy.ModeTunnel {
				view = base.ForTunnelProfile()
			}
			initial, err := Build(view, o)
			if err != nil {
				t.Fatal(err)
			}
			batch, err := RoutingPolicyBatch(view, o)
			if err != nil {
				t.Fatal(err)
			}
			tunnel := mode == policy.ModeTunnel
			initialClients := clients + " }"
			if tunnel {
				initialClients = clients + " elements = { 10.240.5.20 }; }"
			}
			if !strings.Contains(initial.Nft, initialClients) || strings.Contains(initial.Nft, "10.240.6.20") {
				t.Fatal("incorrect Discord source scope in initial table")
			}
			if strings.Contains(initial.Nft, "goto discord_media\n") != tunnel || strings.Contains(batch, "goto discord_media\n") != tunnel {
				t.Fatal("Discord classifier activation does not match mode")
			}
			if !strings.Contains(batch, "flush set inet flr discord_media_clients4\n") || strings.Contains(batch, "add element inet flr discord_media_clients4 { 10.240.5.20 }") != tunnel || strings.Contains(batch, "flush set inet flr "+endpointSet) {
				t.Fatal("live publication did not update only Discord source scope")
			}
		})
	}
	tunnel := base.ForTunnelProfile()
	o.DiscordMediaClients = nil
	initial, err := Build(tunnel, o)
	if err != nil || !strings.Contains(initial.Nft, clients+" }") {
		t.Fatalf("disabled scope must have no opted-in source, got error %v", err)
	}
	for _, rule := range []string{
		"type ipv4_addr . ipv4_addr . inet_service; flags dynamic,timeout; timeout 10m; size 512;",
		"ip saddr @discord_media_clients4 meta l4proto udp udp length 82 @th,64,32 0x00010046 goto discord_discovery",
		"ip saddr @discord_media_clients4 meta l4proto udp ip saddr . ip daddr . udp dport @" + endpointSet + " " + classificationRule(contract.General),
		"update @" + endpointSet + " { ip saddr . ip daddr . udp dport timeout 10m }\n  " + classificationRule(contract.General),
	} {
		if !strings.Contains(initial.Nft, rule) {
			t.Errorf("missing Discord media rule %q", rule)
		}
	}
	for _, prior := range []string{"jump restore", "@custom_direct4", "@profile_games4", "@broad_direct4"} {
		if before, fallback := strings.Index(initial.Nft, prior), strings.Index(initial.Nft, "goto routing_default\n"); before < 0 || fallback <= before {
			t.Errorf("Discord learning bypasses existing precedence for %s", prior)
		}
	}
}

func TestDiscordMediaWaitsForLANDiscovery(t *testing.T) {
	useLAN(t, "")
	view := mustPolicy(t).ForTunnelProfile()
	o := Options{
		LAN: "br-lan", WAN: "eth1", DNSPort: "1054",
		Selection:           contract.Selection{General: contract.Down, Games: contract.Down},
		DiscordMediaClients: []string{"192.168.8.20"},
	}
	initial, err := Build(view, o)
	if err != nil || strings.Contains(initial.Nft, o.DiscordMediaClients[0]) {
		t.Fatalf("initial table activated a client without LAN discovery: %v", err)
	}
	batch, err := RoutingPolicyBatch(view, o)
	if err != nil || strings.Contains(batch, "add element inet flr discord_media_clients4") {
		t.Fatalf("policy batch activated a client without LAN discovery: %v", err)
	}
}

func TestDiscordMediaClientValidation(t *testing.T) {
	for _, clients := range [][]string{{"8.8.8.8"}, {"::1"}, {"10.240.5.0/24"}, {"10.240.5.20", "10.240.5.20"}} {
		o := Options{LAN: "br-lan", WAN: "eth1", Selection: contract.Selection{General: contract.Down, Games: contract.Down}, DiscordMediaClients: clients}
		if err := ValidateOptions(o); err == nil {
			t.Errorf("accepted invalid Discord source scope %v", clients)
		}
	}
}

func TestDiscordMediaUsesWholeLANOnlyInTunnel(t *testing.T) {
	base := mustPolicy(t)
	o := Options{
		LAN: "br-lan", WAN: "eth1", DNSPort: "1054",
		Selection:           contract.Selection{General: contract.AWG, Games: contract.Gecko},
		Net:                 lan.LAN{Addr: netip.MustParseAddr("10.240.5.1"), Prefix: netip.MustParsePrefix("10.240.5.0/24")},
		DiscordMediaLAN:     new(true),
		DiscordMediaClients: []string{"10.240.5.20"},
	}
	const clients = "set discord_media_clients4 { type ipv4_addr; flags interval;"
	const addPrefix = "add element inet flr discord_media_clients4 { "
	for _, mode := range []string{policy.ModeTunnel, policy.ModeSplit, policy.ModeDirect, policy.ModeProxy, policy.ModeFullDomestic, policy.ModeFull} {
		view := base.ForMode(mode)
		if mode == policy.ModeTunnel {
			view = base.ForTunnelProfile()
		}
		initial, err := Build(view, o)
		if err != nil {
			t.Fatal(err)
		}
		batch, err := RoutingPolicyBatch(view, o)
		if err != nil {
			t.Fatal(err)
		}
		wantSet := clients + " }"
		if mode == policy.ModeTunnel {
			wantSet = clients + " elements = { 10.240.5.0/24 }; }"
		}
		if !strings.Contains(initial.Nft, wantSet) || strings.Contains(initial.Nft, "10.240.5.20") {
			t.Errorf("mode %s published the wrong initial LAN scope", mode)
		}
		if strings.Contains(batch, addPrefix+"10.240.5.0/24 }") != (mode == policy.ModeTunnel) || strings.Contains(batch, "10.240.5.20") {
			t.Errorf("mode %s published the wrong LAN scope after reconciliation", mode)
		}
	}
	view := base.ForTunnelProfile()
	o.Net = lan.LAN{Addr: netip.MustParseAddr("10.240.6.1"), Prefix: netip.MustParsePrefix("10.240.6.0/24")}
	batch, err := RoutingPolicyBatch(view, o)
	if err != nil || !strings.Contains(batch, addPrefix+"10.240.6.0/24 }") || strings.Contains(batch, "10.240.5.0/24") {
		t.Fatalf("LAN address change did not replace the learning scope: %v", err)
	}
	useLAN(t, "")
	o.Net = lan.LAN{}
	batch, err = RoutingPolicyBatch(view, o)
	if err != nil || strings.Contains(batch, addPrefix) {
		t.Fatalf("whole-LAN learning activated without LAN discovery: %v", err)
	}
}
