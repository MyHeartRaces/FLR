package dataplane

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/MyHeartRaces/FLR/runtime/internal/contract"
	"github.com/MyHeartRaces/FLR/runtime/internal/lan"
	"github.com/MyHeartRaces/FLR/runtime/internal/policy"
)

const (
	discordClientsSet   = "discord_media_clients4"
	discordEndpointsSet = "discord_media_endpoints4"
	discordEndpointKey  = "ip saddr . ip daddr . udp dport"
	discordEndpointTTL  = "10m"
	maxDiscordClients   = 64
)

func validateDiscordMediaClients(clients []string) error {
	if len(clients) > maxDiscordClients {
		return fmt.Errorf("Discord media accepts at most %d LAN clients", maxDiscordClients)
	}
	seen := make(map[string]bool, len(clients))
	for _, client := range clients {
		ip, err := netip.ParseAddr(client)
		if err != nil || !ip.Is4() || !ip.IsPrivate() || seen[client] {
			return fmt.Errorf("Discord media clients must be distinct private IPv4 addresses")
		}
		seen[client] = true
	}
	return nil
}

// DiscordMediaWholeLAN reports whether discovery includes the entire main LAN.
func (o Options) DiscordMediaWholeLAN() bool {
	return o.DiscordMediaLAN != nil && *o.DiscordMediaLAN
}

func discordMediaClients(p *policy.Policy, o Options, router lan.LAN) []string {
	if !p.IsTunnel() || router.IsZero() {
		return nil
	}
	if o.DiscordMediaWholeLAN() {
		return []string{router.Prefix.String()}
	}
	var active []string
	for _, client := range o.DiscordMediaClients {
		ip, err := netip.ParseAddr(client)
		if err == nil && router.IsClient(ip) {
			active = append(active, client)
		}
	}
	slices.Sort(active)
	return active
}

func routingFallbackRule(p *policy.Policy) string {
	if p.IsTunnel() {
		return "goto discord_media\n"
	}
	return classificationRule(p.DefaultClass())
}

func discordMediaSets(clients []string) string {
	scope := fmt.Sprintf(" set %s { type ipv4_addr; flags interval;", discordClientsSet)
	if len(clients) > 0 {
		scope += " elements = { " + strings.Join(clients, ", ") + " };"
	}
	return scope + " }\n" + fmt.Sprintf(" set %s { type ipv4_addr . ipv4_addr . inet_service; flags dynamic,timeout; timeout %s; size 512; }\n", discordEndpointsSet, discordEndpointTTL)
}

func discordMediaChains() string {
	// Discord IP Discovery is an IPv4 UDP request whose 74-byte payload
	// starts with a 16-bit type (1) and a 16-bit message length (70).
	// The next socket to the same endpoint can reuse the short-lived entry.
	scope := "  ip saddr @" + discordClientsSet + " meta l4proto udp "
	general := classificationRule(contract.General)
	return " chain discord_media {\n" +
		scope + "udp length 82 @th,64,32 0x00010046 goto discord_discovery\n" +
		scope + discordEndpointKey + " @" + discordEndpointsSet + " " + general +
		"  " + classificationRule(contract.Direct) + " }\n" +
		" chain discord_discovery {\n" +
		fmt.Sprintf("  update @%s { %s timeout %s }\n", discordEndpointsSet, discordEndpointKey, discordEndpointTTL) +
		// Route a matching request even if the bounded set could not learn it.
		"  " + general + " }\n"
}

func discordMediaClientsBatch(clients []string) string {
	batch := "flush set inet flr " + discordClientsSet + "\n"
	if len(clients) > 0 {
		batch += "add element inet flr " + discordClientsSet + " { " + strings.Join(clients, ", ") + " }\n"
	}
	return batch
}
