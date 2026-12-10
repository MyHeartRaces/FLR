package policy

import (
	"net/netip"
	"path/filepath"
	"testing"
)

func TestShippedStockRoutingProfiles(t *testing.T) {
	image := filepath.Join("..", "..", "..", "policy")
	for _, profile := range []struct {
		mode    string
		domains map[string]Class
	}{
		{ModeSplit, map[string]Class{
			"www.gosuslugi.ru": Direct, "lkfl2.nalog.ru": Direct,
			"sberbank.ru": Direct, "api.ipify.org": General,
			"unlisted.example.ru": General, "www.example.org": General, "router.lan": Local,
		}},
		{ModeTunnel, map[string]Class{
			"gateway.discord.gg": General, "api.telegram.org": General,
			"scontent.cdninstagram.com": General, "pbs.twimg.com": General,
			"manifest.googlevideo.com": General, "www.pathofexile.com": General,
			"poe.ninja": General, "www.filterblade.xyz": General, "poe2db.tw": General,
			"worldofwarcraft.blizzard.com": General, "account.battle.net": General,
			"www.wowhead.com": General, "www.warcraftlogs.com": General, "raider.io": General,
			"account.apple.com": General, "ws.chatgpt.com": General,
			"signal.org": General, "www.dw.com": General,
			"unlisted.example.ru": Direct, "www.example.org": Direct, "router.lan": Local,
			"ordinary.googleapis.com": Direct, "unrelated.akamaihd.net": Direct,
			"unlisted.battle.net": Direct,
		}},
	} {
		p, _, report, err := LoadStockAt(filepath.Join(t.TempDir(), "overlay"), image, profile.mode, false)
		if err != nil || report != nil {
			t.Fatalf("load shipped %s policy: %v %v", profile.mode, report, err)
		}
		if profile.mode == ModeTunnel {
			p = p.ForTunnelProfile()
			if got := p.ClassifyIP(netip.MustParseAddr("149.154.167.50")); got != General {
				t.Errorf("Telegram data center routed %s, want VPN", got)
			}
			if got := p.ClassifyIP(netip.MustParseAddr("8.8.8.8")); got != Direct {
				t.Errorf("unlisted address routed %s, want ISP", got)
			}
		}
		for domain, want := range profile.domains {
			if got := p.ClassifyDomain(domain); got != want {
				t.Errorf("%s %s routed %s, want %s", profile.mode, domain, got, want)
			}
		}
	}
}
