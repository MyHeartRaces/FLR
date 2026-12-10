package controller

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/MyHeartRaces/FLR/runtime/internal/policy"
)

func stockRoutingAdmin(t *testing.T) *Controller {
	t.Helper()
	c := routingAdmin(t)
	base := filepath.Join(routingImageDir, "policy.json")
	raw, err := os.ReadFile(base)
	if err != nil {
		t.Fatal(err)
	}
	var meta map[string]any
	if err := json.Unmarshal(raw, &meta); err != nil {
		t.Fatal(err)
	}
	meta["stock_profiles"] = true
	raw, err = json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base, raw, 0600); err != nil {
		t.Fatal(err)
	}
	for _, profile := range []struct{ dir, list, host string }{
		{"full-proxy", "direct-essential", "bank.example.com"},
		{"tunnel", "vpn-required", "video.example.com"},
	} {
		rules := map[string]string{
			"local-domains": imageRulesets["local-domains"],
			"local-ips":     imageRulesets["local-ips"],
			profile.list:    fmt.Sprintf(`{"version":3,"rules":[{"domain":[%q]}]}`, profile.host),
		}
		writeRoutingPolicy(t, filepath.Join(routingImageDir, "stock", profile.dir), "public-stock-profile", rules)
	}
	return c
}

func TestStockRoutingProfilesReachLoadAndExport(t *testing.T) {
	c := stockRoutingAdmin(t)
	// Before startup, the read-only API must display the stock Tunnel
	// image on a clean installation as well.
	status := mustRouting(t, c, "routing-policy", map[string]any{"profile": "tunnel"})
	if status["source"] != "image" || status["overlay_error"] != "" {
		t.Fatalf("unexpected stock Tunnel status: %+v", status)
	}
	if err := c.prepareRoutingProfiles(); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		profile, list    string
		bank, video, any policy.Class
	}{
		{policy.ModeSplit, "direct-essential", policy.Direct, policy.General, policy.General},
		{policy.ModeTunnel, "vpn-required", policy.Direct, policy.General, policy.Direct},
	} {
		profile := c.routingProfile(test.profile)
		p, report, err := profile.loadRoutingPolicy()
		if err != nil || report.Source != "image" || report.OverlayError != "" {
			t.Fatalf("load %s: %+v %v", test.profile, report, err)
		}
		for domain, want := range map[string]policy.Class{
			"bank.example.com": test.bank, "video.example.com": test.video, "unlisted.example.com": test.any,
		} {
			if got := p.ClassifyDomain(domain); got != want {
				t.Errorf("%s %s routed %s, want %s", test.profile, domain, got, want)
			}
		}
		raw, _, _, err := profile.routingBundleBytes()
		if err != nil {
			t.Fatal(err)
		}
		var bundle routingBundle
		if err := json.Unmarshal(raw, &bundle); err != nil {
			t.Fatal(err)
		}
		if string(bundle.Rulesets[test.list]) == emptyRoutingRuleset {
			t.Errorf("%s exports the empty neutral list", test.profile)
		}
	}
}

func TestFullProxyMissingExpectedOverlayKeepsNeutralVPN(t *testing.T) {
	c := stockRoutingAdmin(t)
	full := c.routingProfile(policy.ModeSplit)
	writeRoutingPolicy(t, full.overlayDir(), "synthetic-overlay", overlayRulesets(1))
	if err := c.prepareRoutingProfiles(); err != nil {
		t.Fatal(err)
	}
	// An intentional reset enables the firmware defaults. Restoring the
	// owner's backup should then make the overlay required again.
	args := map[string]any{"profile": policy.ModeSplit, "accepted": true}
	mustRouting(t, c, "routing-reset", args)
	p, _, err := full.loadRoutingPolicy()
	if err != nil || p.ClassifyDomain("bank.example.com") != policy.Direct {
		t.Fatalf("reset did not select the stock profile: %v", err)
	}
	mustRouting(t, c, "routing-restore-backup", args)
	if err := os.RemoveAll(full.overlayDir()); err != nil {
		t.Fatal(err)
	}
	p, report, err := full.loadRoutingPolicy()
	if err != nil || report.OverlayError == "" || p.ClassifyDomain("bank.example.com") != policy.General {
		t.Fatalf("lost Full proxy overlay enabled new WAN exceptions: %+v %v", report, err)
	}
}

func TestMissingStockTunnelDoesNotEnableISPDefault(t *testing.T) {
	c := stockRoutingAdmin(t)
	if err := c.prepareRoutingProfiles(); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(routingImageDir, "stock")); err != nil {
		t.Fatal(err)
	}
	p, report, err := c.routingProfile(policy.ModeTunnel).loadRoutingPolicy()
	if err != nil || report.OverlayError == "" || p.IsTunnel() ||
		p.ClassifyDomain("unknown.example.com") != policy.General {
		t.Fatalf("missing stock profile did not preserve VPN routing: %+v %v", report, err)
	}
}

func TestRoutingProfilesKeepIndependentRulesDuringModeChanges(t *testing.T) {
	c := routingAdmin(t)
	writeRoutingPolicy(t, c.routingProfile("").overlayDir(), "synthetic-overlay", overlayRulesets(1))
	add := func(profile, domain, route string) map[string]any {
		args := map[string]any{"profile": profile}
		args["revision"] = mustRouting(t, c, "routing-rules", args)["revision"]
		args["rule"] = map[string]any{"value": domain, "mode": route, "enabled": true}
		return mustRouting(t, c, "routing-rule-add", args)["apply"].(map[string]any)
	}
	old := policy.EmptyCustomRules()
	old.Rules = []policy.CustomRule{{ID: "legacy", Type: policy.RuleDomain, Value: "legacy.example.org", Mode: policy.RuleVPN, Enabled: true}}
	if err := c.routingProfile("").writeCustomRules(old); err != nil {
		t.Fatal(err)
	}
	applied, _, fail := liveRouting(t, c)
	if got := add("split", "full.example.org", "vpn"); got["applied"] != true {
		t.Fatalf("Full proxy was not applied: %v", got)
	}
	if got := add("tunnel", "tunnel.example.org", "vpn"); got["inactive"] != true || len(*applied) != 1 {
		t.Fatalf("inactive edit republished Full proxy: %v, %d publications", got, len(*applied))
	}
	add("tunnel", "direct.example.com", "direct")
	full := mustRouting(t, c, "routing-rules", map[string]any{"profile": "split", "query": "tunnel.example.org"})
	if full["total"] != float64(2) || full["matched"] != float64(0) {
		t.Fatalf("Tunnel edit leaked into Full proxy: %v", full)
	}
	tunnel := mustRouting(t, c, "routing-rules", map[string]any{"profile": "tunnel", "query": "full.example.org"})
	if tunnel["total"] != float64(3) || tunnel["matched"] != float64(0) {
		t.Fatalf("Tunnel lacks its independent seeded rules: %v", tunnel)
	}
	*fail = true
	c.settings.RoutingMode = policy.ModeTunnel
	c.reconcileRoutingMode()
	if c.appliedMode != policy.ModeSplit {
		t.Fatalf("failed switch changed applied mode: %s", c.appliedMode)
	}
	*fail = false
	c.reconcileRoutingMode()
	if c.appliedMode != policy.ModeTunnel {
		t.Fatalf("retry did not switch: %s", c.appliedMode)
	}
	for domain, want := range map[string]policy.Class{
		"example.com": policy.General, "legacy.example.org": policy.General,
		"tunnel.example.org": policy.General, "direct.example.com": policy.Direct,
		"full.example.org": policy.Direct, "router.lan": policy.Local,
	} {
		if got := c.policy.ClassifyDomain(domain); got != want {
			t.Errorf("Tunnel %s = %s, want %s", domain, got, want)
		}
	}
	c.settings.RoutingMode = policy.ModeSplit
	c.reconcileRoutingMode()
	if c.appliedMode != policy.ModeSplit || c.policy.ClassifyDomain("direct.example.com") != policy.General ||
		c.policy.ClassifyIP(netip.MustParseAddr("198.51.100.9")) != policy.Direct {
		t.Fatal("switch back did not restore Full proxy's own policy")
	}
}

func TestRoutingProfileImportStaysBoundToSelectedProfile(t *testing.T) {
	c := routingAdmin(t)
	data := []byte(`{"format":"flr-custom-routing-rules","version":1,"rules":[{"id":"a","value":"imported.example.org","type":"domain","mode":"vpn","enabled":true}]}`)
	sum := sha256.Sum256(data)
	begin := mustRouting(t, c, "routing-import-begin", map[string]any{"profile": "tunnel", "size": len(data), "sha256": hex.EncodeToString(sum[:])})
	stage := begin["staging_id"]
	mustRouting(t, c, "routing-import-chunk", map[string]any{"staging_id": stage, "data": base64.StdEncoding.EncodeToString(data)})
	if _, err := routingCall(t, c, "routing-import-commit", map[string]any{"staging_id": stage, "profile": "split"}); err == nil {
		t.Fatal("commit accepted wrong profile")
	}
	mustRouting(t, c, "routing-import-commit", map[string]any{"staging_id": stage})
	for profile, want := range map[string]float64{"tunnel": 1, "split": 0} {
		got := mustRouting(t, c, "routing-rules", map[string]any{"profile": profile})
		if got["total"] != want {
			t.Errorf("%s imported rules: %v", profile, got)
		}
	}
}

func TestRoutingProfilesRestoreIndependentOverlaysAfterRestart(t *testing.T) {
	c := routingAdmin(t)
	full := c.routingProfile(policy.ModeSplit)
	tunnel := c.routingProfile(policy.ModeTunnel)
	writeRoutingPolicy(t, full.overlayDir(), "synthetic-overlay", overlayRulesets(1))
	if err := c.prepareRoutingProfiles(); err != nil {
		t.Fatal(err)
	}
	initial, _, _, err := tunnel.routingBundleBytes()
	if err != nil {
		t.Fatal(err)
	}
	var bundle routingBundle
	if err := json.Unmarshal(initial, &bundle); err != nil {
		t.Fatal(err)
	}
	bundle.Rulesets["vpn-required"] = json.RawMessage(`{"version":3,"rules":[{"domain_suffix":["protected.example.org"],"ip_cidr":["198.19.0.0/16"]}]}`)
	bundle.CustomRules.Rules = []policy.CustomRule{{ID: "except", Type: policy.RuleCIDR, Value: "198.19.1.0/24", Mode: policy.RuleDirect, Enabled: true}}
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	begin := mustRouting(t, c, "routing-import-begin", map[string]any{"profile": "tunnel", "size": len(raw), "sha256": hex.EncodeToString(sum[:])})
	stage := begin["staging_id"]
	mustRouting(t, c, "routing-import-chunk", map[string]any{"staging_id": stage, "data": base64.StdEncoding.EncodeToString(raw)})
	mustRouting(t, c, "routing-import-commit", map[string]any{"staging_id": stage})
	if _, err := os.Stat(full.overlayBackupDir()); !os.IsNotExist(err) {
		t.Fatalf("Tunnel import changed Full proxy backup: %v", err)
	}
	// A file-only sysupgrade can recreate the Tunnel parent as 0755.
	if err := os.Chmod(tunnel.root(), 0755); err != nil {
		t.Fatal(err)
	}
	viewAfterRestart := func() *policy.Policy {
		t.Helper()
		restarted := New(c.settings)
		restarted.stateDir = c.stateDir
		if err := restarted.prepareRoutingProfiles(); err != nil {
			t.Fatal(err)
		}
		return restarted.viewForMode(policy.ModeTunnel)
	}
	p := viewAfterRestart()
	if p.ClassifyDomain("example.com") != policy.Direct || p.ClassifyDomain("protected.example.org") != policy.General ||
		p.ClassifyIP(netip.MustParseAddr("198.19.1.1")) != policy.Direct || p.ClassifyIP(netip.MustParseAddr("198.19.2.1")) != policy.General {
		t.Fatal("restart lost Tunnel's independent ruleset or direct exception")
	}
	mustRouting(t, c, "routing-restore-backup", map[string]any{"profile": "tunnel", "accepted": true})
	p = viewAfterRestart()
	if p.ClassifyDomain("example.com") != policy.General || p.ClassifyDomain("protected.example.org") != policy.Direct {
		t.Fatal("Tunnel restored the wrong overlay")
	}
}

func TestDamagedTunnelUsesVPNFallbackAndFullProxyRemainsEditable(t *testing.T) {
	c := routingAdmin(t)
	tunnel := c.routingProfile(policy.ModeTunnel)
	writeRoutingPolicy(t, c.routingProfile("").overlayDir(), "synthetic-overlay", overlayRulesets(1))
	if err := c.prepareRoutingProfiles(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tunnel.customRulesPath(), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	view, report, err := tunnel.loadRoutingPolicy()
	if err != nil || report.CustomError == "" || view.DefaultClass() != policy.General ||
		view.ClassifyDomain("example.net") != policy.General || view.ClassifyDomain("router.lan") != policy.Local {
		t.Fatalf("damaged Tunnel profile did not preserve VPN routing and local access: %+v %v", report, err)
	}
	full := mustRouting(t, c, "routing-rules", nil)
	mustRouting(t, c, "routing-rule-add", map[string]any{
		"revision": full["revision"],
		"rule":     map[string]any{"value": "manual.example.org", "mode": "direct", "enabled": true},
	})
}

func TestInterruptedTunnelOverlayKeepsVPNFallback(t *testing.T) {
	breakOverlay := map[string]func(*testing.T, routingProfile){
		"interrupted import": func(t *testing.T, p routingProfile) {
			if err := os.Rename(p.overlayDir(), p.overlayBackupDir()); err != nil {
				t.Fatal(err)
			}
		},
		"interrupted restore": func(t *testing.T, p routingProfile) {
			writeRoutingPolicy(t, p.overlayBackupDir(), "synthetic-backup", imageRulesets)
			if err := os.Rename(p.overlayDir(), filepath.Join(p.root(), ".policy-swap-test")); err != nil {
				t.Fatal(err)
			}
		},
		"incomplete overlay": func(t *testing.T, p routingProfile) {
			if err := os.Remove(filepath.Join(p.overlayDir(), "policy.json")); err != nil {
				t.Fatal(err)
			}
		},
		"missing entire overlay": func(t *testing.T, p routingProfile) {
			if err := os.RemoveAll(p.overlayDir()); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, damage := range breakOverlay {
		t.Run(name, func(t *testing.T) {
			c := routingAdmin(t)
			writeRoutingPolicy(t, c.routingProfile(policy.ModeSplit).overlayDir(), "synthetic-overlay", overlayRulesets(1))
			if err := c.prepareRoutingProfiles(); err != nil {
				t.Fatal(err)
			}
			tunnel := c.routingProfile(policy.ModeTunnel)
			damage(t, tunnel)
			restarted := New(c.settings)
			restarted.stateDir = c.stateDir
			if err := restarted.prepareRoutingProfiles(); err != nil {
				t.Fatal(err)
			}
			view := restarted.viewForMode(policy.ModeTunnel)
			if view.ClassifyDomain("example.com") != policy.General || view.ClassifyDomain("router.lan") != policy.Local {
				t.Fatal("restart sent protected traffic directly or lost local access")
			}
			overview := mustRouting(t, restarted, "routing-policy", map[string]any{"profile": "tunnel"})
			if overview["overlay_error"] == "" || overview["overlay_error"] == nil {
				t.Fatalf("the overview did not report the interrupted policy: %v", overview)
			}
		})
	}
}

func TestInterruptedTunnelBundleKeepsVPNFallback(t *testing.T) {
	c := routingAdmin(t)
	writeRoutingPolicy(t, c.routingProfile(policy.ModeSplit).overlayDir(), "synthetic-overlay", overlayRulesets(1))
	if err := c.prepareRoutingProfiles(); err != nil {
		t.Fatal(err)
	}
	tunnel := c.routingProfile(policy.ModeTunnel)
	candidate := filepath.Join(c.stateDir, "candidate")
	writeRoutingPolicy(t, candidate, "synthetic-candidate", imageRulesets)
	if _, _, err := tunnel.installOverlay(candidate); err != nil {
		t.Fatal(err)
	}
	// The new overlay exists, but its custom rules have not been saved yet.
	restarted := New(c.settings)
	restarted.stateDir = c.stateDir
	if err := restarted.prepareRoutingProfiles(); err != nil {
		t.Fatal(err)
	}
	if got := restarted.viewForMode(policy.ModeTunnel).ClassifyDomain("example.com"); got != policy.General {
		t.Fatalf("interrupted import exposed the new overlay with old rules: %s", got)
	}
}

func TestTunnelBundleRollbackKeepsVPNFallbackWhenRulesMayHaveChanged(t *testing.T) {
	c := routingAdmin(t)
	writeRoutingPolicy(t, c.routingProfile(policy.ModeSplit).overlayDir(), "synthetic-overlay", overlayRulesets(1))
	if err := c.prepareRoutingProfiles(); err != nil {
		t.Fatal(err)
	}
	tunnel := c.routingProfile(policy.ModeTunnel)
	candidate := filepath.Join(c.stateDir, "candidate")
	writeRoutingPolicy(t, candidate, "synthetic-candidate", imageRulesets)
	undo, _, err := tunnel.installOverlay(candidate)
	if err != nil {
		t.Fatal(err)
	}
	rules := policy.EmptyCustomRules()
	rules.Rules = []policy.CustomRule{{ID: "except", Type: policy.RuleDomain, Value: "example.com", Mode: policy.RuleDirect, Enabled: true}}
	if err := tunnel.writeCustomRules(rules); err != nil {
		t.Fatal(err)
	}
	// A custom-rule write can report an error syncing the directory after
	// the new file has already been renamed into place.
	undo()
	view, report, err := tunnel.loadRoutingPolicy()
	if err != nil || report.OverlayError == "" || view.ClassifyDomain("example.com") != policy.General {
		t.Fatalf("the old overlay and newly written rules escaped the VPN fallback: %+v %v", report, err)
	}
}

func TestInterruptedTunnelRestorePreservesBothOverlays(t *testing.T) {
	for _, movedBackup := range []bool{false, true} {
		name := "before publish"
		if movedBackup {
			name = "after publish"
		}
		t.Run(name, func(t *testing.T) {
			c := routingAdmin(t)
			writeRoutingPolicy(t, c.routingProfile(policy.ModeSplit).overlayDir(), "synthetic-overlay", overlayRulesets(1))
			if err := c.prepareRoutingProfiles(); err != nil {
				t.Fatal(err)
			}
			tunnel := c.routingProfile(policy.ModeTunnel)
			writeRoutingPolicy(t, tunnel.overlayBackupDir(), "synthetic-backup", imageRulesets)
			older := tunnel.overlayBackupDir() + ".old"
			writeRoutingPolicy(t, older, "synthetic-older-backup", imageRulesets)
			if err := tunnel.recordPolicySource("pending"); err != nil {
				t.Fatal(err)
			}
			swap := filepath.Join(tunnel.root(), "policy.swap")
			if err := os.Rename(tunnel.overlayDir(), swap); err != nil {
				t.Fatal(err)
			}
			if movedBackup {
				if err := os.Rename(tunnel.overlayBackupDir(), tunnel.overlayDir()); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Join(tunnel.root(), policySourceFile)); err != nil {
					t.Fatal(err)
				}
			}
			restarted := New(c.settings)
			restarted.stateDir = c.stateDir
			if err := restarted.prepareRoutingProfiles(); err != nil {
				t.Fatal(err)
			}
			if got := restarted.viewForMode(policy.ModeTunnel).ClassifyDomain("example.com"); got != policy.General {
				t.Fatalf("interrupted restore classified protected traffic as %s", got)
			}
			for _, dir := range []string{tunnel.overlayDir(), tunnel.overlayBackupDir()} {
				if _, err := policy.Load(dir); err != nil {
					t.Fatalf("overlay lost during recovery: %v", err)
				}
			}
			if exists(swap) {
				t.Fatal("the parked overlay was not recovered")
			}
			if !exists(older) {
				t.Fatal("the older import backup displaced the recovered restore backup")
			}
			mustRouting(t, restarted, "routing-restore-backup", map[string]any{"profile": "tunnel", "accepted": true})
			if tunnel.policySource() != "overlay" {
				t.Fatal("explicit restore did not complete the pending operation")
			}
		})
	}
}

func TestParkedTunnelBackupRecoversWithoutChangingActivePolicy(t *testing.T) {
	for _, source := range []string{"overlay", "pending"} {
		t.Run(source, func(t *testing.T) {
			c := routingAdmin(t)
			if err := c.prepareRoutingProfiles(); err != nil {
				t.Fatal(err)
			}
			tunnel := c.routingProfile(policy.ModeTunnel)
			writeRoutingPolicy(t, tunnel.overlayDir(), "active", imageRulesets)
			writeRoutingPolicy(t, tunnel.overlayBackupDir(), "older", overlayRulesets(1))
			if err := tunnel.recordPolicySource(source); err != nil {
				t.Fatal(err)
			}
			parked := tunnel.overlayBackupDir() + ".old"
			if err := os.Rename(tunnel.overlayBackupDir(), parked); err != nil {
				t.Fatal(err)
			}

			restarted := New(c.settings)
			restarted.stateDir = c.stateDir
			if err := restarted.prepareRoutingProfiles(); err != nil {
				t.Fatal(err)
			}
			if !exists(tunnel.overlayBackupDir()) || exists(parked) {
				t.Fatal("parked backup was not recovered on startup")
			}
			if tunnel.policySource() != source {
				t.Fatal("recovering a backup changed the active policy source")
			}
			want := policy.Direct
			if source == "pending" {
				want = policy.General
			}
			if view := restarted.viewForMode(policy.ModeTunnel); view.ClassifyDomain("example.com") != want || view.ClassifyDomain("router.lan") != policy.Local {
				t.Fatal("recovering a backup changed the active policy or pending fallback")
			}

			mustRouting(t, restarted, "routing-restore-backup", map[string]any{"profile": "tunnel", "accepted": true})
			restored, err := policy.Load(tunnel.overlayDir())
			if err != nil || !restored.IsRequiredVPN("example.com") {
				t.Fatalf("restoring did not activate the older backup: %v", err)
			}
		})
	}
}

func TestOfflineTunnelRestoreRecoversParkedBackup(t *testing.T) {
	c := routingAdmin(t)
	if err := c.prepareRoutingProfiles(); err != nil {
		t.Fatal(err)
	}
	tunnel := c.routingProfile(policy.ModeTunnel)
	writeRoutingPolicy(t, tunnel.overlayBackupDir()+".old", "older", overlayRulesets(1))
	mustRouting(t, c, "routing-restore-backup", map[string]any{"profile": "tunnel", "accepted": true})
	restored, err := policy.Load(tunnel.overlayDir())
	if err != nil || !restored.IsRequiredVPN("example.com") {
		t.Fatalf("offline restore did not recover the parked backup: %v", err)
	}
}

func TestParkedTunnelBackupDoesNotDisplaceNewerBackup(t *testing.T) {
	c := routingAdmin(t)
	if err := c.prepareRoutingProfiles(); err != nil {
		t.Fatal(err)
	}
	tunnel := c.routingProfile(policy.ModeTunnel)
	writeRoutingPolicy(t, tunnel.overlayBackupDir(), "newer", imageRulesets)
	writeRoutingPolicy(t, tunnel.overlayBackupDir()+".old", "older", overlayRulesets(1))
	mustRouting(t, c, "routing-restore-backup", map[string]any{"profile": "tunnel", "accepted": true})
	restored, err := policy.Load(tunnel.overlayDir())
	if err != nil || restored.IsRequiredVPN("example.com") {
		t.Fatalf("restore selected the parked older backup instead of the newer one: %v", err)
	}
}

func TestInvalidParkedTunnelBackupDoesNotBlockRoutingWrites(t *testing.T) {
	for _, kind := range []string{"invalid policy", "symlink root", "symlink ruleset"} {
		t.Run(kind, func(t *testing.T) {
			c := routingAdmin(t)
			if err := c.prepareRoutingProfiles(); err != nil {
				t.Fatal(err)
			}
			tunnel := c.routingProfile(policy.ModeTunnel)
			parked := tunnel.overlayBackupDir() + ".old"
			valid := filepath.Join(c.stateDir, "unrelated-policy")
			writeRoutingPolicy(t, valid, "valid", imageRulesets)
			if kind == "symlink root" {
				if err := os.Symlink(valid, parked); err != nil {
					t.Fatal(err)
				}
			} else {
				writeRoutingPolicy(t, parked, "older", imageRulesets)
				if kind == "invalid policy" {
					if err := os.WriteFile(filepath.Join(parked, "policy.json"), []byte("{}"), 0600); err != nil {
						t.Fatal(err)
					}
				} else {
					name := filepath.Join("rulesets", "local-domains.json")
					if err := os.Remove(filepath.Join(parked, name)); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(filepath.Join(valid, name), filepath.Join(parked, name)); err != nil {
						t.Fatal(err)
					}
				}
			}

			rules := mustRouting(t, c, "routing-rules", map[string]any{"profile": "tunnel"})
			mustRouting(t, c, "routing-rule-add", map[string]any{
				"profile":  "tunnel",
				"revision": rules["revision"],
				"rule":     map[string]any{"value": "rule.example.com", "mode": "vpn", "enabled": true},
			})
			if exists(tunnel.overlayBackupDir()) || !exists(parked) {
				t.Fatal("unsafe parked backup was promoted or removed")
			}
		})
	}
}

func TestTunnelOnlyUsesISPDefaultAfterIntentionalReset(t *testing.T) {
	c := routingAdmin(t)
	writeRoutingPolicy(t, c.routingProfile(policy.ModeSplit).overlayDir(), "synthetic-overlay", overlayRulesets(1))
	if err := c.prepareRoutingProfiles(); err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"profile": "tunnel", "accepted": true}
	check := func(want policy.Class) {
		t.Helper()
		restarted := New(c.settings)
		restarted.stateDir = c.stateDir
		if err := restarted.prepareRoutingProfiles(); err != nil {
			t.Fatal(err)
		}
		if got := restarted.viewForMode(policy.ModeTunnel).ClassifyDomain("example.com"); got != want {
			t.Fatalf("restart classified the domain as %s, want %s", got, want)
		}
	}
	mustRouting(t, c, "routing-reset", args)
	check(policy.Direct)
	mustRouting(t, c, "routing-restore-backup", args)
	check(policy.General)
	// A restore must replace the reset intent before installing an overlay.
	// Otherwise a later loss of the restored policy would activate Direct.
	if err := os.RemoveAll(c.routingProfile(policy.ModeTunnel).overlayDir()); err != nil {
		t.Fatal(err)
	}
	check(policy.General)
}

func TestTunnelWithMissingCustomRulesKeepsVPNFallback(t *testing.T) {
	c := routingAdmin(t)
	if err := c.prepareRoutingProfiles(); err != nil {
		t.Fatal(err)
	}
	tunnel := c.routingProfile(policy.ModeTunnel)
	if err := os.Remove(tunnel.customRulesPath()); err != nil {
		t.Fatal(err)
	}
	view, report, err := tunnel.loadRoutingPolicy()
	if err != nil || report.CustomError == "" || view.ClassifyDomain("example.com") != policy.General {
		t.Fatalf("missing private rules did not preserve VPN routing: %+v %v", report, err)
	}
}

func TestSavedRulesPublishWhenFailedModeSwitchIsCancelled(t *testing.T) {
	for _, from := range []string{policy.ModeSplit, policy.ModeTunnel} {
		t.Run(from, func(t *testing.T) {
			c := routingAdmin(t)
			if err := c.prepareRoutingProfiles(); err != nil {
				t.Fatal(err)
			}
			applied, _, fail := liveRouting(t, c)
			c.settings.RoutingMode = from
			c.reconcileRoutingMode()
			to := policy.ModeTunnel
			if from == to {
				to = policy.ModeSplit
			}
			*fail = true
			c.settings.RoutingMode = to
			c.reconcileRoutingMode()
			if c.appliedMode != from {
				t.Fatal("the failed switch replaced the published mode")
			}
			list := mustRouting(t, c, "routing-rules", map[string]any{"profile": from})
			class, route := policy.Direct, "direct"
			if from == policy.ModeTunnel {
				class, route = policy.General, "vpn"
			}
			mustRouting(t, c, "routing-rule-add", map[string]any{
				"profile": from, "revision": list["revision"],
				"rule": map[string]any{"value": "edited.example.org", "mode": route, "enabled": true},
			})
			*fail = false
			before := len(*applied)
			c.settings.RoutingMode = from
			c.reconcileRoutingMode()
			if len(*applied) != before+1 || c.policy.ClassifyDomain("edited.example.org") != class {
				t.Fatal("returning to the published mode left its saved rules unapplied")
			}
		})
	}
}
