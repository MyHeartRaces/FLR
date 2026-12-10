package controller

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/MyHeartRaces/FLR/runtime/internal/control"
	"github.com/MyHeartRaces/FLR/runtime/internal/policy"
)

func TestDiscordMediaSettingsReconcileAndPersist(t *testing.T) {
	c := connectionAdmin(t)
	c.settings.Options.DiscordMediaLAN = nil
	base, err := policy.Load("../policy/testdata/split")
	if err != nil {
		t.Fatal(err)
	}
	c.live = true
	c.settings.RoutingMode = policy.ModeTunnel
	c.basePolicy, c.policy, c.appliedMode = base, base.ForTunnelProfile(), policy.ModeTunnel
	c.tunnelPolicy = c.policy
	var applied [][]string
	c.applyRoutingPolicy = func(*policy.Policy) error {
		applied = append(applied, c.settings.Options.DiscordMediaClients)
		return nil
	}
	patch := func(value string) error {
		_, err := c.HandleAPI(control.APIRequest{Operation: "settings", Settings: json.RawMessage(`{"discord_media_clients":` + value + `}`)})
		return err
	}
	if err := patch(`["10.240.5.20"]`); err != nil {
		t.Fatal(err)
	}
	stored, err := readSettingsAt(c.stateDir)
	if err != nil || !slices.Equal(stored.Options.DiscordMediaClients, []string{"10.240.5.20"}) {
		t.Fatalf("Discord scope did not survive reloading settings: %v", err)
	}
	c.reconcileRoutingMode()
	if len(applied) != 1 || !slices.Equal(applied[0], stored.Options.DiscordMediaClients) {
		t.Fatal("live Tunnel did not reapply the new source scope")
	}
	for _, invalid := range []string{`null`, `["10.240.5.20", "10.240.5.20"]`, `["198.51.100.10"]`} {
		if err := patch(invalid); err == nil || !slices.Equal(c.settings.Options.DiscordMediaClients, stored.Options.DiscordMediaClients) {
			t.Fatalf("invalid Discord source scope changed settings: %s", invalid)
		}
	}
	if err := patch(`[]`); err != nil {
		t.Fatal(err)
	}
	c.reconcileRoutingMode()
	if len(applied) != 2 || len(applied[1]) != 0 {
		t.Fatal("live Tunnel did not clear the source scope")
	}
	serialized, err := json.Marshal(c.settings)
	if err != nil || strings.Contains(string(serialized), "discord_media_clients") {
		t.Fatalf("disabled Discord scope should be omitted from stored settings: %v", err)
	}
}

func TestDiscordMediaDefaultsOnlyForFreshSettings(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	fresh, err := readSettingsAt(dir)
	if err != nil || !fresh.Options.DiscordMediaWholeLAN() || len(fresh.Options.DiscordMediaClients) != 0 {
		t.Fatalf("fresh settings did not default to the whole LAN: %v", err)
	}
	if err := migrateState(dir); err != nil {
		t.Fatal(err)
	}
	stored, err := readSettingsAt(dir)
	if err != nil || !stored.Options.DiscordMediaWholeLAN() {
		t.Fatalf("fresh default did not survive initialization: %v", err)
	}
	for _, test := range []struct {
		name, discordFields string
		wholeLAN            bool
		clients             []string
	}{
		{name: "legacy or disabled"},
		{name: "explicitly disabled", discordFields: `,"discord_media_lan":false,"discord_media_clients":[]`},
		{name: "selected devices", discordFields: `,"discord_media_clients":["10.240.5.20"]`, clients: []string{"10.240.5.20"}},
		{name: "whole LAN", discordFields: `,"discord_media_lan":true,"discord_media_clients":["10.240.5.20"]`, wholeLAN: true, clients: []string{"10.240.5.20"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := []byte(`{"version":1,"routing_mode":"tunnel","options":{"lan":"br-lan","wan":"eth1","selection":{"general":"down","games":"down"}` + test.discordFields + `},"dns_port":"1054","local_dns_port":"53"}`)
			settings, err := DecodeSettings(raw)
			if err != nil || settings.Options.DiscordMediaWholeLAN() != test.wholeLAN || !slices.Equal(settings.Options.DiscordMediaClients, test.clients) {
				t.Fatalf("saved Discord scope changed: %+v %v", settings.Options, err)
			}
		})
	}
}

func TestDiscordMediaSettingsExposeDisabledState(t *testing.T) {
	c := connectionAdmin(t)
	result, err := c.HandleAPI(control.APIRequest{Operation: "settings", Settings: json.RawMessage(`{"discord_media_lan":false,"discord_media_clients":[]}`)})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"discord_media_lan":false`) || !strings.Contains(string(raw), `"discord_media_clients":[]`) {
		t.Fatal("settings response did not expose a disabled Discord scope")
	}
	if _, err := c.HandleAPI(control.APIRequest{Operation: "settings", Settings: json.RawMessage(`{"discord_media_lan":null}`)}); err == nil {
		t.Fatal("accepted null as a valid Discord LAN preference")
	}
}

func TestDiscordMediaLANSettingsReconcileAndPersist(t *testing.T) {
	c := connectionAdmin(t)
	base, err := policy.Load("../policy/testdata/split")
	if err != nil {
		t.Fatal(err)
	}
	c.live = true
	c.settings.RoutingMode = policy.ModeTunnel
	c.basePolicy, c.policy, c.appliedMode = base, base.ForTunnelProfile(), policy.ModeTunnel
	c.tunnelPolicy = c.policy
	c.settings.Options.DiscordMediaLAN = nil
	c.settings.Options.DiscordMediaClients = []string{"10.240.5.20"}
	var applied []bool
	c.applyRoutingPolicy = func(*policy.Policy) error {
		applied = append(applied, c.settings.Options.DiscordMediaWholeLAN())
		return nil
	}
	for _, enabled := range []bool{true, false} {
		patch, err := json.Marshal(map[string]bool{"discord_media_lan": enabled})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.HandleAPI(control.APIRequest{Operation: "settings", Settings: patch}); err != nil {
			t.Fatal(err)
		}
		c.reconcileRoutingMode()
		stored, err := readSettingsAt(c.stateDir)
		if err != nil || stored.Options.DiscordMediaWholeLAN() != enabled || !slices.Equal(stored.Options.DiscordMediaClients, []string{"10.240.5.20"}) {
			t.Fatalf("whole-LAN scope did not survive reloading or did not retain the per-device scope: %v", err)
		}
	}
	if !slices.Equal(applied, []bool{true, false}) {
		t.Fatalf("live Tunnel did not apply whole-LAN activation and removal: %v", applied)
	}
	serialized, err := json.Marshal(c.settings)
	if err != nil || strings.Contains(string(serialized), "discord_media_lan") {
		t.Fatalf("disabled whole-LAN scope should be omitted from stored settings: %v", err)
	}
}
