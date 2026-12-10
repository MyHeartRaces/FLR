package controller

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/MyHeartRaces/FLR/runtime/internal/control"
)

func TestDailySpeedWindowAndPersistentClaim(t *testing.T) {
	zone := time.FixedZone("test router", 3*60*60)
	date := func(hour, minute int) time.Time { return time.Date(2026, 12, 10, hour, minute, 0, 0, zone) }
	file := filepath.Join(t.TempDir(), "state", "daily-speed.json")
	state, err := readDailySpeedState(file)
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := state.claim(file, date(5, 59)); claimed || err != nil {
		t.Fatalf("before the local window: claimed %v, error %v", claimed, err)
	}
	if claimed, err := state.claim(file, date(6, 1)); !claimed || err != nil {
		t.Fatalf("inside the local window: claimed %v, error %v", claimed, err)
	}
	restarted, err := readDailySpeedState(file)
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := restarted.claim(file, date(6, 59)); claimed || err != nil {
		t.Fatalf("second claim after restart: claimed %v, error %v", claimed, err)
	}
	if claimed, err := restarted.claim(file, date(7, 0).AddDate(0, 0, 1)); claimed || err != nil {
		t.Fatalf("after the local window: claimed %v, error %v", claimed, err)
	}
	if claimed, err := restarted.claim(file, date(6, 0).AddDate(0, 0, 1)); !claimed || err != nil {
		t.Fatalf("new local day: claimed %v, error %v", claimed, err)
	}
}

func TestDailySpeedSettingOptInKeepsSelection(t *testing.T) {
	c := connectionAdmin(t)
	selection := c.Status().Requested
	before := c.choiceEpoch
	setting := func() bool {
		value, err := c.HandleAPI(control.APIRequest{Operation: "settings"})
		if err != nil {
			t.Fatal(err)
		}
		return *value.(Settings).DailySpeedTest
	}
	if setting() {
		t.Fatal("daily speed tests must be off by default")
	}
	for _, enabled := range []bool{true, false} {
		patch, _ := json.Marshal(map[string]bool{"daily_speed_test": enabled})
		if _, err := c.HandleAPI(control.APIRequest{Operation: "settings", Settings: patch}); err != nil {
			t.Fatal(err)
		}
		if setting() != enabled || c.Status().Requested != selection || c.choiceEpoch != before {
			t.Fatal("speed setting failed to save or changed the connection selection")
		}
	}
}

func TestDailySpeedLeavesInactiveAWGUnmeasured(t *testing.T) {
	c := connectionProbeAdmin(t, nil)
	c.vpnStarted = true
	if _, err := c.HandleAPI(control.APIRequest{Operation: "settings", Settings: json.RawMessage(`{"daily_speed_test":true}`)}); err != nil {
		t.Fatal(err)
	}
	if c.dailySpeedReady() {
		t.Fatal("daily sweep could consume its daily claim before the first carrier round")
	}
	before := c.Status().Requested
	for _, item := range c.connections.Summaries() {
		if item.Family == "awg" {
			result := c.measureDailySpeed(c.ctx, item)
			if result.Reason != "no-isolated-path" || result.DownloadMbps != 0 || c.Status().Requested != before {
				t.Fatal("inactive AWG was measured or changed the connection selection", result)
			}
			return
		}
	}
	t.Fatal("missing AWG fixture")
}
