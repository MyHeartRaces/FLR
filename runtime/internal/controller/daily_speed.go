package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/MyHeartRaces/FLR/runtime/internal/connection"
	"github.com/MyHeartRaces/FLR/runtime/internal/contract"
	"github.com/MyHeartRaces/FLR/runtime/internal/policy"
	"github.com/MyHeartRaces/FLR/runtime/internal/privatefile"
	"github.com/MyHeartRaces/FLR/runtime/internal/profile"
	"github.com/MyHeartRaces/FLR/runtime/internal/transport"
)

const dailySpeedFile = "daily-speed.json"

// Only the saved connection ID, revision, and measurement are persisted.
type dailySpeedResult struct {
	Revision     string    `json:"revision"`
	At           time.Time `json:"at"`
	DownloadMbps float64   `json:"download_mbps,omitempty"`
	Reason       string    `json:"reason,omitempty"`
}

type dailySpeedState struct {
	Day     string                      `json:"day"`
	Results map[string]dailySpeedResult `json:"results"`
}

func readDailySpeedState(path string) (dailySpeedState, error) {
	state := dailySpeedState{Results: make(map[string]dailySpeedResult)}
	raw, err := privatefile.Read(path, 64*1024)
	if os.IsNotExist(err) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		return state, fmt.Errorf("invalid daily speed checkpoint")
	}
	if _, err := time.Parse(time.DateOnly, state.Day); err != nil || len(state.Results) > profile.MaxProfiles {
		return state, fmt.Errorf("invalid daily speed checkpoint")
	}
	if state.Results == nil {
		state.Results = make(map[string]dailySpeedResult)
	}
	return state, nil
}

func (s *dailySpeedState) save(path string) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return privatefile.Write(path, raw)
}

func (s *dailySpeedState) claim(path string, now time.Time) (bool, error) {
	day := now.Format(time.DateOnly)
	if now.Year() < 2020 || now.Hour() != 6 || day <= s.Day {
		return false, nil
	}
	// Claim before any network I/O so a restart or backward clock adjustment
	// cannot repeat a day's traffic. An interrupted sweep keeps older results.
	next := dailySpeedState{Day: day, Results: s.Results}
	if err := next.save(path); err != nil {
		return false, err
	}
	s.Day = day
	return true, nil
}

func speedRouterTime(ctx context.Context) (time.Time, error) {
	// OpenWrt's date honors the router's POSIX timezone in /etc/TZ, even on
	// images where Go cannot find an IANA zone at /etc/localtime.
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	const layout = "2006-01-02T15:04:05-0700"
	raw, err := exec.CommandContext(ctx, "/bin/date", "+%Y-%m-%dT%H:%M:%S%z").Output()
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse(layout, strings.TrimSpace(string(raw)))
}

func (c *Controller) dailySpeedEnabled() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.settings.Version == 2 && c.settings.DailySpeedTest != nil && *c.settings.DailySpeedTest
}

func (c *Controller) dailySpeedReady() bool {
	c.adminMu.Lock()
	defer c.adminMu.Unlock()
	if !c.dailySpeedEnabled() {
		return false
	}
	if !c.settings.Enabled || c.settings.EffectiveRoutingMode() == policy.ModeDirect {
		return true
	}
	// Do not consume the daily claim while the router is still starting its
	// first carrier round after a reboot in the scheduled window.
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.vpnStarted && c.transportState.Generation == c.choiceEpoch
}

func (c *Controller) runDailySpeedTests(ctx context.Context) {
	path := filepath.Join(c.stateDir, dailySpeedFile)
	state, err := readDailySpeedState(path)
	if err != nil {
		return
	}
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if c.dailySpeedReady() {
			if now, err := speedRouterTime(ctx); err == nil {
				if claimed, err := state.claim(path, now); err == nil && claimed {
					end := time.Date(now.Year(), now.Month(), now.Day(), 7, 0, 0, 0, now.Location())
					sweep, cancel := context.WithDeadline(ctx, end)
					c.dailySpeedSweep(sweep, &state)
					cancel()
					_ = state.save(path)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (c *Controller) dailySpeedSweep(ctx context.Context, state *dailySpeedState) {
	c.adminMu.Lock()
	if c.connections == nil {
		c.adminMu.Unlock()
		return
	}
	items := c.connections.Summaries()
	c.adminMu.Unlock()
	latest := make(map[string]dailySpeedResult, len(items))
	for _, item := range items {
		if old, ok := state.Results[item.ID]; ok && old.Revision == item.Revision {
			latest[item.ID] = old
		}
		if ctx.Err() != nil || !c.dailySpeedEnabled() {
			continue
		}
		latest[item.ID] = c.measureDailySpeed(ctx, item)
	}
	state.Results = latest
}

type dailySpeedTarget struct {
	manager *transport.Manager
	profile *profile.Profile
	wan     string
	epoch   uint64
	reason  string
}

func (c *Controller) dailySpeedTarget(item connection.Summary) dailySpeedTarget {
	c.adminMu.Lock()
	defer c.adminMu.Unlock()
	if !c.dailySpeedEnabled() || !c.vpnStarted || !c.settings.Enabled || c.settings.EffectiveRoutingMode() == policy.ModeDirect || c.transports == nil || c.connections == nil {
		return dailySpeedTarget{reason: "vpn-inactive"}
	}
	if c.testStatus != nil && c.testStatus.Pending {
		return dailySpeedTarget{reason: "manual-test"}
	}
	for _, saved := range c.connections.Connections {
		if saved.ID != item.ID || saved.Revision != item.Revision {
			continue
		}
		if !saved.Enabled {
			return dailySpeedTarget{reason: "disabled"}
		}
		if c.connectionAvailability(saved) != "" {
			return dailySpeedTarget{reason: "unavailable"}
		}
		return dailySpeedTarget{manager: c.transports, profile: saved.Clone().Profile, wan: c.settings.Options.WAN, epoch: c.choiceEpoch}
	}
	return dailySpeedTarget{reason: "changed"}
}

func (c *Controller) measureDailySpeed(ctx context.Context, item connection.Summary) dailySpeedResult {
	result := dailySpeedResult{Revision: item.Revision, At: time.Now().UTC()}
	target := c.dailySpeedTarget(item)
	if target.reason != "" {
		result.Reason = target.reason
		return result
	}
	channel, stamp := target.manager.SpeedTestOwner(item.ID, item.Revision)
	var isolated *profile.Profile
	if channel == contract.Down {
		if item.Family != "hy2" || target.profile == nil || target.profile.Engine != "sing-box" {
			result.Reason = "no-isolated-path"
			return result
		}
		channel, isolated = contract.Gecko, target.profile
	}
	mbps, err := transport.MeasureDownload(ctx, channel, isolated, target.wan)
	current := c.dailySpeedTarget(item)
	if current.manager != target.manager || current.epoch != target.epoch || current.wan != target.wan {
		result.Reason = "changed"
		return result
	}
	if isolated == nil {
		after, currentStamp := target.manager.SpeedTestOwner(item.ID, item.Revision)
		if after != channel || stamp != currentStamp {
			result.Reason = "changed"
			return result
		}
	}
	if err != nil {
		result.Reason = "transfer-failed"
		return result
	}
	result.DownloadMbps = mbps
	return result
}

func (c *Controller) dailySpeedResults() map[string]dailySpeedResult {
	results := map[string]dailySpeedResult{}
	state, err := readDailySpeedState(filepath.Join(c.stateDir, dailySpeedFile))
	if err != nil {
		return results
	}
	for _, item := range c.connections.Connections {
		if result, ok := state.Results[item.ID]; ok && result.Revision == item.Revision {
			results[item.ID] = result
		}
	}
	return results
}
