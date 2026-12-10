package controller

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/MyHeartRaces/FLR/runtime/internal/policy"
	"github.com/MyHeartRaces/FLR/runtime/internal/privatefile"
)

const (
	tunnelProfileDir    = "routing-tunnel"
	policySourceFile    = "policy.source"
	tunnelPolicySwapDir = "policy.swap"
)

// Keep the Full proxy layout readable by old firmware. Tunnel has its own
// overlay, backup and custom rules under a single private directory.
type routingProfile struct {
	*Controller
	name string
}

func validRoutingProfile(name string) bool {
	return name == "" || name == policy.ModeSplit || name == policy.ModeTunnel
}

func (c *Controller) routingProfile(name string) routingProfile {
	if name == "" {
		name = policy.ModeSplit
	}
	return routingProfile{c, name}
}

func profileForMode(mode string) string {
	switch mode {
	case policy.ModeDirect, policy.ModeTunnel:
		return mode
	default:
		return policy.ModeSplit
	}
}

func (r routingProfile) root() string {
	if r.name == policy.ModeTunnel {
		return filepath.Join(r.stateDir, tunnelProfileDir)
	}
	return r.stateDir
}

func (r routingProfile) unseededTunnel() bool {
	if r.name != policy.ModeTunnel {
		return false
	}
	_, err := os.Lstat(r.root())
	return os.IsNotExist(err)
}

func (r routingProfile) policySourcePath() string {
	return filepath.Join(r.root(), policySourceFile)
}

func (r routingProfile) policySource() string {
	raw, err := privatefile.Read(r.policySourcePath(), len("overlay\n"))
	if err != nil {
		return ""
	}
	switch string(raw) {
	case "image\n":
		return "image"
	case "overlay\n":
		return "overlay"
	case "pending\n":
		return "pending"
	default:
		return ""
	}
}

func (r routingProfile) recordPolicySource(source string) error {
	if err := privatefile.Write(r.policySourcePath(), []byte(source+"\n")); err != nil {
		return fmt.Errorf("cannot save the routing policy source: %w", err)
	}
	return nil
}

func (r routingProfile) finishPolicySource(source string) error {
	if err := privatefile.SyncDir(r.root()); err != nil {
		return err
	}
	return r.recordPolicySource(source)
}

// Recover the overlay parked by an interrupted restore. Leave the source
// pending so a reboot cannot activate a partially restored profile.
func (r routingProfile) recoverPolicySwap() error {
	swap := filepath.Join(r.root(), tunnelPolicySwapDir)
	info, err := os.Lstat(swap)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.IsDir() {
		return fmt.Errorf("parked Tunnel policy must be a directory")
	}
	dest := r.overlayDir()
	if exists(dest) {
		dest = r.overlayBackupDir()
		if exists(dest) {
			return fmt.Errorf("both Tunnel overlays exist; cannot recover the parked policy")
		}
	}
	if err := r.recordPolicySource("pending"); err != nil {
		return err
	}
	if err := os.Rename(swap, dest); err != nil {
		return fmt.Errorf("cannot recover the parked Tunnel policy: %w", err)
	}
	return privatefile.SyncDir(r.root())
}

// An interrupted import may have parked the previous backup without leaving
// a newer backup. Return that backup to its usual slot without publishing any
// routing change or clearing the pending source marker.
func (r routingProfile) recoverOldPolicyBackup() error {
	backup := r.overlayBackupDir()
	if _, err := os.Lstat(backup); !os.IsNotExist(err) {
		return err
	}
	old := backup + ".old"
	info, err := os.Lstat(old)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.IsDir() {
		return fmt.Errorf("parked Tunnel backup must be a directory")
	}
	rulesets := filepath.Join(old, "rulesets")
	if info, err := os.Lstat(rulesets); err != nil || !info.IsDir() {
		return fmt.Errorf("parked Tunnel backup must contain a ruleset directory")
	}
	paths := []string{filepath.Join(old, "policy.json")}
	for _, name := range policy.RulesetNames() {
		paths = append(paths, filepath.Join(rulesets, name+".json"))
	}
	for _, path := range paths {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > policy.MaxPolicyFileBytes {
			return fmt.Errorf("parked Tunnel backup contains a missing or invalid policy file")
		}
	}
	if _, err := policy.Load(old); err != nil {
		return fmt.Errorf("parked Tunnel backup policy rejected")
	}
	if err := os.Rename(old, backup); err != nil {
		return fmt.Errorf("cannot recover the parked Tunnel backup: %w", err)
	}
	return privatefile.SyncDir(r.root())
}

func (r routingProfile) excludedFromSeed(name string) bool {
	return r.unseededTunnel() && !policy.ActiveInMode(name, policy.ModeTunnel)
}

func (r routingProfile) revision(rules *policy.CustomRules) string {
	if r.name == policy.ModeTunnel {
		return r.name + ":" + rules.Revision()
	}
	return rules.Revision()
}

func legacyTunnelRules(rules *policy.CustomRules) *policy.CustomRules {
	out := policy.EmptyCustomRules()
	for _, rule := range rules.Rules {
		if rule.Mode == policy.RuleVPN {
			out.Rules = append(out.Rules, rule)
		}
	}
	return out
}

const emptyRoutingRuleset = `{"version":3,"rules":[]}`

// Snapshot the rules that actually took effect in legacy Tunnel. The guarded
// atomic rename publishes the complete profile once and survives a restart.
// Full proxy writes take this snapshot before touching their own files.
func (c *Controller) seedTunnelProfile() error {
	tunnel := c.routingProfile(policy.ModeTunnel)
	if !tunnel.unseededTunnel() {
		if err := privatefile.SafePath(tunnel.root()); err != nil {
			return err
		}
		info, err := os.Stat(tunnel.root())
		if err != nil || !info.IsDir() {
			return fmt.Errorf("Tunnel routing profile must be a private directory")
		}
		// Sysupgrade preserves files and may recreate their parent with
		// its extraction umask. Keep this repair separate from rollback.
		if info.Mode().Perm() != 0700 {
			return os.Chmod(tunnel.root(), 0700)
		}
		return nil
	}
	full := c.routingProfile(policy.ModeSplit)
	_, dir, overlayErr, err := full.loadProfilePolicy(policy.ModeFull)
	if err != nil {
		return err
	}
	oldRules, _ := full.readCustomRules() // legacy runtime already ignored malformed files
	stage, err := os.MkdirTemp(c.stateDir, ".routing-tunnel-")
	if err != nil {
		return fmt.Errorf("cannot stage Tunnel routing profile: %w", err)
	}
	defer os.RemoveAll(stage)
	source := full.sourceName(dir)
	if source == "overlay" {
		dest := filepath.Join(stage, "policy")
		raw, err := os.ReadFile(filepath.Join(dir, "policy.json"))
		if err != nil {
			return err
		}
		if err := privatefile.Write(filepath.Join(dest, "policy.json"), raw); err != nil {
			return err
		}
		for _, name := range policy.RulesetNames() {
			raw := []byte(emptyRoutingRuleset)
			if policy.ActiveInMode(name, policy.ModeTunnel) {
				raw, err = os.ReadFile(filepath.Join(dir, "rulesets", name+".json"))
				if err != nil {
					return err
				}
			}
			if err := privatefile.Write(filepath.Join(dest, "rulesets", name+".json"), raw); err != nil {
				return err
			}
		}
		if _, err := policy.Load(dest); err != nil {
			return fmt.Errorf("initial Tunnel policy rejected: %w", err)
		}
		if err := privatefile.SyncDir(dest); err != nil {
			return err
		}
	}
	if err := writeCustomRulesAt(filepath.Join(stage, customRulesFile), legacyTunnelRules(oldRules)); err != nil {
		return err
	}
	// Copy the intentional use of the image only when there was no broken
	// legacy overlay. The marker is durable before the profile is published.
	if overlayErr == nil {
		if err := privatefile.Write(filepath.Join(stage, policySourceFile), []byte(source+"\n")); err != nil {
			return err
		}
	}
	if err := os.Rename(stage, tunnel.root()); err != nil {
		return fmt.Errorf("cannot publish Tunnel routing profile: %w", err)
	}
	return privatefile.SyncDir(c.stateDir)
}

// Prepare before any routing write, including while the controller is offline.
// Startup also calls this before serving requests or switching modes.
func (c *Controller) prepareRoutingProfiles() error {
	full := c.routingProfile(policy.ModeSplit)
	source := full.policySource()
	if (source == "image" || (source == "" && !exists(full.policySourcePath()))) && exists(full.overlayDir()) {
		if err := full.recordPolicySource("overlay"); err != nil {
			return err
		}
	}
	if err := c.seedTunnelProfile(); err != nil {
		return fmt.Errorf("cannot initialize independent routing profiles: %w", err)
	}
	tunnel := c.routingProfile(policy.ModeTunnel)
	if err := tunnel.recoverPolicySwap(); err != nil {
		return err
	}
	if err := tunnel.recoverOldPolicyBackup(); err != nil {
		fmt.Fprintln(os.Stderr, "Tunnel routing:", err)
	}
	if c.tunnelPolicy == nil {
		p, report, err := tunnel.loadRoutingPolicy()
		if err != nil {
			return err
		}
		c.tunnelPolicy = p
		for _, message := range []string{report.OverlayError, report.CustomError} {
			if message != "" {
				fmt.Fprintln(os.Stderr, "Tunnel routing:", message)
			}
		}
	}
	return nil
}

// Full proxy writes create the initial snapshot before changing legacy files.
// Once Tunnel has its own directory, its state cannot block Full proxy edits.
func (r routingProfile) prepareWrite() error {
	if r.name == policy.ModeTunnel || r.routingProfile(policy.ModeTunnel).unseededTunnel() {
		return r.prepareRoutingProfiles()
	}
	return nil
}

func (c *Controller) viewForMode(mode string) *policy.Policy {
	if mode == policy.ModeTunnel && c.tunnelPolicy != nil {
		return c.tunnelPolicy
	}
	return c.basePolicy.ForMode(mode)
}
