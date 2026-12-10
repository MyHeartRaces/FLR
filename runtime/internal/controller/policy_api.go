package controller

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/MyHeartRaces/FLR/runtime/internal/control"
	"github.com/MyHeartRaces/FLR/runtime/internal/policy"
	"github.com/MyHeartRaces/FLR/runtime/internal/privatefile"
)

// Routing policy API (docs/ROUTER-API.md, "Routing policy"). It shows the
// installed policy (the image default or the owner's private overlay), keeps
// the owner's custom rules in <state>/custom-rules.json, imports and exports
// the whole routing configuration in chunks that fit the LuCI request limit,
// and applies every change live through the routing-mode reconcile path:
// effective policy = installed policy + custom rules, rendered into the
// static nft sets and handed to the DNS broker. Only new flows are
// classified, so no established session changes channel and the VPN is not
// restarted.

var (
	// routingImageDir and routingStagingRoot are replaced in tests.
	routingImageDir    = policy.ImageDir
	routingStagingRoot = "/var/run/flr-runtime/routing-import"
)

const (
	customRulesFile      = "custom-rules.json"
	overlayBackupName    = "policy.backup"
	routingBundleFormat  = "flr-routing-bundle"
	routingBundleVersion = 1
	maxRoutingBundle     = 16 << 20
	routingChunkBytes    = 32 << 10
	maxRoutingPage       = 200
	routingStagingTTL    = time.Hour
	maxCustomRulesBytes  = 1 << 20
)

var (
	stagingIDRE = regexp.MustCompile(`^[0-9a-f]{16}$`)
	sha256RE    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	ruleIDArgRE = regexp.MustCompile(`^[a-z0-9_-]{1,40}$`)
)

// routingState is what the controller knows about the routing configuration
// it runs. Guarded by adminMu.
type routingState struct {
	lastApply    time.Time
	lastSource   string
	exportKey    string
	exportData   []byte
	exportSum    string
	exportSource string
	// installedKey caches which directory LoadInstalled would use, keyed by
	// routingFingerprint, so reads do not reload a large overlay each time.
	installedKey string
	installedDir string
	overlayLoad  string
}

type routingArgs struct {
	Profile  string             `json:"profile,omitempty"`
	Ruleset  string             `json:"ruleset,omitempty"`
	Query    string             `json:"query,omitempty"`
	Offset   int64              `json:"offset,omitempty"`
	Limit    int                `json:"limit,omitempty"`
	ID       string             `json:"id,omitempty"`
	Revision string             `json:"revision,omitempty"`
	Rule     *policy.CustomRule `json:"rule,omitempty"`
	Size     int64              `json:"size,omitempty"`
	SHA256   string             `json:"sha256,omitempty"`
	Staging  string             `json:"staging_id,omitempty"`
	Data     string             `json:"data,omitempty"`
	Accepted bool               `json:"accepted,omitempty"`
	// RoscomVPN import (roscomvpn_api.go).
	URL    string `json:"url,omitempty"`
	DryRun bool   `json:"dry_run,omitempty"`
}

// routingBundle is the import/export document. A bundle may carry the policy
// (policy.json and every ruleset), the custom rules, or both.
type routingBundle struct {
	Format      string                     `json:"format"`
	Version     int                        `json:"version"`
	Source      string                     `json:"source,omitempty"`
	Policy      json.RawMessage            `json:"policy,omitempty"`
	Rulesets    map[string]json.RawMessage `json:"rulesets,omitempty"`
	CustomRules *policy.CustomRules        `json:"custom_rules,omitempty"`
}

type routingApply struct {
	Applied      bool   `json:"applied"`
	Pending      string `json:"pending,omitempty"`
	Profile      string `json:"profile"`
	Inactive     bool   `json:"inactive,omitempty"`
	Source       string `json:"source"`
	Mode         string `json:"mode"`
	OverlayError string `json:"overlay_error,omitempty"`
	CustomError  string `json:"custom_rules_error,omitempty"`
}

type stagingMeta struct {
	Size    int64     `json:"size"`
	SHA256  string    `json:"sha256"`
	Created time.Time `json:"created"`
	Profile string    `json:"profile,omitempty"`
}

// decodeRoutingJSON is strict: no duplicate keys, no unknown fields, no
// trailing data.
func decodeRoutingJSON(raw []byte, v any) error {
	if e := control.CheckJSON(raw); e != nil {
		return e
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return fmt.Errorf("invalid JSON (%v)", e)
	}
	var extra any
	if e := d.Decode(&extra); e != io.EOF {
		return fmt.Errorf("trailing JSON data")
	}
	return nil
}

func (c routingProfile) overlayDir() string       { return filepath.Join(c.root(), "policy") }
func (c routingProfile) overlayBackupDir() string { return filepath.Join(c.root(), overlayBackupName) }
func (c routingProfile) customRulesPath() string  { return filepath.Join(c.root(), customRulesFile) }

func (c routingProfile) sourceName(dir string) string {
	if dir == routingImageDir || dir == policy.StockDir(routingImageDir, c.name) {
		return "image"
	}
	return "overlay"
}

func errText(e error) string {
	if e == nil {
		return ""
	}
	return e.Error()
}

func exists(path string) bool { _, e := os.Lstat(path); return e == nil }

// readCustomRulesAt returns the stored rules, or the empty list when none are
// stored. Initialized Tunnel profiles always have their own rules file.
func readCustomRulesAt(dir string, required bool) (*policy.CustomRules, error) {
	path := filepath.Join(dir, customRulesFile)
	if _, e := os.Lstat(path); os.IsNotExist(e) && !required {
		return policy.EmptyCustomRules(), nil
	}
	raw, e := privatefile.Read(path, maxCustomRulesBytes)
	if e != nil {
		return policy.EmptyCustomRules(), fmt.Errorf("custom rules file unreadable: %v", e)
	}
	var rules policy.CustomRules
	if e = decodeRoutingJSON(raw, &rules); e != nil {
		return policy.EmptyCustomRules(), fmt.Errorf("custom rules file rejected: %v", e)
	}
	if e = rules.Normalize(netip.Prefix{}); e != nil {
		return policy.EmptyCustomRules(), fmt.Errorf("custom rules file rejected: %v", e)
	}
	return &rules, nil
}

func (c routingProfile) readCustomRules() (*policy.CustomRules, error) {
	if c.unseededTunnel() {
		rules, err := readCustomRulesAt(c.stateDir, false)
		return legacyTunnelRules(rules), err
	}
	return readCustomRulesAt(c.root(), c.name == policy.ModeTunnel)
}

func (c routingProfile) writeCustomRules(rules *policy.CustomRules) error {
	return writeCustomRulesAt(c.customRulesPath(), rules)
}

func writeCustomRulesAt(path string, rules *policy.CustomRules) error {
	raw, e := json.MarshalIndent(rules, "", " ")
	if e != nil {
		return e
	}
	// The reader refuses larger files, so a larger list must not be saved.
	if len(raw)+1 > maxCustomRulesBytes {
		return fmt.Errorf("custom rules exceed %d bytes; shorten comments or remove rules", maxCustomRulesBytes)
	}
	if e = privatefile.Write(path, append(raw, '\n')); e != nil {
		return fmt.Errorf("custom rules could not be saved: %v", e)
	}
	return nil
}

// normalizeCustomRules validates rules against the router LAN as it is now.
// A VPN address rule needs the LAN to be known, so it cannot hide the LAN.
func (c *Controller) normalizeCustomRules(rules *policy.CustomRules) error {
	c.mu.RLock()
	prefix, routerErr := c.router.Prefix, c.routerErr
	c.mu.RUnlock()
	// Like checkDirectChange: the LAN counts as known only while discovery
	// currently succeeds.
	if routerErr != "" {
		prefix = netip.Prefix{}
	}
	if e := rules.Normalize(prefix); e != nil {
		return e
	}
	if !prefix.IsValid() {
		for _, rule := range rules.Rules {
			if rule.Mode == policy.RuleVPN && rule.Type != policy.RuleDomain {
				return fmt.Errorf("router LAN unknown (%s); vpn address rules cannot be checked against it yet", routerErr)
			}
		}
	}
	return nil
}

// withCustomRules is the base policy the controller starts with: the
// installed policy plus the stored custom rules. Invalid custom rules are
// ignored and reported; they never stop the router.
func (c *Controller) withCustomRules(p *policy.Policy, stateDir string) *policy.Policy {
	if p == nil {
		return nil
	}
	rules, e := readCustomRulesAt(stateDir, false)
	if e != nil {
		c.mu.Lock()
		c.lastError = e.Error() + "; custom routing rules ignored"
		c.mu.Unlock()
	}
	return p.WithCustom(rules)
}

// applyRouting reloads the installed policy and the custom rules and applies
// them: at once when the VPN runs (static sets, DNS classifier and bindings),
// otherwise at the next VPN start. Callers hold adminMu.
func (c routingProfile) applyRouting() (routingApply, error) {
	mode := c.settings.EffectiveRoutingMode()
	view, result, err := c.loadRoutingPolicy()
	if err != nil {
		return routingApply{}, err
	}
	result.Mode = mode
	result.Inactive = profileForMode(mode) != c.name
	// Preserve the legacy reload in Direct so the boot guard stays in sync.
	reloadSelected := !result.Inactive || (mode == policy.ModeDirect && c.name == policy.ModeSplit)
	if c.live {
		c.mu.Lock()
		if c.name == policy.ModeTunnel {
			c.tunnelPolicy = view
		} else {
			c.basePolicy = view
		}
		// If a switch is pending, the operator can return to the applied
		// profile. Its pending edit still needs publication in that case.
		if c.vpnStarted && (reloadSelected || profileForMode(c.appliedMode) == c.name) {
			c.routingDirty = true
		}
		c.mu.Unlock()
	}
	if !reloadSelected {
		result.Pending = "saved for when this routing profile is selected"
		return result, nil
	}
	if !c.live {
		result.Pending = "controller not running; the next start uses this configuration"
		return result, nil
	}
	if !c.vpnStarted {
		result.Pending = "VPN not running; it starts with this configuration"
		return result, nil
	}
	c.reconcileRoutingMode()
	c.mu.RLock()
	result.Applied = c.appliedMode == mode && !c.routingDirty
	c.mu.RUnlock()
	if !result.Applied {
		result.Pending = "not applied yet; the controller retries every round"
	} else {
		c.routing.lastApply, c.routing.lastSource = time.Now().UTC(), result.Source
	}
	return result, nil
}

func (c routingProfile) loadInstalled() (*policy.Policy, string, error, error) {
	if c.unseededTunnel() {
		full := c.routingProfile(policy.ModeSplit)
		p, dir, overlayErr, err := full.loadProfilePolicy(policy.ModeFull)
		if err != nil || overlayErr != nil || full.sourceName(dir) == "overlay" {
			return p, dir, overlayErr, err
		}
	}
	return c.loadProfilePolicy(c.name)
}

func (c routingProfile) loadProfilePolicy(mode string) (*policy.Policy, string, error, error) {
	source := c.policySource()
	tunnel := c.name == policy.ModeTunnel
	if source == "pending" || (tunnel && exists(filepath.Join(c.root(), tunnelPolicySwapDir))) {
		p, err := policy.Load(routingImageDir)
		return p, routingImageDir, fmt.Errorf("routing policy change interrupted; restore its backup or import a policy"), err
	}
	expectedOverlay := source == "overlay" ||
		(source == "" && ((tunnel && !c.unseededTunnel()) || exists(c.policySourcePath())))
	return policy.LoadStockAt(c.overlayDir(), routingImageDir, mode, expectedOverlay)
}

func (c routingProfile) loadRoutingPolicy() (*policy.Policy, routingApply, error) {
	base, dir, overlayErr, err := c.loadInstalled()
	if err != nil {
		return nil, routingApply{}, fmt.Errorf("installed routing policy unavailable: %v", err)
	}
	rules, customErr := c.readCustomRules()
	view := base.WithCustom(rules)
	if c.name == policy.ModeTunnel {
		switch {
		case overlayErr != nil || customErr != nil:
			// A damaged profile must not send formerly protected traffic
			// directly while the owner repairs its files.
			view = view.ForMode(policy.ModeFull)
		case c.unseededTunnel():
			view = view.ForMode(policy.ModeTunnel)
		default:
			view = view.ForTunnelProfile()
		}
	}
	return view, routingApply{Profile: c.name, Source: c.sourceName(dir), OverlayError: errText(overlayErr), CustomError: errText(customErr)}, nil
}

// installedDir is the directory the installed policy loads from (overlay or
// image) and the overlay error, if the overlay was refused.
func (c routingProfile) installedDir() (string, string, error) {
	key := c.routingFingerprint()
	if key == c.routing.installedKey && c.routing.installedDir != "" {
		return c.routing.installedDir, c.routing.overlayLoad, nil
	}
	_, dir, overlayErr, err := c.loadInstalled()
	if err != nil {
		return "", "", fmt.Errorf("installed routing policy unavailable: %v", err)
	}
	c.routing.installedKey, c.routing.installedDir, c.routing.overlayLoad = key, dir, errText(overlayErr)
	return dir, c.routing.overlayLoad, nil
}

// handleRoutingAPI serves the routing-* operations. Callers hold adminMu.
func (c *Controller) handleRoutingAPI(r control.APIRequest) (any, bool, error) {
	if !strings.HasPrefix(r.Operation, "routing-") {
		return nil, false, nil
	}
	var args routingArgs
	if len(r.Routing) > 0 {
		if e := decodeRoutingJSON(r.Routing, &args); e != nil {
			return nil, true, fmt.Errorf("invalid routing arguments: %v", e)
		}
	}
	if (args.URL != "" || args.DryRun) && r.Operation != "routing-roscomvpn-import" {
		return nil, true, fmt.Errorf("invalid routing arguments: url and dry_run belong to routing-roscomvpn-import")
	}
	if !validRoutingProfile(args.Profile) {
		return nil, true, fmt.Errorf("routing profile must be split or tunnel")
	}
	target := c.routingProfile(args.Profile)
	var result any
	var err error
	switch r.Operation {
	case "routing-policy":
		result, err = target.routingOverview()
	case "routing-entries":
		result, err = target.routingEntries(args)
	case "routing-rules":
		result, err = target.routingRules(args)
	case "routing-rule-add", "routing-rule-update", "routing-rule-delete":
		result, err = target.routingRuleEdit(r.Operation, args)
	case "routing-apply":
		if err = target.prepareWrite(); err != nil {
			break
		}
		apply, e := target.applyRouting()
		result, err = map[string]any{"apply": apply}, e
	case "routing-export":
		result, err = target.routingExport(args)
	case "routing-import-begin":
		result, err = c.routingImportBegin(args)
	case "routing-import-chunk":
		result, err = c.routingImportChunk(args)
	case "routing-import-commit":
		result, err = c.routingImportCommit(args)
	case "routing-import-abort":
		if !stagingIDRE.MatchString(args.Staging) {
			return nil, true, fmt.Errorf("invalid staging ID")
		}
		if args.Profile != "" {
			meta, _, e := staged(args.Staging)
			if e != nil {
				return nil, true, e
			}
			if e = checkStagedProfile(args.Profile, meta.Profile); e != nil {
				return nil, true, e
			}
		}
		removeStaging(args.Staging)
		result = map[string]bool{"aborted": true}
	case "routing-reset", "routing-restore-backup":
		result, err = target.routingOverlaySwap(r.Operation, args)
	case "routing-roscomvpn-import":
		result, err = c.roscomImport(args)
	case "routing-roscomvpn-status":
		result, err = c.roscomStatus()
	default:
		err = fmt.Errorf("unknown operation")
	}
	if err != nil {
		return nil, true, err
	}
	return result, true, nil
}

func (c routingProfile) routingOverview() (any, error) {
	mode := c.settings.EffectiveRoutingMode()
	dir, overlayErr, err := c.installedDir()
	if err != nil {
		return nil, err
	}
	info, err := policy.Inspect(dir)
	if err != nil {
		return nil, fmt.Errorf("installed routing policy unreadable: %v", err)
	}
	c.mu.RLock()
	activeMode := mode
	if c.vpnStarted && c.appliedMode != "" {
		activeMode = c.appliedMode
	}
	live := map[string]any{"controller": c.live, "vpn": c.vpnStarted, "applied_mode": c.appliedMode}
	if c.vpnStarted && (c.routingDirty || c.appliedMode != mode) {
		live["pending"] = true
	}
	c.mu.RUnlock()
	profileActive := profileForMode(activeMode) == c.name
	viewMode := c.name
	if profileActive {
		viewMode = activeMode
	}
	rules, customErr := c.readCustomRules()
	tunnelLists := c.name == policy.ModeTunnel && overlayErr == "" && customErr == nil
	if c.name == policy.ModeTunnel && !tunnelLists {
		viewMode = policy.ModeFull
	}
	rulesets := []map[string]any{}
	for _, rs := range info.Rulesets {
		if c.excludedFromSeed(rs.Name) {
			rs = policy.RulesetInfo{Name: rs.Name, Class: rs.Class, Counts: map[string]int{}, Bytes: int64(len(emptyRoutingRuleset))}
		}
		active := tunnelLists || policy.ActiveInMode(rs.Name, viewMode)
		rulesets = append(rulesets, map[string]any{"name": rs.Name, "class": rs.Class, "counts": rs.Counts, "total": rs.Total, "bytes": rs.Bytes, "meta": rs.Meta, "error": rs.Error, "active": active})
	}
	summary := map[string]int{"total": len(rules.Rules), "enabled": 0, "vpn": 0, "direct": 0}
	for _, rule := range rules.Rules {
		if rule.Enabled {
			summary["enabled"]++
			summary[rule.Mode]++
		}
	}
	if !c.routing.lastApply.IsZero() {
		live["last_apply"] = c.routing.lastApply
		live["last_apply_source"] = c.routing.lastSource
	}
	if profileActive && customErr != nil {
		live["custom_rules_error"] = errText(customErr)
	}
	return map[string]any{
		"mode":            mode,
		"profile":         c.name,
		"profile_active":  profileActive,
		"source":          c.sourceName(dir),
		"overlay_present": exists(filepath.Join(c.overlayDir(), "policy.json")),
		"overlay_error":   overlayErr,
		"backup_present":  exists(filepath.Join(c.overlayBackupDir(), "policy.json")),
		"policy":          info.Meta,
		"rulesets":        rulesets,
		"custom_rules":    map[string]any{"summary": summary, "revision": c.revision(rules), "error": errText(customErr)},
		"live":            live,
		"limits":          map[string]int{"max_rules": policy.MaxCustomRules, "max_comment": policy.MaxCustomComment, "chunk_bytes": routingChunkBytes, "max_bundle_bytes": maxRoutingBundle, "page_limit": maxRoutingPage},
	}, nil
}

func pageBounds(args routingArgs) (int, int, string, error) {
	limit := args.Limit
	if limit == 0 {
		limit = 100
	}
	if limit < 1 || limit > maxRoutingPage || args.Offset < 0 || args.Offset > 1<<30 {
		return 0, 0, "", fmt.Errorf("page offset or limit out of range (limit 1-%d)", maxRoutingPage)
	}
	query := strings.ToLower(strings.TrimSpace(args.Query))
	if len(query) > 200 {
		return 0, 0, "", fmt.Errorf("search text too long")
	}
	return int(args.Offset), limit, query, nil
}

func (c routingProfile) routingEntries(args routingArgs) (any, error) {
	if !policy.ValidRuleset(args.Ruleset) {
		return nil, fmt.Errorf("unknown ruleset")
	}
	offset, limit, query, err := pageBounds(args)
	if err != nil {
		return nil, err
	}
	dir, _, err := c.installedDir()
	if err != nil {
		return nil, err
	}
	var entries []policy.Entry
	if !c.excludedFromSeed(args.Ruleset) {
		entries, err = policy.RulesetEntries(dir, args.Ruleset)
		if err != nil {
			return nil, fmt.Errorf("ruleset unreadable: %v", err)
		}
	}
	matched := entries
	if query != "" {
		matched = nil
		for _, entry := range entries {
			if strings.Contains(strings.ToLower(entry.Value), query) {
				matched = append(matched, entry)
			}
		}
	}
	page := []policy.Entry{}
	if offset < len(matched) {
		page = matched[offset:min(offset+limit, len(matched))]
	}
	return map[string]any{"profile": c.name, "ruleset": args.Ruleset, "source": c.sourceName(dir), "total": len(entries), "matched": len(matched), "offset": offset, "entries": page}, nil
}

// routingBase is the installed policy for annotations: the running base when
// the controller runs, otherwise the policy on disk.
func (c routingProfile) routingBase() *policy.Policy {
	base := c.basePolicy
	if c.name == policy.ModeTunnel {
		base = c.tunnelPolicy
	}
	if base != nil {
		return base
	}
	p, _, _, e := c.loadInstalled()
	if e != nil {
		return nil
	}
	return p
}

// ruleIsLocal reports a custom rule that local destinations shadow wholly
// or partly; local destinations always stay local.
func ruleIsLocal(base *policy.Policy, rule policy.CustomRule) bool {
	if base == nil {
		return false
	}
	if rule.Type == policy.RuleDomain {
		class, _ := base.DomainDecision(rule.Value)
		return class == policy.Local
	}
	for _, p := range rule.Prefixes() {
		for _, local := range base.CIDRs("local-ips") {
			if p.Overlaps(local) {
				return true
			}
		}
	}
	return false
}

func (c routingProfile) routingRules(args routingArgs) (any, error) {
	offset, limit, query, err := pageBounds(args)
	if err != nil {
		return nil, err
	}
	rules, readErr := c.readCustomRules()
	base := c.routingBase()
	type listed struct {
		policy.CustomRule
		Local bool `json:"local,omitempty"`
	}
	var matched []policy.CustomRule
	for _, rule := range rules.Rules {
		if query == "" || strings.Contains(rule.Value, query) || strings.Contains(strings.ToLower(rule.Comment), query) {
			matched = append(matched, rule)
		}
	}
	page := []listed{}
	for i := offset; i < len(matched) && i < offset+limit; i++ {
		page = append(page, listed{matched[i], ruleIsLocal(base, matched[i])})
	}
	return map[string]any{"profile": c.name, "revision": c.revision(rules), "total": len(rules.Rules), "matched": len(matched), "offset": offset, "rules": page, "error": errText(readErr)}, nil
}

func (c routingProfile) routingRuleEdit(op string, args routingArgs) (any, error) {
	rules, err := c.readCustomRules()
	if err != nil {
		return nil, fmt.Errorf("%v; replace the file with a custom rules import", err)
	}
	if args.Revision != c.revision(rules) {
		return nil, fmt.Errorf("routing rules changed; refresh before repeating the action")
	}
	var saved *policy.CustomRule
	switch op {
	case "routing-rule-add":
		if args.Rule == nil || args.ID != "" {
			return nil, fmt.Errorf("a new rule is required")
		}
		rule := *args.Rule
		if e := rule.Normalize(netip.Prefix{}); e != nil {
			return nil, e
		}
		rule.ID = rules.NewRuleID(rule)
		rules.Rules = append(rules.Rules, rule)
	case "routing-rule-update":
		i := rules.Find(args.ID)
		if !ruleIDArgRE.MatchString(args.ID) || i < 0 || args.Rule == nil {
			return nil, fmt.Errorf("rule not found")
		}
		rule := *args.Rule
		rule.ID = args.ID
		rules.Rules[i] = rule
	case "routing-rule-delete":
		i := rules.Find(args.ID)
		if !ruleIDArgRE.MatchString(args.ID) || i < 0 || args.Rule != nil {
			return nil, fmt.Errorf("rule not found")
		}
		rules.Rules = append(rules.Rules[:i], rules.Rules[i+1:]...)
	}
	if e := c.normalizeCustomRules(rules); e != nil {
		return nil, e
	}
	if op != "routing-rule-delete" {
		id := args.ID
		if op == "routing-rule-add" {
			id = rules.Rules[len(rules.Rules)-1].ID
		}
		if i := rules.Find(id); i >= 0 {
			saved = &rules.Rules[i]
		}
	}
	if e := c.prepareWrite(); e != nil {
		return nil, e
	}
	if e := c.writeCustomRules(rules); e != nil {
		return nil, e
	}
	apply, e := c.applyRouting()
	if e != nil {
		return nil, fmt.Errorf("rules saved, but not applied: %v", e)
	}
	return map[string]any{"profile": c.name, "revision": c.revision(rules), "rule": saved, "total": len(rules.Rules), "apply": apply}, nil
}

// routingFingerprint changes whenever a file the export reads changes.
func (c routingProfile) routingFingerprint() string {
	h := sha256.New()
	fmt.Fprintln(h, c.name)
	paths := []string{c.customRulesPath()}
	paths = append(paths, c.policySourcePath())
	dirs := []string{c.overlayDir(), routingImageDir, policy.StockDir(routingImageDir, c.name)}
	if c.name == policy.ModeTunnel {
		paths = append(paths, filepath.Join(c.root(), tunnelPolicySwapDir))
	}
	if c.unseededTunnel() {
		full := c.routingProfile(policy.ModeSplit)
		dirs = append(dirs, full.overlayDir())
		paths = append(paths, full.customRulesPath(), full.policySourcePath())
	}
	for _, dir := range dirs {
		paths = append(paths, dir, filepath.Join(dir, "policy.json"))
		for _, name := range policy.RulesetNames() {
			paths = append(paths, filepath.Join(dir, "rulesets", name+".json"))
		}
	}
	for _, path := range paths {
		if info, e := os.Lstat(path); e == nil {
			fmt.Fprintf(h, "%s|%d|%d|%v\n", path, info.Size(), info.ModTime().UnixNano(), info.Mode())
		} else {
			fmt.Fprintf(h, "%s|missing\n", path)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func readRoutingJSONFile(path string) (json.RawMessage, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > policy.MaxPolicyFileBytes {
		return nil, fmt.Errorf("%s unreadable", filepath.Base(path))
	}
	raw, err := os.ReadFile(path)
	if err != nil || !json.Valid(raw) {
		return nil, fmt.Errorf("%s unreadable", filepath.Base(path))
	}
	return raw, nil
}

// routingBundleBytes builds the export of the effective configuration: the
// installed policy in use (overlay or image) and the custom rules.
func (c routingProfile) routingBundleBytes() ([]byte, string, string, error) {
	key := c.routingFingerprint()
	if key == c.routing.exportKey && c.routing.exportData != nil {
		return c.routing.exportData, c.routing.exportSum, c.routing.exportSource, nil
	}
	dir, _, err := c.installedDir()
	if err != nil {
		return nil, "", "", err
	}
	rules, err := c.readCustomRules()
	if err != nil {
		return nil, "", "", err
	}
	bundle := routingBundle{Format: routingBundleFormat, Version: routingBundleVersion, Source: c.sourceName(dir), Rulesets: map[string]json.RawMessage{}, CustomRules: rules}
	if bundle.Policy, err = readRoutingJSONFile(filepath.Join(dir, "policy.json")); err != nil {
		return nil, "", "", err
	}
	for _, name := range policy.RulesetNames() {
		if c.excludedFromSeed(name) {
			bundle.Rulesets[name] = json.RawMessage(emptyRoutingRuleset)
			continue
		}
		if bundle.Rulesets[name], err = readRoutingJSONFile(filepath.Join(dir, "rulesets", name+".json")); err != nil {
			return nil, "", "", err
		}
	}
	data, err := json.MarshalIndent(bundle, "", " ")
	if err != nil {
		return nil, "", "", err
	}
	data = append(data, '\n')
	if len(data) > maxRoutingBundle {
		return nil, "", "", fmt.Errorf("routing configuration exceeds the %d byte bundle limit", maxRoutingBundle)
	}
	sum := sha256.Sum256(data)
	c.routing.exportKey, c.routing.exportData, c.routing.exportSum, c.routing.exportSource = key, data, hex.EncodeToString(sum[:]), bundle.Source
	return data, c.routing.exportSum, bundle.Source, nil
}

func (c routingProfile) routingExport(args routingArgs) (any, error) {
	if args.SHA256 != "" && !sha256RE.MatchString(args.SHA256) {
		return nil, fmt.Errorf("invalid export checksum")
	}
	data, sum, source, err := c.routingBundleBytes()
	if err != nil {
		return nil, err
	}
	if args.SHA256 != "" && args.SHA256 != sum {
		return nil, fmt.Errorf("routing configuration changed during export; start the export again")
	}
	if args.Offset < 0 || args.Offset > int64(len(data)) || args.Offset > 0 && args.SHA256 == "" {
		return nil, fmt.Errorf("export offset out of range")
	}
	end := min(int(args.Offset)+routingChunkBytes, len(data))
	chunk := data[args.Offset:end]
	filename := "flr-routing.json"
	if c.name == policy.ModeTunnel {
		filename = "flr-routing-tunnel.json"
	}
	return map[string]any{"format": routingBundleFormat, "profile": c.name, "source": source, "size": len(data), "sha256": sum, "offset": args.Offset, "next": end, "more": end < len(data), "data": base64.StdEncoding.EncodeToString(chunk), "filename": filename}, nil
}

func stagingPaths(id string) (string, string) {
	return filepath.Join(routingStagingRoot, id+".json"), filepath.Join(routingStagingRoot, id+".part")
}

func removeStaging(id string) {
	meta, part := stagingPaths(id)
	os.Remove(meta)
	os.Remove(part)
}

// prepareStagingRoot keeps a private staging directory and drops anything
// left in it: one import is staged at a time.
func prepareStagingRoot() error {
	if info, e := os.Lstat(routingStagingRoot); e == nil && (!info.IsDir() || info.Mode()&os.ModeSymlink != 0) {
		return fmt.Errorf("import staging path unusable")
	}
	if e := os.MkdirAll(routingStagingRoot, 0700); e != nil {
		return fmt.Errorf("import staging unavailable")
	}
	// The directory must be ours: a directory another user created could
	// let that user read or swap the staged file.
	for _, dir := range []string{filepath.Dir(routingStagingRoot), routingStagingRoot} {
		info, e := os.Lstat(dir)
		if e != nil || !info.IsDir() {
			return fmt.Errorf("import staging path unusable")
		}
		if st, ok := info.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
			return fmt.Errorf("import staging path unusable")
		}
	}
	if e := os.Chmod(routingStagingRoot, 0700); e != nil {
		return fmt.Errorf("import staging unavailable")
	}
	entries, _ := os.ReadDir(routingStagingRoot)
	for _, entry := range entries {
		os.RemoveAll(filepath.Join(routingStagingRoot, entry.Name()))
	}
	return nil
}

func (c *Controller) routingImportBegin(args routingArgs) (any, error) {
	if args.Size < 1 || args.Size > maxRoutingBundle {
		return nil, fmt.Errorf("import size must be 1 to %d bytes", maxRoutingBundle)
	}
	if !sha256RE.MatchString(args.SHA256) {
		return nil, fmt.Errorf("import needs the SHA-256 of the file")
	}
	if e := prepareStagingRoot(); e != nil {
		return nil, e
	}
	var random [8]byte
	if _, e := rand.Read(random[:]); e != nil {
		return nil, fmt.Errorf("import staging unavailable")
	}
	id := hex.EncodeToString(random[:])
	metaPath, partPath := stagingPaths(id)
	meta, _ := json.Marshal(stagingMeta{Size: args.Size, SHA256: args.SHA256, Created: time.Now().UTC(), Profile: args.Profile})
	if e := privatefile.Write(metaPath, meta); e != nil {
		return nil, fmt.Errorf("import staging unavailable")
	}
	f, e := os.OpenFile(partPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		removeStaging(id)
		return nil, fmt.Errorf("import staging unavailable")
	}
	f.Close()
	return map[string]any{"staging_id": id, "size": args.Size, "chunk_bytes": routingChunkBytes}, nil
}

// Omitted profile on a continuation uses the profile bound at begin.
func checkStagedProfile(request, stored string) error {
	if !validRoutingProfile(stored) {
		return fmt.Errorf("invalid stored routing import profile")
	}
	if stored == "" {
		stored = policy.ModeSplit
	}
	if request != "" && request != stored {
		return fmt.Errorf("routing import belongs to profile %s", stored)
	}
	return nil
}

// staged returns the metadata and current size of a staged import.
func staged(id string) (stagingMeta, int64, error) {
	var meta stagingMeta
	if !stagingIDRE.MatchString(id) {
		return meta, 0, fmt.Errorf("invalid staging ID")
	}
	metaPath, partPath := stagingPaths(id)
	raw, e := privatefile.Read(metaPath, 4096)
	if e != nil || json.Unmarshal(raw, &meta) != nil {
		return meta, 0, fmt.Errorf("import not found; start it again")
	}
	if time.Since(meta.Created) > routingStagingTTL {
		removeStaging(id)
		return meta, 0, fmt.Errorf("import expired; start it again")
	}
	info, e := os.Lstat(partPath)
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return meta, 0, fmt.Errorf("import not found; start it again")
	}
	return meta, info.Size(), nil
}

func (c *Controller) routingImportChunk(args routingArgs) (any, error) {
	meta, size, err := staged(args.Staging)
	if err != nil {
		return nil, err
	}
	if err := checkStagedProfile(args.Profile, meta.Profile); err != nil {
		return nil, err
	}
	if args.Offset != size {
		return nil, fmt.Errorf("chunk out of order: the router holds %d bytes", size)
	}
	data, err := base64.StdEncoding.DecodeString(args.Data)
	if err != nil || len(data) == 0 || len(data) > routingChunkBytes {
		return nil, fmt.Errorf("chunk must be base64 of 1 to %d bytes", routingChunkBytes)
	}
	if size+int64(len(data)) > meta.Size {
		return nil, fmt.Errorf("chunk exceeds the announced import size")
	}
	_, partPath := stagingPaths(args.Staging)
	f, err := os.OpenFile(partPath, os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("import staging unavailable")
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		removeStaging(args.Staging)
		return nil, fmt.Errorf("import staging write failed; start it again")
	}
	return map[string]any{"received": size + int64(len(data)), "size": meta.Size}, nil
}

// parseRoutingImport accepts a routing bundle or a bare custom rules file.
func parseRoutingImport(raw []byte) (*routingBundle, error) {
	var head struct {
		Format string `json:"format"`
	}
	if json.Unmarshal(raw, &head) != nil {
		return nil, fmt.Errorf("import is not a valid JSON object")
	}
	var b routingBundle
	switch head.Format {
	case routingBundleFormat:
		if e := decodeRoutingJSON(raw, &b); e != nil {
			return nil, fmt.Errorf("routing bundle rejected: %v", e)
		}
		if b.Version != routingBundleVersion {
			return nil, fmt.Errorf("unsupported routing bundle version")
		}
	case policy.CustomRulesFormat:
		var rules policy.CustomRules
		if e := decodeRoutingJSON(raw, &rules); e != nil {
			return nil, fmt.Errorf("custom rules rejected: %v", e)
		}
		b = routingBundle{Format: routingBundleFormat, Version: routingBundleVersion, CustomRules: &rules}
	default:
		return nil, fmt.Errorf("unknown import format; expected %s or %s", routingBundleFormat, policy.CustomRulesFormat)
	}
	if len(b.Policy) == 0 && len(b.Rulesets) > 0 {
		return nil, fmt.Errorf("rulesets need their policy.json")
	}
	if len(b.Policy) > 0 {
		if !bytes.HasPrefix(bytes.TrimSpace(b.Policy), []byte("{")) {
			return nil, fmt.Errorf("policy must be an object")
		}
		if len(b.Rulesets) != len(policy.RulesetNames()) {
			return nil, fmt.Errorf("a policy needs exactly the rulesets %s", strings.Join(policy.RulesetNames(), ", "))
		}
		for _, name := range policy.RulesetNames() {
			raw, ok := b.Rulesets[name]
			if !ok || !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
				return nil, fmt.Errorf("ruleset %s missing or not an object", name)
			}
		}
	}
	if len(b.Policy) == 0 && b.CustomRules == nil {
		return nil, fmt.Errorf("import holds neither a policy nor custom rules")
	}
	return &b, nil
}

// stageOverlay writes a candidate overlay next to the live one and loads it
// with the controller's own loader.
func (c routingProfile) stageOverlay(b *routingBundle) (string, error) {
	leftovers, _ := filepath.Glob(filepath.Join(c.stateDir, ".policy-import-*"))
	for _, path := range leftovers {
		os.RemoveAll(path)
	}
	dir, err := os.MkdirTemp(c.stateDir, ".policy-import-")
	if err != nil {
		return "", fmt.Errorf("cannot stage the policy overlay")
	}
	write := func(path string, raw json.RawMessage) error {
		var out bytes.Buffer
		if e := json.Indent(&out, raw, "", "  "); e != nil {
			return e
		}
		out.WriteByte('\n')
		return privatefile.Write(path, out.Bytes())
	}
	err = write(filepath.Join(dir, "policy.json"), b.Policy)
	for _, name := range policy.RulesetNames() {
		if err == nil {
			err = write(filepath.Join(dir, "rulesets", name+".json"), b.Rulesets[name])
		}
	}
	if err != nil {
		os.RemoveAll(dir)
		return "", fmt.Errorf("cannot stage the policy overlay: %v", err)
	}
	if _, err = policy.Load(dir); err != nil {
		os.RemoveAll(dir)
		return "", fmt.Errorf("policy rejected: %v", err)
	}
	if err = privatefile.SyncDir(dir); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

// installOverlay stages the new overlay and keeps the previous one as the
// backup. Callers must finish or undo after writing any bundled custom rules.
func (c routingProfile) installOverlay(candidate string) (func(), func() error, error) {
	overlay, backup := c.overlayDir(), c.overlayBackupDir()
	for _, path := range []string{overlay, backup} {
		if e := privatefile.SafePath(path); e != nil {
			return nil, nil, e
		}
	}
	had := exists(overlay)
	previousSource := c.policySource()
	if previousSource == "" {
		previousSource = "image"
		if had || c.name == policy.ModeTunnel {
			previousSource = "overlay"
		}
	}
	// The old backup is set aside, not deleted, until the whole import has
	// succeeded (keep), so a failed import loses no recovery point.
	old := backup + ".old"
	hadBackup := false
	if had {
		if e := os.RemoveAll(old); e != nil {
			return nil, nil, fmt.Errorf("cannot replace the overlay backup")
		}
		if exists(backup) {
			if e := os.Rename(backup, old); e != nil {
				return nil, nil, fmt.Errorf("cannot replace the overlay backup")
			}
			hadBackup = true
		}
	}
	restoreBackup := func() {
		if hadBackup {
			os.Rename(old, backup)
		}
	}
	// A crash can leave no active overlay or a new overlay without its
	// accompanying custom rules. Keep the profile protected in either case.
	if e := c.recordPolicySource("pending"); e != nil {
		restoreBackup()
		return nil, nil, e
	}
	if had {
		if e := os.Rename(overlay, backup); e != nil {
			restoreBackup()
			c.finishPolicySource(previousSource)
			return nil, nil, fmt.Errorf("cannot keep the previous overlay as a backup")
		}
	}
	restoreOverlay := func() bool {
		if had && os.Rename(backup, overlay) != nil {
			return false // Leave the pending state and both backups for recovery.
		}
		restoreBackup()
		return true
	}
	if e := os.Rename(candidate, overlay); e != nil {
		if restoreOverlay() {
			c.finishPolicySource(previousSource)
		}
		return nil, nil, fmt.Errorf("cannot install the policy overlay")
	}
	undo := func() {
		// The custom rules rename may already have happened before its
		// fsync failed. Leave the profile pending if we cannot restore that file.
		if os.RemoveAll(overlay) == nil && restoreOverlay() {
			privatefile.SyncDir(c.root())
		}
	}
	finish := func() error {
		if e := c.finishPolicySource("overlay"); e != nil {
			return e
		}
		os.RemoveAll(old)
		return nil
	}
	return undo, finish, nil
}

func (c *Controller) routingImportCommit(args routingArgs) (any, error) {
	meta, size, err := staged(args.Staging)
	if err != nil {
		return nil, err
	}
	if err := checkStagedProfile(args.Profile, meta.Profile); err != nil {
		return nil, err
	}
	defer removeStaging(args.Staging)
	target := c.routingProfile(meta.Profile)
	if size != meta.Size {
		return nil, fmt.Errorf("import incomplete: %d of %d bytes received", size, meta.Size)
	}
	_, partPath := stagingPaths(args.Staging)
	raw, err := privatefile.Read(partPath, maxRoutingBundle)
	if err != nil {
		return nil, fmt.Errorf("import staging unreadable")
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != meta.SHA256 {
		return nil, fmt.Errorf("import checksum mismatch; start it again")
	}
	bundle, err := parseRoutingImport(raw)
	if err != nil {
		return nil, err
	}
	// Validate everything before anything changes.
	if bundle.CustomRules != nil {
		if err = c.normalizeCustomRules(bundle.CustomRules); err != nil {
			return nil, fmt.Errorf("custom rules rejected: %v", err)
		}
	}
	candidate := ""
	if len(bundle.Policy) > 0 {
		if candidate, err = target.stageOverlay(bundle); err != nil {
			return nil, err
		}
		defer os.RemoveAll(candidate)
	}
	if err = target.prepareWrite(); err != nil {
		return nil, err
	}
	imported := map[string]any{"policy": candidate != ""}
	if candidate != "" {
		undo, keep, e := target.installOverlay(candidate)
		if e != nil {
			return nil, e
		}
		if bundle.CustomRules != nil {
			if e = target.writeCustomRules(bundle.CustomRules); e != nil {
				undo()
				return nil, e
			}
		}
		if e = keep(); e != nil {
			return nil, fmt.Errorf("cannot finish the policy import: %w", e)
		}
	} else if err = target.writeCustomRules(bundle.CustomRules); err != nil {
		return nil, err
	}
	if bundle.CustomRules != nil {
		imported["custom_rules"] = len(bundle.CustomRules.Rules)
	}
	apply, err := target.applyRouting()
	if err != nil {
		return nil, fmt.Errorf("import saved, but not applied: %v", err)
	}
	return map[string]any{"imported": imported, "apply": apply, "backup_present": exists(target.overlayBackupDir())}, nil
}

// routingOverlaySwap removes the overlay (reset: the image default applies,
// the overlay becomes the backup) or brings the backup back (restore: the
// current overlay, if any, becomes the backup).
func (c routingProfile) routingOverlaySwap(op string, args routingArgs) (any, error) {
	if !args.Accepted {
		return nil, fmt.Errorf("explicit confirmation required")
	}
	if err := c.prepareWrite(); err != nil {
		return nil, err
	}
	overlay, backup := c.overlayDir(), c.overlayBackupDir()
	for _, path := range []string{overlay, backup} {
		if e := privatefile.SafePath(path); e != nil {
			return nil, e
		}
	}
	previousSource := c.policySource()
	if previousSource == "" {
		previousSource = "overlay"
	}
	source := "overlay"
	if op == "routing-reset" {
		if !exists(overlay) {
			return nil, fmt.Errorf("no private policy overlay is installed")
		}
		if e := c.recordPolicySource("pending"); e != nil {
			return nil, e
		}
		if e := os.RemoveAll(backup); e != nil {
			c.finishPolicySource(previousSource)
			return nil, fmt.Errorf("cannot replace the overlay backup")
		}
		if e := os.Rename(overlay, backup); e != nil {
			c.finishPolicySource(previousSource)
			return nil, fmt.Errorf("cannot move the overlay to the backup")
		}
		source = "image"
	} else {
		if !exists(backup) {
			return nil, fmt.Errorf("no overlay backup exists")
		}
		if _, e := policy.Load(backup); e != nil {
			return nil, fmt.Errorf("overlay backup rejected: %v", e)
		}
		if e := c.recordPolicySource("pending"); e != nil {
			return nil, e
		}
		if exists(overlay) {
			swap := filepath.Join(c.root(), tunnelPolicySwapDir)
			if c.name != policy.ModeTunnel {
				temp, e := os.MkdirTemp(c.root(), ".policy-swap-")
				if e != nil {
					return nil, fmt.Errorf("cannot restore the overlay backup")
				}
				os.Remove(temp)
				swap = temp
			}
			if e := os.Rename(overlay, swap); e != nil {
				c.finishPolicySource(previousSource)
				return nil, fmt.Errorf("cannot restore the overlay backup")
			}
			if e := os.Rename(backup, overlay); e != nil {
				if os.Rename(swap, overlay) == nil {
					c.finishPolicySource(previousSource)
				}
				return nil, fmt.Errorf("cannot restore the overlay backup")
			}
			if e := os.Rename(swap, backup); e != nil {
				return nil, fmt.Errorf("overlay restored, but the replaced overlay stays in %s", filepath.Base(swap))
			}
		} else if e := os.Rename(backup, overlay); e != nil {
			c.finishPolicySource(previousSource)
			return nil, fmt.Errorf("cannot restore the overlay backup")
		}
	}
	if e := c.finishPolicySource(source); e != nil {
		return nil, e
	}
	apply, err := c.applyRouting()
	if err != nil {
		return nil, fmt.Errorf("overlay changed, but not applied: %v", err)
	}
	return map[string]any{"apply": apply, "backup_present": exists(backup)}, nil
}
