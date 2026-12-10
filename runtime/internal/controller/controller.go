package controller

import (
	"context"
	"fmt"
	"github.com/MyHeartRaces/FLR/runtime/internal/bypass"
	"github.com/MyHeartRaces/FLR/runtime/internal/config"
	"github.com/MyHeartRaces/FLR/runtime/internal/connection"
	"github.com/MyHeartRaces/FLR/runtime/internal/contract"
	"github.com/MyHeartRaces/FLR/runtime/internal/control"
	"github.com/MyHeartRaces/FLR/runtime/internal/dataplane"
	"github.com/MyHeartRaces/FLR/runtime/internal/diagnostic"
	dnsbroker "github.com/MyHeartRaces/FLR/runtime/internal/dns"
	"github.com/MyHeartRaces/FLR/runtime/internal/health"
	"github.com/MyHeartRaces/FLR/runtime/internal/lan"
	"github.com/MyHeartRaces/FLR/runtime/internal/native"
	"github.com/MyHeartRaces/FLR/runtime/internal/policy"
	"github.com/MyHeartRaces/FLR/runtime/internal/profile"
	"github.com/MyHeartRaces/FLR/runtime/internal/qos"
	"github.com/MyHeartRaces/FLR/runtime/internal/transport"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type Transition struct {
	Selection contract.Selection
	Failed    []contract.Channel
}

func PlanTransition(old, next map[contract.Channel]health.State, manual contract.Channel) Transition {
	t := Transition{Selection: health.Select(next, manual)}
	for _, c := range []contract.Channel{contract.AWG, contract.Gecko, contract.VLESS} {
		a, b := old[c], next[c]
		if (a.Healthy() && !b.Healthy()) || (a.Failures < 3 && b.Failures >= 3) {
			t.Failed = append(t.Failed, c)
		}
	}
	return t
}

type Status struct {
	Diagnostics         diagnostic.Summary        `json:"diagnostics"`
	ConnectionTest      *ConnectionTestResult     `json:"connection_test,omitempty"`
	Requested           connection.Selection      `json:"requested"`
	ActiveConnection    *connection.Summary       `json:"active_connection,omitempty"`
	Proxy               transport.Snapshot        `json:"proxy"`
	Continuity          *continuityStatus         `json:"continuity,omitempty"`
	DirectBypassRunning bool                      `json:"direct_bypass_running"`
	Version             string                    `json:"version"`
	Selection           contract.Selection        `json:"selection"`
	ManualGames         string                    `json:"manual_games"`
	Generation          uint64                    `json:"generation"`
	TestClient          string                    `json:"test_client,omitempty"`
	DNSPort             string                    `json:"dns_port"`
	Profiles            map[string]contract.Class `json:"profiles,omitempty"`
	// IgnoredProfiles are stored device profiles that are not rendered because
	// their address is not a client of the router's current LAN.
	IgnoredProfiles []dataplane.IgnoredProfile        `json:"ignored_profiles,omitempty"`
	DirectProxy     control.DirectStatus              `json:"direct_proxy"`
	DirectSession   *control.Session                  `json:"direct_session,omitempty"`
	Channels        map[contract.Channel]health.State `json:"channels"`
	Updated         time.Time                         `json:"updated"`
	LastError       string                            `json:"last_error,omitempty"`
}
type Controller struct {
	history               *diagnostic.History
	wan                   *diagnostic.WAN
	historyPath           string
	diagnosticSavePending atomic.Bool

	mu                    sync.RWMutex
	adminMu               sync.Mutex
	probeMu               sync.Mutex // serializes ordinary rounds and manual connection tests
	stateDir              string
	registry              *profile.Registry
	connections           *connection.Registry
	available             map[string]bool
	validateEngine        func(context.Context, profile.Profile) error
	deviceOps             *devicePolicyOps
	deactivate            func(string) error
	deactivationPending   bool
	recoveryPending       func() bool
	transports            *transport.Manager
	continuity            continuityState
	continuityDeferred    bool // protected by adminMu
	activeProfile         *profile.Summary
	activeConnection      *connection.Summary
	transportState        transport.Snapshot
	choiceEpoch           uint64
	writeConnectionState  func(string, []byte) error
	activateVPN           func(context.Context, Settings, *connection.Connection) error
	captureTestAWG        func(context.Context) (config.AWGOwnedState, error)
	restoreTestAWG        func(context.Context, config.AWGOwnedState) error
	connectionTestTimeout time.Duration
	testOverride          *connection.Selection
	testCancel            context.CancelFunc
	testStatus            *ConnectionTestResult
	testGuard             *connectionTestGuard
	testWorkers           sync.WaitGroup
	live                  bool
	vpnStarted            bool
	vpnRestart            bool
	vpnDone               <-chan error
	vpnCancel             context.CancelFunc
	settings              Settings
	states                map[contract.Channel]health.State
	selection             contract.Selection
	generation            uint64
	manual                contract.Channel
	lastError             string
	awgCleanupPending     bool
	publishSelection      func(contract.Selection) error
	clearAWG              func() error
	clearSlot             func() error
	policy                *policy.Policy
	bypass                *bypass.Manager
	bypassRunning         bool
	direct                *control.DirectServer
	directConfig          control.DirectConfig
	directLAN             lan.LAN
	// directDeps are the listener hooks; WAN and LAN are filled per reconcile.
	directDeps control.DirectDeps
	// lanCache bounds br-lan reads. router is the last discovered LAN (zero
	// until discovery first succeeds) and routerErr the current discovery
	// failure. renderedLAN is the LAN the device profile sets were rendered for.
	lanCache       *lan.Cache
	router         lan.LAN
	routerErr      string
	renderedLAN    lan.LAN
	renderProfiles func(map[string]contract.Class) error
	broker         *dnsbroker.Broker
	// basePolicy serves Full proxy and legacy presets. tunnelPolicy is the
	// separately persisted Tunnel profile. policy is the published view.
	basePolicy               *policy.Policy
	tunnelPolicy             *policy.Policy
	appliedMode              string
	routingDirty             bool
	routingDNSHandoffPending bool // protected by adminMu
	applyRoutingPolicy       func(*policy.Policy) error
	// routing: custom rules and routing policy API state (policy_api.go).
	routing routingState
	// roscom is the last RoscomVPN import job (roscomvpn_api.go), guarded by
	// mu; routingFetch replaces its HTTPS downloader in tests.
	roscom       *roscomJob
	routingFetch routingFetcher
	// roamSuspended mirrors what was last passed to SetRoamSuspended (held
	// while a connection test runs). Guarded by probeMu during rounds and tests.
	roamSuspended bool
	// queueing keeps CAKE on the AWG tunnel (Settings.TunnelQoS).
	queueing *qos.Manager
	sessions *control.Manager
	ctx      context.Context
	refresh  chan struct{}
}

func New(s Settings) *Controller {
	generation := uint64(1)
	if s.Version == 2 && s.SavedGeneration > 0 {
		generation = s.SavedGeneration
	}
	c := &Controller{history: newHistory(), settings: s, states: map[contract.Channel]health.State{}, selection: contract.Selection{General: contract.Down, Games: contract.Down}, generation: generation, choiceEpoch: 1, manual: contract.Down, refresh: make(chan struct{}, 1), lanCache: lan.NewCache(), renderProfiles: dataplane.UpdateProfiles}
	c.deviceOps = &devicePolicyOps{dataplane.BlockDevice, c.updateProfiles, dataplane.ClearDevice, WriteJSON}
	c.initializeWAN()
	return c
}

// resolveLAN returns the router LAN through the controller's cache. A non-nil
// error means discovery failed; the LAN is then zero, never the legacy
// fallback, so callers cannot mistake it for the real LAN.
func (c *Controller) resolveLAN(o dataplane.Options) (lan.LAN, error) {
	if !o.Net.IsZero() {
		return o.Net, o.Net.Validate()
	}
	var l lan.LAN
	var e error
	if c.lanCache != nil {
		l, e = c.lanCache.Resolve(o.LAN)
	} else {
		l, e = lan.Resolve(o.LAN)
	}
	if e != nil {
		return lan.LAN{}, e
	}
	return l, nil
}

// socketLAN is the per-request LAN of the control socket, which serves
// outside the admin lock.
func (c *Controller) socketLAN() (lan.LAN, error) {
	c.mu.RLock()
	o := c.settings.Options
	c.mu.RUnlock()
	return c.resolveLAN(o)
}

// refreshLAN re-reads the router LAN (through the cache). A successful read
// becomes the controller's LAN and so the direct proxy bind in use, which
// always follows the router's own address (effectiveDirect). The stored
// settings are not touched. A failure is reported and the last discovered
// LAN, if any, stays in use, so a transient read error restarts nothing.
// Callers hold adminMu.
func (c *Controller) refreshLAN() {
	router, err := c.resolveLAN(c.settings.Options)
	c.mu.Lock()
	if err != nil {
		c.routerErr = err.Error()
	} else {
		options := c.settings.Options
		if c.router != router && c.settings.EffectiveRoutingMode() == policy.ModeTunnel &&
			(options.DiscordMediaWholeLAN() || len(options.DiscordMediaClients) != 0) {
			c.routingDirty = true
		}
		c.router, c.routerErr = router, ""
	}
	known := c.router
	c.mu.Unlock()
	if c.broker != nil && !known.IsZero() {
		c.broker.SetRouter(known.Addr)
	}
}

// effectiveDirect is the direct proxy configuration in use: the stored one
// with its bind replaced by the router's discovered LAN address, once known.
// The stored bind stays as loaded from disk (see storedDirectDefault); no
// save, a direct_proxy change included, persists the discovered address.
// Callers hold c.mu (read or write) or adminMu.
func (c *Controller) effectiveDirect() control.DirectConfig {
	d := c.settings.DirectProxy
	if !c.router.IsZero() {
		d.Bind = c.router.Addr.String()
	}
	return d
}

// updateProfiles renders the device profiles of the current LAN and records
// that LAN; profiles outside it are skipped (see Status.IgnoredProfiles).
// Callers hold c.mu.
func (c *Controller) updateProfiles(profiles map[string]contract.Class) error {
	active, _ := dataplane.ActiveProfiles(profiles, c.router)
	render := c.renderProfiles
	if render == nil {
		render = dataplane.UpdateProfiles
	}
	if e := render(active); e != nil {
		return e
	}
	c.renderedLAN = c.router
	return nil
}

// syncProfiles re-renders the device profile sets when the router LAN differs
// from the LAN they were rendered for, i.e. only after the LAN appeared or
// changed; on a stable LAN it does nothing. Failures retry on later ticks.
func (c *Controller) syncProfiles() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.router.IsZero() || c.router == c.renderedLAN {
		return
	}
	if e := c.updateProfiles(c.settings.Options.Profiles); e != nil {
		c.lastError = "device profiles not updated for router LAN " + c.router.String() + "; retrying"
	}
}

// checkDeviceChange is the strict LAN check for a requested device profile:
// a new class needs a client of the current LAN (never the router, network or
// broadcast address). Removal needs only a private IPv4 address, so a profile
// left outside the LAN by a LAN change can still be deleted.
func (c *Controller) checkDeviceChange(client, value string) error {
	ip, e := netip.ParseAddr(client)
	if e != nil || !ip.Is4() || !ip.IsPrivate() {
		return fmt.Errorf("device needs a private LAN IPv4 address")
	}
	if value == "auto" {
		return nil
	}
	c.mu.RLock()
	router, routerErr := c.router, c.routerErr
	c.mu.RUnlock()
	if routerErr != "" || router.IsZero() {
		return fmt.Errorf("router LAN unknown; device profile not changed (%s)", routerErr)
	}
	if !router.IsClient(ip) {
		return fmt.Errorf("device %s is not a host of router LAN %s", client, router)
	}
	return nil
}

// checkDirectChange is the strict check for a direct proxy configuration sent
// through the API: the bind must be the router's own LAN address. While the
// LAN is unknown only enabled and port may change; the bind must then be the
// one in use (the last discovered address, or the stored one).
func (c *Controller) checkDirectChange(next control.DirectConfig) error {
	c.mu.RLock()
	router, routerErr, current := c.router, c.routerErr, c.effectiveDirect()
	c.mu.RUnlock()
	if routerErr == "" && !router.IsZero() {
		return control.ValidateDirect(next, router)
	}
	if next.Bind != current.Bind {
		return fmt.Errorf("router LAN unknown; the direct proxy bind cannot change until it is discovered (%s)", routerErr)
	}
	return control.ValidateDirectShape(next)
}
func (c *Controller) DNSRoute(_ contract.Class) (contract.Channel, uint64) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.dnsChannelLocked(), c.generation
}
func (c *Controller) ClientView(client, name string) (dnsbroker.View, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	profile, ok := c.settings.Options.Profiles[client]
	if !ok {
		return dnsbroker.View{}, false
	}
	class, source := c.policy.DomainDecision(name)
	if class != contract.Local {
		switch profile {
		case contract.Direct, contract.General:
			class = profile
			source = "device-profile"
		case contract.Games:
			if source != "vpn-required" && source != "direct-essential" && source != policy.CustomDirectSource {
				class = contract.Games
				source = "device-profile"
			}
		}
	}
	return dnsbroker.View{ID: "device:" + client + ":" + string(class), Class: class, Source: source, Channel: c.dnsChannelLocked(), Generation: c.generation}, true
}
func (c *Controller) Status() Status {
	c.mu.RLock()
	channels := map[contract.Channel]health.State{}
	for k, v := range c.states {
		channels[k] = v
	}
	profiles := map[string]contract.Class{}
	for k, v := range c.settings.Options.Profiles {
		profiles[k] = v
	}
	manual := "auto"
	if c.manual == contract.VLESS {
		manual = "vless"
	}
	s := Status{DirectBypassRunning: c.bypassRunning, Version: contract.RuntimeVersion, Selection: c.selection, ManualGames: manual, Generation: c.generation, TestClient: c.settings.Options.TestClient, DNSPort: c.settings.DNSPort, Profiles: profiles, Channels: channels, Updated: time.Now(), LastError: c.lastError}
	s.Requested = c.settings.Selection
	s.Proxy = c.transportState
	if c.continuity.bridge != nil {
		s.Continuity = &continuityStatus{Carrier: c.continuity.path.Channel, Active: c.appliedMode != policy.ModeDirect}
	}
	if c.history != nil {
		s.Diagnostics = c.history.Summary(c.wan.Snapshot())
		s.Diagnostics.SnapshotPending = c.diagnosticSavePending.Load()
	}
	if c.testStatus != nil {
		copy := *c.testStatus
		s.ConnectionTest = &copy
	}
	if c.activeConnection != nil {
		copy := *c.activeConnection
		copy.Capabilities.RequiredComponents = append([]string{}, copy.Capabilities.RequiredComponents...)
		s.ActiveConnection = &copy
	}
	_, s.IgnoredProfiles = dataplane.ActiveProfiles(c.settings.Options.Profiles, c.router)
	s.DirectProxy = control.DirectStatus{Config: c.effectiveDirect()}
	if c.direct != nil {
		s.DirectProxy = c.direct.Status()
	}
	if s.DirectProxy.LAN == "" && !c.router.IsZero() {
		s.DirectProxy.LAN = c.router.String()
	}
	if c.routerErr != "" {
		s.DirectProxy.LANError = c.routerErr
		if c.direct == nil && s.DirectProxy.Config.Enabled && s.DirectProxy.Error == "" {
			s.DirectProxy.Error = "router LAN unknown; the direct listener waits for LAN discovery"
		}
	}
	c.mu.RUnlock()
	if c.sessions != nil {
		s.DirectSession = c.sessions.Current()
	}
	return s
}
func (c *Controller) Handle(r control.Request) (any, error) {
	switch r.Command {
	case "status":
		return c.Status(), nil
	case "refresh":
		select {
		case c.refresh <- struct{}{}:
		default:
		}
		return map[string]bool{"scheduled": true}, nil
	case "games":
		return nil, fmt.Errorf("use API select for managed profiles")
	case "profile":
		c.refreshLAN()
		if e := c.checkDeviceChange(r.Client, r.Value); e != nil {
			return nil, e
		}
		return c.handleDevice(r.Client, r.Value)
	case "direct-session":
		mac, e := control.Lease(r.Client)
		if e != nil {
			return nil, e
		}
		ttl, e := time.ParseDuration(r.TTL)
		if e != nil {
			return nil, e
		}
		return c.sessions.Start(c.ctx, time.Now(), r.Client, mac, ttl)
	case "direct-stop":
		e := c.sessions.Stop()
		return map[string]bool{"closed": e == nil}, e
	}
	return nil, fmt.Errorf("unknown command")
}

// quiesceSlot runs before every replacement. Old AWG connection marks are
// unaffected; only the reusable imported slot is invalidated.
func (c *Controller) quiesceSlot() error {
	if !c.vpnStarted {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	down := contract.Selection{General: contract.Down, Games: contract.Down}
	if e := dataplane.UpdateSelection(down, false); e != nil {
		return e
	}
	c.selection = down
	c.activeProfile = nil
	c.generation++
	return dataplane.ClearSlot()
}

func (c *Controller) quiesceConnections() error {
	if !c.vpnStarted {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	from := c.activeConnection
	down := contract.Selection{General: contract.Down, Games: contract.Down}
	c.pauseContinuityLocked(c.continuity.path.Channel)
	err := c.publishEgressLocked(down)
	if err == nil {
		c.selection = down
		c.activeProfile = nil
		c.activeConnection = nil
		c.transportState.Selection = down
		c.transportState.ActiveConnection = nil
		c.transportState.Active = nil
		c.transportState.Pending = true
		c.transportState.Reason = "connection transition pending"
		c.generation++
	}
	c.recordCleanup("selection", "nft", contract.Down, from, err)
	if err != nil {
		return err
	}
	clear := c.clearAWG
	if clear == nil {
		clear = dataplane.ClearAWG
	}
	err = clear()
	c.recordCleanup("selection", "conntrack", contract.AWG, from, err)
	if err != nil {
		return err
	}
	clear = c.clearSlot
	if clear == nil {
		clear = dataplane.ClearSlot
	}
	err = clear()
	c.recordCleanup("selection", "conntrack", contract.Gecko, from, err)
	return err
}

func (c *Controller) quiesceChannel(channel contract.Channel, reason string) error {
	if !c.vpnStarted {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pauseContinuityLocked(channel)
	next := c.selection
	affected := next.General == channel || next.Games == channel
	if next.General == channel {
		next.General = contract.Down
	}
	if next.Games == channel {
		next.Games = contract.Down
	}
	if next != c.selection {
		err := c.publishEgressLocked(next)
		c.recordDecision(diagnostic.Decision{At: time.Now(), Epoch: c.choiceEpoch, From: summaryIdentity(c.activeConnection), Reason: reason, Stage: "nft", Channel: channel, Outcome: operationOutcome(err)})
		if err != nil {
			return err
		}
		c.selection = next
	}
	c.generation++
	if affected {
		c.activeProfile = nil
		c.activeConnection = nil
		c.transportState.Active = nil
		c.transportState.ActiveConnection = nil
		c.transportState.Pending = true
		c.transportState.Reason = reason
	}
	c.transportState.Selection = next
	if channel == contract.Gecko {
		c.transportState.ReserveConnection = nil
		c.transportState.ReserveWarm = false
		clear := c.clearSlot
		if clear == nil {
			clear = dataplane.ClearSlot
		}
		err := clear()
		c.recordDecision(diagnostic.Decision{At: time.Now(), Epoch: c.choiceEpoch, Reason: reason, Stage: "conntrack", Channel: channel, Outcome: operationOutcome(err)})
		return err
	}
	if channel == contract.AWG {
		clear := c.clearAWG
		if clear == nil {
			clear = dataplane.ClearAWG
		}
		err := clear()
		c.recordDecision(diagnostic.Decision{At: time.Now(), Epoch: c.choiceEpoch, Reason: reason, Stage: "conntrack", Channel: channel, Outcome: operationOutcome(err)})
		return err
	}
	return fmt.Errorf("unsupported cleanup channel")
}
func (c *Controller) round(ctx context.Context) {
	if !c.probeMu.TryLock() {
		return
	}
	defer c.probeMu.Unlock()

	c.adminMu.Lock()
	settings, manager, epoch := c.settings, c.transports, c.choiceEpoch
	if !settings.Enabled || manager == nil || c.testOverride != nil || (c.testStatus != nil && c.testStatus.Phase == "recovery-pending") {
		c.adminMu.Unlock()
		return
	}
	registry, order := c.continuityCandidates()
	var legacy profile.Registry
	if settings.Version != 2 {
		legacy = *c.registry
		legacy.Profiles = slices.Clone(legacy.Profiles)
	}
	if c.historyPath != "" {
		lifetime := c.ctx
		if lifetime == nil {
			lifetime = ctx
		}
		c.wan.Start(lifetime)
	}
	c.adminMu.Unlock()

	// WAN probes and carrier admission may block for their full budget. The
	// transport manager owns that work while LuCI can read and save local state.
	if err := manager.SetHealthPolicy(settings.HealthPolicy); err != nil {
		return
	}
	manager.SetWarmReserve(settings.warmPolicy())
	before := manager.Snapshot()
	var next transport.Snapshot
	if settings.Version == 2 {
		if c.roamSuspended {
			manager.SetRoamSuspended(false)
			c.roamSuspended = false
		}
		next = manager.StepConnections(ctx, time.Now(), registry, settings.Selection, order, epoch)
	} else {
		result := health.Result{}
		present := health.Present(contract.AWG)
		if present {
			result = health.Probe(ctx, contract.AWG)
		}
		next = manager.Step(ctx, time.Now(), result, present, &legacy, settings.PrimaryGroup, settings.ProfileSelection)
	}

	c.adminMu.Lock()
	if !c.roundCurrent(manager, epoch, settings) {
		c.adminMu.Unlock()
		return
	}
	c.publishTransport(before, next)
	c.recordRound(next)
	c.mu.RLock()
	warm := settings.Version == 2 && !c.transportState.Pending
	c.mu.RUnlock()
	c.adminMu.Unlock()

	// Reserve work starts only after publication of a healthy/default path.
	// The manager checks the generation again before it touches the standby.
	if warm {
		if warmed, changed := manager.StepWarmReserve(ctx, time.Now(), registry, settings.Selection, order, epoch); changed {
			c.adminMu.Lock()
			if c.roundCurrent(manager, epoch, settings) {
				c.publishTransport(next, warmed)
				next = warmed
			}
			c.adminMu.Unlock()
		}
	}
	if before.AWG.Up != next.AWG.Up || before.AWG.Reason != next.AWG.Reason || before.Slot.Up != next.Slot.Up || before.LastError != next.LastError {
		c.saveDiagnostics()
	}
}

// Callers hold adminMu. A request accepted during a probe wins over its result.
func (c *Controller) roundCurrent(manager *transport.Manager, epoch uint64, settings Settings) bool {
	return c.settings.Enabled && !c.vpnRestart && c.transports == manager && c.choiceEpoch == epoch &&
		c.settings.Version == settings.Version && c.settings.PrimaryGroup == settings.PrimaryGroup &&
		c.settings.ProfileSelection == settings.ProfileSelection
}

// warmPolicy is the effective warm reserve for the transport manager; the
// legacy (v1) step has no reserve slot and always runs cold.
func (s Settings) warmPolicy() transport.WarmPolicy {
	w := s.EffectiveWarmReserve()
	return transport.WarmPolicy{Enabled: s.Version == 2 && w.Enabled, Interval: time.Duration(w.IntervalSeconds) * time.Second}
}

// Remember partial AWG cleanup independently of the manager's health
// transition. Native reuse always requires successful cleanup.
func (c *Controller) publishTransport(before, next transport.Snapshot) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.settings.Version == 2 && next.Generation != c.choiceEpoch {
		return
	}
	from := c.activeConnection
	c.transportState = next
	defer func() {
		c.transportState.Selection = c.selection
		c.transportState.ActiveConnection = c.activeConnection
		c.transportState.Active = c.activeProfile
		if c.transportState.ReserveConnection != nil && c.activeConnection != nil && c.transportState.ReserveConnection.ID == c.activeConnection.ID && c.transportState.ReserveConnection.Revision == c.activeConnection.Revision {
			c.transportState.ReserveConnection = nil
		}
		if c.transportState.ReserveConnection == nil {
			c.transportState.ReserveWarm = false
		}
		if c.transportState.Pending {
			if c.transportState.DesiredConnection == nil {
				c.transportState.DesiredConnection = next.ActiveConnection
			}
			if c.transportState.DesiredSelection == nil {
				desired := next.Selection
				c.transportState.DesiredSelection = &desired
			}
		}
	}()
	c.states = map[contract.Channel]health.State{contract.AWG: next.AWG, contract.Gecko: next.Slot}
	if next.Pending {
		c.lastError = next.LastError
		return
	}
	soft := c.settings.Version == 2 && next.AWG.Degraded
	if (before.AWG.Healthy() && !next.AWG.Healthy() && !soft) || (before.AWG.Failures < 3 && next.AWG.Failures >= 3) {
		c.awgCleanupPending = true
	}
	set := func(s contract.Selection) error {
		if s == c.selection {
			return nil
		}
		if e := c.publishEgressLocked(s); e != nil {
			return e
		}
		c.selection = s
		c.generation++
		return nil
	}
	if c.awgCleanupPending {
		c.pauseContinuityLocked(contract.AWG)
		down := c.selection
		if down.General == contract.AWG {
			down.General = contract.Down
		}
		if down.Games == contract.AWG {
			down.Games = contract.Down
		}
		if e := set(down); e != nil {
			c.lastError = "selection update failed; AWG cleanup pending"
			c.transportState.Pending = true
			c.transportState.Reason = "publication_pending"
			c.recordPublication(from, next, "nft", "failed")
			return
		}
		if c.selection.General == contract.Down {
			c.activeProfile = nil
			c.activeConnection = nil
		}
		if c.continuity.bridge != nil && continuityPath(next).Channel == contract.Gecko {
			// The stable application flows and qualified Hysteria2 carrier own
			// different marks. Resume forwarding before retrying native cleanup.
			defer func() {
				if !c.clearFailedAWGLocked(from, next) && c.lastError == "" {
					c.lastError = "AWG cleanup failed; retry pending"
				}
			}()
		} else if !c.clearFailedAWGLocked(from, next) {
			c.lastError = "AWG cleanup failed; retry pending"
			c.transportState.Pending = true
			c.transportState.Reason = "cleanup_pending"
			return
		}
	}
	if e := set(next.Selection); e != nil {
		c.lastError = "selection update failed"
		c.transportState.Pending = true
		c.transportState.Reason = "publication_pending"
		c.recordPublication(from, next, "nft", "failed")
		return
	}
	c.activeProfile = next.Active
	c.activeConnection = next.ActiveConnection
	c.lastError = next.LastError
	changed := summaryIdentity(from) != summaryIdentity(next.ActiveConnection) || before.Selection != next.Selection
	if c.continuity.bridge != nil {
		prevPath := c.continuity.path
		if err := c.selectContinuityLocked(next); err != nil || changed || prevPath != c.continuity.path {
			c.recordPublication(from, next, "selection", operationOutcome(err))
		}
	} else if changed {
		c.recordPublication(from, next, "nft", "applied")
	}
}

func (c *Controller) clearFailedAWGLocked(from *connection.Summary, next transport.Snapshot) bool {
	clear := c.clearAWG
	if clear == nil {
		clear = dataplane.ClearAWG
	}
	err := clear()
	c.awgCleanupPending = err != nil
	c.recordPublication(from, next, "conntrack", operationOutcome(err))
	return err == nil
}

// startVPN is separate from the controller API lifetime. A clean-image direct
// listener can use the controller without installing VPN guards or DNS redirects.
func (c *Controller) startVPN() error {
	mode := c.settings.EffectiveRoutingMode()
	p := c.viewForMode(mode)
	c.continuityDeferred = p.Bypass()
	if !c.continuityDeferred {
		if e := c.startContinuity(); e != nil {
			return e
		}
	}
	defer func() {
		if !c.vpnStarted {
			c.stopContinuity()
		}
	}()
	if e := dataplane.ClearSession(); e != nil {
		return e
	}
	snap, e := dataplane.CurrentSnapshot()
	if e != nil {
		return e
	}
	b, e := c.vpnBatch(p, snap.TableExists)
	if e != nil {
		return e
	}
	o := b.Options
	if p.Bypass() {
		boot, err := dataplane.PrepareRoutingBootGuard(c.basePolicy, o)
		if err != nil {
			return err
		}
		b.Nft += boot
	}
	broker := dnsbroker.New(p, c, dnsbroker.NewKernelMappings())
	broker.LocalPort = c.settings.LocalDNSPort
	broker.WAN = o.WAN
	broker.FilterPath = dnsbroker.DefaultFilterPath
	if !c.router.IsZero() {
		broker.Router = c.router.Addr
	}
	c.broker = broker
	if e = config.InitRoutingDNS(c.ctx, p.Bypass(), c.router.Addr); e != nil {
		return e
	}
	if !p.Bypass() {
		if e = c.startRoutingDNS(); e != nil {
			return e
		}
	}
	if e = dataplane.Apply(b); e != nil {
		c.stopRoutingDNS()
		return e
	}
	c.mu.Lock()
	c.renderedLAN = b.LAN
	c.policy, c.appliedMode, c.routingDirty = p, mode, false
	c.mu.Unlock()
	c.routingDNSHandoffPending = false
	quiesce := c.quiesceSlot
	if c.settings.Version == 2 {
		quiesce = c.quiesceConnections
	}
	c.transports = transport.New(&transport.ProcessBackend{WAN: o.WAN}, func(ctx context.Context, p profile.Profile) health.Result {
		return health.ProbeCapabilities(ctx, contract.Gecko, p.Capabilities.UDP)
	}, quiesce)
	c.roamSuspended = false
	if c.settings.Version == 2 {
		c.transports.SetAWGBackend(transport.NativeAWG{WAN: o.WAN})
		c.configureContinuityProbes()
		c.transports.SetChannelCleanup(c.quiesceChannel)
		c.transports.SetDecisionRecorder(c.recordDecision)
		c.transports.SetAttemptRecorder(c.recordAttempt)
	}
	c.vpnStarted = true
	return nil
}

// vpnBatch renders the VPN dataplane for the current settings and router LAN.
// Device profiles outside the LAN are skipped, never an error.
func (c *Controller) vpnBatch(p *policy.Policy, replace bool) (dataplane.Batch, error) {
	o := c.settings.Options
	o.Replace = replace
	o.Selection = c.selection
	if c.continuity.bridge != nil {
		o.Continuity = true
		o.Selection = contract.Selection{General: contract.Continuity, Games: contract.Continuity}
	}
	o.ManualGames = false
	o.DNSPort = c.settings.DNSPort
	if o.Net.IsZero() {
		o.Net = c.router
	}
	return dataplane.Build(p, o)
}

func (c *Controller) Run(ctx context.Context, explicitPolicy *policy.Policy) error {
	lock, settings, e := readOwnedSettings("/var/run/flr-runtime/controller.lock", ReadSettings)
	if e != nil {
		return e
	}
	defer lock.Close()
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	c.settings = settings
	c.generation = 1
	if settings.Version == 2 && settings.SavedGeneration > 0 {
		c.generation = settings.SavedGeneration
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c.ctx = ctx
	c.stateDir = StateDir
	c.historyPath = "/var/run/flr-runtime/history.json"
	defer func() { cancel(); c.wan.Wait() }()
	c.sessions = control.NewManager(&control.ProcessBackend{WAN: c.settings.Options.WAN})
	defer c.sessions.Stop()
	if e = config.RetireLegacy(); e != nil {
		return e
	}
	if e = transport.CleanupStalePins(); e != nil {
		return e
	}
	e = func() error {
		admin, err := lockPrivateAdmin(StateDir)
		if err != nil {
			return err
		}
		defer admin.Close()
		if err = c.initializeAdmin(true); err != nil {
			return err
		}
		if explicitPolicy != nil {
			c.basePolicy = c.withCustomRules(explicitPolicy, StateDir)
			return nil
		}
		base, report, err := c.routingProfile(policy.ModeSplit).loadRoutingPolicy()
		if err != nil {
			return err
		}
		c.basePolicy = base
		if report.OverlayError != "" {
			fmt.Fprintln(os.Stderr, report.OverlayError)
		}
		if report.CustomError != "" {
			c.lastError = report.CustomError + "; custom routing rules ignored"
		}
		if err = c.prepareRoutingProfiles(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			c.tunnelPolicy = base.ForMode(policy.ModeFull)
		}
		return nil
	}()
	if e != nil {
		return e
	}
	c.appliedMode = c.settings.EffectiveRoutingMode()
	c.policy = c.viewForMode(c.appliedMode)
	if e = c.recoverConnectionTest(ctx); e != nil {
		return e
	}
	c.bypass = &bypass.Manager{}
	defer c.bypass.Stop(context.Background())
	c.live = true
	defer func() {
		cancel()
		c.adminMu.Lock()
		c.live = false
		if c.testCancel != nil {
			c.testCancel()
		}
		if c.transports != nil {
			c.transports.Shutdown()
		}
		c.stopRoutingDNS()
		c.stopContinuity()
		c.adminMu.Unlock()
		c.testWorkers.Wait()
	}()
	defer func() {
		c.mu.RLock()
		d := c.direct
		c.mu.RUnlock()
		if d != nil {
			d.Stop()
		}
	}()
	done := make(chan error, 4)
	go func() { done <- control.ServeAPI(ctx, c.HandleAPI) }()
	go func() {
		done <- control.Serve(ctx, c.socketLAN, func(r control.Request) (any, error) { c.adminMu.Lock(); defer c.adminMu.Unlock(); return c.Handle(r) })
	}()
	speedCtx, stopSpeed := context.WithCancel(ctx)
	speedDone := make(chan struct{})
	go func() { defer close(speedDone); c.runDailySpeedTests(speedCtx) }()
	defer func() { stopSpeed(); <-speedDone }()
	ticker := time.NewTicker(health.Interval)
	defer ticker.Stop()
	for {
		e = nil
		c.adminMu.Lock()
		// The LAN is re-read every tick so the direct bind, device profiles and
		// DNS broker follow a LAN that appears or changes after start.
		c.refreshLAN()
		c.reconcileDirect(ctx)
		bypassConfig := c.settings.DirectBypass
		if c.appliedMode == policy.ModeDirect || c.settings.EffectiveRoutingMode() == policy.ModeDirect {
			bypassConfig.Enabled = false
		}
		bypassError := c.bypass.Reconcile(ctx, bypassConfig, c.settings.Options.WAN)
		c.mu.Lock()
		c.bypassRunning = bypassConfig.Enabled && bypassError == nil
		if bypassError != nil {
			c.lastError = bypassError.Error()
		}
		c.mu.Unlock()
		enabled := c.settings.Enabled
		if enabled && c.vpnStarted && c.vpnRestart {
			if c.transports != nil {
				e = c.transports.Shutdown()
			}
			c.stopRoutingDNS()
			c.stopContinuity()
			c.vpnStarted = false
			c.transports = nil
			c.vpnRestart = false
		}
		if e == nil && enabled && c.vpnStarted {
			c.reconcileRoutingMode()
			c.reconcileQueueing(true)
		} else if !enabled {
			c.reconcileQueueing(false)
		}
		if e == nil && enabled && !c.vpnStarted {
			e = c.startVPN()
		} else if !enabled {
			if c.vpnStarted {
				if c.transports != nil {
					e = c.transports.Shutdown()
				}
				c.stopRoutingDNS()
				c.stopContinuity()
				c.sessions.Stop()
				c.vpnStarted = false
				c.transports = nil
				c.mu.Lock()
				c.selection = contract.Selection{General: contract.Down, Games: contract.Down}
				c.activeProfile = nil
				c.activeConnection = nil
				c.transportState = transport.Snapshot{Requested: c.settings.Selection, Selection: c.selection}
				c.states = map[contract.Channel]health.State{}
				c.generation++
				c.mu.Unlock()
			}
			// Retry an interrupted disable after a controller crash. A clean image
			// without an owner or rollback checkpoint needs no VPN dataplane action.
			if c.restorationPending() && e == nil {
				c.deactivationPending = true
				e = c.deactivate("/etc/flr-runtime/backup")
				if e == nil {
					c.deactivationPending = false
				}
			}
		}
		if e == nil && c.vpnStarted {
			c.syncProfiles()
		}
		dnsDone := c.vpnDone
		c.adminMu.Unlock()
		if e != nil {
			return e
		}
		if enabled {
			if e = dataplane.EnsureRoutes(); e != nil {
				c.mu.Lock()
				c.lastError = "route refresh blocked"
				c.mu.Unlock()
			} else {
				c.round(ctx)
			}
		}
		if s := c.sessions.Current(); s != nil {
			ip, mac := control.LeaseAddress(s.MAC)
			c.sessions.Tick(time.Now(), ip, mac)
		}
		if e = WriteJSON("/var/run/flr-runtime/status.json", c.Status()); e != nil {
			return e
		}
		select {
		case <-ctx.Done():
			return nil
		case e = <-done:
			if e != nil {
				return e
			}
		case e = <-dnsDone:
			if e != nil && e != context.Canceled {
				return e
			}
		case <-ticker.C:
		case <-c.refresh:
		}
	}
}

// Reconcile independently of VPN activation. Listener failures remain visible
// and refresh/settings retries them; there is no fallback to a wildcard bind.
// The listener binds the router's LAN address as discovered on this tick, and
// it is not started on the legacy fallback while the LAN is unknown.
func (c *Controller) reconcileDirect(ctx context.Context) {
	c.mu.RLock()
	config := c.effectiveDirect()
	old := c.direct
	router, routerErr := c.router, c.routerErr
	c.mu.RUnlock()
	if old != nil && c.directConfig == config && c.directLAN == router && (!config.Enabled || old.Status().Running) {
		return
	}
	if old != nil {
		if e := old.Stop(); e != nil {
			c.mu.Lock()
			c.lastError = "direct listener cleanup failed"
			c.mu.Unlock()
			return
		}
	}
	if router.IsZero() {
		c.mu.Lock()
		c.direct = nil
		c.directConfig = config
		c.directLAN = router
		if config.Enabled {
			c.lastError = "direct listener unavailable; router LAN discovery failed: " + routerErr
		}
		c.mu.Unlock()
		return
	}
	deps := c.directDeps
	deps.WAN = c.settings.Options.WAN
	deps.LAN = router
	next := control.NewDirectServer(config, deps)
	e := next.Start(ctx)
	c.mu.Lock()
	c.direct = next
	c.directConfig = config
	c.directLAN = router
	if e != nil {
		c.lastError = "direct listener unavailable; verify LAN address/port and retry refresh"
	}
	c.mu.Unlock()
}

// reconcileRoutingMode applies a stored routing mode change to the running
// VPN without a restart. The fallback, static sets, and outstanding DNS
// bindings are published together. Established flows keep their marks.
// A failure retries on the next tick.
// Callers hold adminMu.
func (c *Controller) reconcileRoutingMode() {
	mode := c.settings.EffectiveRoutingMode()
	if c.basePolicy == nil || (mode == c.appliedMode && !c.routingDirty && !c.routingDNSHandoffPending) {
		return
	}
	view := c.viewForMode(mode)
	if c.continuityDeferred && !view.Bypass() {
		if e := c.enableDeferredContinuity(); e != nil {
			c.mu.Lock()
			c.lastError = e.Error()
			c.mu.Unlock()
			return
		}
	}
	apply := c.applyRoutingPolicy
	if apply == nil {
		apply = c.switchRoutingPolicy
	}
	if e := apply(view); e != nil {
		c.mu.Lock()
		c.lastError = "routing mode " + mode + " not applied yet; retrying"
		c.mu.Unlock()
		return
	}
	c.mu.Lock()
	c.policy, c.appliedMode, c.routingDirty = view, mode, false
	c.mu.Unlock()
}

// reconcileQueueing keeps the owner's tunnel queueing on flr_awg while the VPN
// runs and removes FLR's qdiscs when it is turned off or the VPN stops.
// Callers hold adminMu.
func (c *Controller) reconcileQueueing(vpn bool) {
	if c.queueing == nil {
		c.queueing = &qos.Manager{Run: func(name string, args ...string) ([]byte, error) {
			r := native.Execute(context.Background(), native.Limit(name), "", name, args...)
			return append(r.Stdout, r.Stderr...), r.Err
		}}
	}
	cfg := c.settings.effectiveTunnelQoS()
	if !vpn {
		cfg = qos.Config{}
	}
	_, statErr := os.Stat("/sys/class/net/" + qos.Device)
	if e := c.queueing.Reconcile(cfg, statErr == nil); e != nil {
		c.mu.Lock()
		c.lastError = e.Error()
		c.mu.Unlock()
	}
}
