package transport

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/MyHeartRaces/FLR/runtime/internal/connection"
	"github.com/MyHeartRaces/FLR/runtime/internal/contract"
	"github.com/MyHeartRaces/FLR/runtime/internal/health"
	"github.com/MyHeartRaces/FLR/runtime/internal/profile"
)

type fakeAWG struct {
	result   *health.Result
	active   string
	switches []string
	good     map[string]bool
	events   *[]string
	// failSwitch: Switch reports an error and the previous interface stays.
	failSwitch map[string]bool
}

func (a *fakeAWG) Switch(_ context.Context, c connection.Connection) error {
	if a.failSwitch[c.ID] {
		a.switches = append(a.switches, c.ID)
		return fmt.Errorf("native AWG switch failed; previous owned state restored")
	}
	a.active = c.ID
	a.switches = append(a.switches, c.ID)
	if a.events != nil {
		*a.events = append(*a.events, "switch")
	}
	return nil
}
func (a *fakeAWG) Probe(_ context.Context) health.Result {
	if a.result != nil {
		return *a.result
	}
	if a.good[a.active] {
		return awgTiming(100)
	}
	return health.Result{Measured: true}
}
func (a *fakeAWG) Present() bool { return a.active != "" }

type disappearingAWG struct {
	fakeAWG
	disappearAfterProbe bool
}

func (a *disappearingAWG) Probe(ctx context.Context) health.Result {
	result := a.fakeAWG.Probe(ctx)
	if a.disappearAfterProbe {
		a.active = ""
	}
	return result
}

func managedConnection(t *testing.T, family, id string, octet int) connection.Connection {
	t.Helper()
	raw := fmt.Sprintf("hy2://public-test@192.0.2.%d:443?obfs=salamander&obfs-password=public-obfs", octet)
	if family == "awg" {
		key := "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
		raw = fmt.Sprintf("[Interface]\nPrivateKey=%s\nHeaderProtectionKey=%s\nAddress=10.77.0.2/32\nS1=12\nS2=12\nS3=12\nS4=12\n[Peer]\nPublicKey=%s\nPresharedKey=%s\nEndpoint=192.0.2.%d:51820\nAllowedIPs=0.0.0.0/0\n", key, key, key, key, octet)
	}
	items, err := connection.ParseImport([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	c := items[0]
	c.ID = id
	return c
}
func TestConnectionOrderedModesAffinityAndGeneration(t *testing.T) {
	a := managedConnection(t, "awg", "a", 10)
	h := managedConnection(t, "hy2", "h", 20)
	r := &connection.Registry{Version: 2, Connections: []connection.Connection{a, h}}
	order := connection.DefaultOrder(r)
	order.Families[0], order.Families[1] = "hy2", "awg"
	b := &fakeBackend{}
	awg := &fakeAWG{good: map[string]bool{"a": true}}
	m := New(b, func(context.Context, profile.Profile) health.Result { return health.Result{TCP: true, UDP: true} }, func() error { return nil })
	m.SetAWGBackend(awg)
	now := time.Unix(100, 0)
	s := m.StepConnections(context.Background(), now, r, connection.Selection{Mode: "auto"}, order, 1)
	if s.ActiveConnection == nil || s.ActiveConnection.ID != "h" || len(awg.switches) != 0 {
		t.Fatal("HY2-first order ignored")
	}
	order = connection.DefaultOrder(r)
	s = m.StepConnections(context.Background(), now.Add(5*time.Second), r, connection.Selection{Mode: "auto"}, order, 1)
	if s.ActiveConnection == nil || s.ActiveConnection.ID != "h" || len(b.starts) != 1 {
		t.Fatal("order metadata edit disturbed healthy affinity")
	}
	s = m.StepConnections(context.Background(), now.Add(10*time.Second), r, connection.Selection{Mode: "auto"}, order, 2)
	if s.ActiveConnection == nil || s.ActiveConnection.ID != "a" || s.Generation != 2 || s.Selection.General != contract.AWG || b.alive {
		t.Fatal("explicit reselect generation did not use new order")
	}
}
func TestConnectionPinnedAndTransportFailuresHaveNoHiddenFallback(t *testing.T) {
	a := managedConnection(t, "awg", "a", 10)
	h := managedConnection(t, "hy2", "h", 20)
	r := &connection.Registry{Version: 2, Connections: []connection.Connection{a, h}}
	for _, selection := range []connection.Selection{{Mode: "connection", ID: "a"}, {Mode: "transport", Family: "awg"}} {
		b := &fakeBackend{}
		awg := &fakeAWG{good: map[string]bool{}}
		m := New(b, func(context.Context, profile.Profile) health.Result { return health.Result{TCP: true, UDP: true} }, func() error { return nil })
		m.SetAWGBackend(awg)
		s := m.StepConnections(context.Background(), time.Unix(100, 0), r, selection, connection.DefaultOrder(r), 1)
		if s.Selection.General != contract.Down || s.Requested != selection || len(b.starts) != 0 {
			t.Fatal("failed manual choice silently fell back")
		}
		m.StepConnections(context.Background(), time.Unix(101, 0), r, selection, connection.DefaultOrder(r), 1)
		if len(awg.switches) != 1 {
			t.Fatal("manual retry bypassed cooldown")
		}
	}
}
func TestPinnedAWGContinuesProbingLoadedPeerDuringRecovery(t *testing.T) {
	t.Run("same interface remains loaded", func(t *testing.T) { testPinnedAWGRecovery(t, false) })
	t.Run("interface disappears after last probe", func(t *testing.T) { testPinnedAWGRecovery(t, true) })
}

func testPinnedAWGRecovery(t *testing.T, disappear bool) {
	t.Helper()
	a := managedConnection(t, "awg", "a", 10)
	h := managedConnection(t, "hy2", "h", 20)
	r := &connection.Registry{Version: 2, Connections: []connection.Connection{a, h}}
	order := connection.DefaultOrder(r)
	selection := connection.Selection{Mode: "connection", ID: a.ID}
	backend := &fakeBackend{}
	native := &disappearingAWG{fakeAWG: fakeAWG{good: map[string]bool{a.ID: true}}}
	m := New(backend, nil, nil)
	m.SetAWGBackend(native)
	now := time.Unix(1000, 0)
	step := func() Snapshot {
		s := m.StepConnections(context.Background(), now, r, selection, order, 1)
		now = now.Add(health.Interval)
		return s
	}
	if s := step(); s.Selection.General != contract.AWG {
		t.Fatal("fixture did not start on AWG")
	}
	key := connectionKey(a)
	// Reproduce a still-loaded interface with previously accumulated backoff.
	for i := 0; i < 4; i++ {
		m.cool(key, now.Add(-10*time.Minute))
	}
	native.good[a.ID] = false
	for i := 0; i < 3; i++ {
		step()
	}
	if s := m.Snapshot(); s.Selection.General != contract.Down || !native.Present() {
		t.Fatalf("fixture did not leave the failed AWG interface loaded: %+v", s)
	}
	if !m.retries[key].after.After(now.Add(time.Minute)) {
		t.Fatal("fixture did not reproduce a backoff longer than the recovery window")
	}

	native.good[a.ID] = true
	for i := 0; i <= 12; i++ {
		at := now
		native.disappearAfterProbe = disappear && i == 12
		s := step()
		if !s.AWG.LastCheck.Equal(at) {
			t.Fatalf("recovery sample %d was skipped while the same AWG peer remained loaded", i+1)
		}
		if i < 12 && s.Selection.General != contract.Down {
			t.Fatalf("restored AWG before the clean recovery window at sample %d", i+1)
		}
	}
	s := m.Snapshot()
	if disappear {
		if s.Selection.General != contract.Down || len(native.switches) != 1 || !m.retries[key].after.After(now) {
			t.Fatalf("missing AWG interface bypassed setup backoff: route=%v switches=%v retry=%+v", s.Selection, native.switches, m.retries[key])
		}
		return
	}
	if s.ActiveConnection == nil || s.ActiveConnection.ID != a.ID || s.Selection.General != contract.AWG || s.Selection.Games != contract.AWG {
		t.Fatalf("AWG did not recover after the full clean window: %+v", s)
	}
	if len(native.switches) != 1 || len(backend.starts) != 0 || !m.retries[key].after.IsZero() {
		t.Fatalf("recovery reapplied the interface, used a fallback, or retained backoff: switches=%v starts=%v retry=%+v", native.switches, backend.starts, m.retries[key])
	}
}

func TestManualAWGHandoffPreservesHealthyHysteriaUntilQualified(t *testing.T) {
	a := managedConnection(t, "awg", "a", 10)
	h := managedConnection(t, "hy2", "h", 20)
	r := &connection.Registry{Version: 2, Connections: []connection.Connection{a, h}}
	order := connection.DefaultOrder(r)
	backend := &fakeBackend{}
	native := &fakeAWG{good: map[string]bool{"a": true}}
	var cleaned []contract.Channel
	quiesced := 0
	m := New(backend, func(context.Context, profile.Profile) health.Result {
		return health.Result{Measured: true, TCP: true, UDP: true}
	}, func() error { quiesced++; return nil })
	m.SetAWGBackend(native)
	m.SetChannelCleanup(func(ch contract.Channel, _ string) error {
		cleaned = append(cleaned, ch)
		return nil
	})
	now := time.Unix(100, 0)
	old := connection.Selection{Mode: "connection", ID: "h"}
	requested := connection.Selection{Mode: "connection", ID: "a"}
	s := m.StepConnections(context.Background(), now, r, old, order, 1)
	if s.ActiveConnection == nil || s.ActiveConnection.ID != "h" || !backend.alive {
		t.Fatal("fixture did not publish Hysteria")
	}
	m.connectionState().health[connectionKey(a)] = health.State{Initialized: true, Degraded: true, Reason: "sustained_failures"}
	quiesced = 0
	cleaned = nil
	for i := 1; i <= 12; i++ {
		s = m.StepConnections(context.Background(), now.Add(time.Duration(i)*5*time.Second), r, requested, order, 2)
		if !s.Pending || s.Requested != requested || s.Selection.General != contract.Gecko ||
			s.ActiveConnection == nil || s.ActiveConnection.ID != "h" ||
			s.DesiredConnection == nil || s.DesiredConnection.ID != "a" ||
			s.DesiredSelection == nil || s.DesiredSelection.General != contract.AWG || !backend.alive {
			t.Fatalf("recovery round %d did not preserve the working route with AWG pending: owner=%v route=%v pending=%v", i, s.ActiveConnection, s.Selection, s.Pending)
		}
	}
	s = m.StepConnections(context.Background(), now.Add(65*time.Second), r, requested, order, 2)
	if s.Pending || s.Selection.General != contract.AWG || s.ActiveConnection == nil || s.ActiveConnection.ID != "a" ||
		s.ReserveConnection == nil || s.ReserveConnection.ID != "h" || s.ReserveWarm || !backend.alive {
		t.Fatalf("qualified AWG did not take new flows with the old slot retained: %+v", s)
	}
	if quiesced != 0 || !slices.Equal(cleaned, []contract.Channel{contract.AWG}) || len(backend.starts) != 1 {
		t.Fatalf("handoff retired or replaced a working slot: quiesces=%d cleanup=%v starts=%v", quiesced, cleaned, backend.starts)
	}
}

func TestManualAWGHandoffFailedCandidateAndNewerChoice(t *testing.T) {
	for _, action := range []string{"disable old route", "cancel pending request", "temporary connection test"} {
		t.Run(action, func(t *testing.T) {
			a := managedConnection(t, "awg", "a", 10)
			h := managedConnection(t, "hy2", "h", 20)
			r := &connection.Registry{Version: 2, Connections: []connection.Connection{a, h}}
			order := connection.DefaultOrder(r)
			backend := &fakeBackend{}
			native := &fakeAWG{}
			var m *Manager
			supersede := false
			m = New(backend, func(context.Context, profile.Profile) health.Result {
				if supersede {
					m.RequestGeneration(2)
				}
				return health.Result{Measured: true, TCP: true, UDP: true}
			}, nil)
			m.SetAWGBackend(native)
			now := time.Unix(100, 0)
			old := connection.Selection{Mode: "connection", ID: "h"}
			requested := connection.Selection{Mode: "connection", ID: "a"}
			m.StepConnections(context.Background(), now, r, old, order, 1)
			supersede = true
			stale := m.StepConnections(context.Background(), now.Add(time.Second), r, old, order, 1)
			supersede = false
			if !stale.Pending || stale.Selection.General != contract.Gecko || !backend.alive {
				t.Fatal("superseded health poll tore down the active Hysteria slot")
			}
			if action == "temporary connection test" {
				s := m.StepConnectionTest(context.Background(), now.Add(5*time.Second), r, requested, order, 2)
				if s.Selection.General != contract.Down || backend.alive {
					t.Fatal("temporary connection test inherited persistent handoff behavior")
				}
				return
			}
			s := m.StepConnections(context.Background(), now.Add(5*time.Second), r, requested, order, 2)
			if !s.Pending || s.Selection.General != contract.Gecko || !backend.alive {
				t.Fatal("failed AWG candidate interrupted the active Hysteria slot")
			}
			if action == "disable old route" {
				r.Connections[1].Enabled = false
				s = m.StepConnections(context.Background(), now.Add(10*time.Second), r, requested, order, 2)
				if s.Selection.General != contract.Down || backend.alive {
					t.Fatal("handoff kept using a disabled profile")
				}
				return
			}
			s = m.StepConnections(context.Background(), now.Add(10*time.Second), r, old, order, 3)
			if s.Pending || s.Selection.General != contract.Gecko || len(backend.starts) != 1 || !backend.alive {
				t.Fatal("canceling an AWG handoff restarted Hysteria")
			}
		})
	}
}

func TestConnectionAWGFallbackAndRevisionIsolation(t *testing.T) {
	a := managedConnection(t, "awg", "a", 10)
	b := managedConnection(t, "awg", "b", 11)
	r := &connection.Registry{Version: 2, Connections: []connection.Connection{a, b}}
	awg := &fakeAWG{good: map[string]bool{"b": true}}
	events := []string{}
	awg.events = &events
	m := New(&fakeBackend{}, func(context.Context, profile.Profile) health.Result { return health.Result{} }, func() error { events = append(events, "down-cleanup-dns"); return nil })
	m.SetAWGBackend(awg)
	s := m.StepConnections(context.Background(), time.Unix(100, 0), r, connection.Selection{Mode: "auto"}, connection.DefaultOrder(r), 1)
	if s.ActiveConnection == nil || s.ActiveConnection.ID != "b" || strings.Join(awg.switches, ",") != "a,b" {
		t.Fatal("second native AWG was not tried")
	}
	for i, event := range events {
		if event == "switch" && (i == 0 || events[i-1] != "down-cleanup-dns") {
			t.Fatal("native switch preceded down/owned cleanup/DNS invalidation")
		}
	}
	replacement := managedConnection(t, "awg", "a", 12)
	r.Connections[0] = replacement
	awg.good["a"] = true
	s = m.StepConnections(context.Background(), time.Unix(101, 0), r, connection.Selection{Mode: "connection", ID: "a"}, connection.DefaultOrder(r), 2)
	if s.ActiveConnection == nil || s.ActiveConnection.ID != "a" || s.ActiveConnection.Revision != replacement.Revision || s.AWG.BaselineSamples > 1 {
		t.Fatal("new revision inherited another AWG baseline or cooldown")
	}
}
func TestConnectionAWGQualifiedFailbackOnlyFromHigherRank(t *testing.T) {
	for _, higher := range []bool{true, false} {
		a := managedConnection(t, "awg", "a", 10)
		h := managedConnection(t, "hy2", "h", 20)
		r := &connection.Registry{Version: 2, Connections: []connection.Connection{a, h}}
		order := connection.DefaultOrder(r)
		awg := &fakeAWG{good: map[string]bool{}}
		m := New(&fakeBackend{}, func(context.Context, profile.Profile) health.Result { return health.Result{TCP: true, UDP: true} }, func() error { return nil })
		m.SetAWGBackend(awg)
		now := time.Unix(100, 0)
		m.StepConnections(context.Background(), now, r, connection.Selection{Mode: "auto"}, order, 1)
		awg.good["a"] = true
		if !higher {
			order.Families[0], order.Families[1] = "hy2", "awg"
		}
		for i := 1; i <= 13; i++ {
			s := m.StepConnections(context.Background(), now.Add(time.Duration(i)*5*time.Second), r, connection.Selection{Mode: "auto"}, order, 1)
			if (i < 13 || !higher) && (s.ActiveConnection == nil || s.ActiveConnection.ID != "h") {
				t.Fatal("native failback preceded qualified recovery or ignored rank")
			}
		}
		if higher && m.Snapshot().Selection.General != contract.AWG {
			t.Fatal("qualified higher native path never recovered")
		}
	}
}
func TestConnectionTCPOnlyKeepsGamesDown(t *testing.T) {
	raw, err := os.ReadFile("../profile/testdata/shadowtls.json")
	if err != nil {
		t.Fatal(err)
	}
	items, err := connection.ParseImport(raw)
	if err != nil {
		t.Fatal(err)
	}
	r := &connection.Registry{Version: 2, Connections: items}
	m := New(&fakeBackend{}, func(context.Context, profile.Profile) health.Result { return health.Result{TCP: true, UDP: true} }, func() error { return nil })
	s := m.StepConnections(context.Background(), time.Unix(100, 0), r, connection.Selection{Mode: "auto"}, connection.DefaultOrder(r), 1)
	if s.Selection.General != contract.Gecko || s.Selection.Games != contract.Down {
		t.Fatal("TCP-only profile opened UDP games path")
	}
}
func TestConnectionLateProbeCannotPublishOldGeneration(t *testing.T) {
	h := managedConnection(t, "hy2", "h", 20)
	r := &connection.Registry{Version: 2, Connections: []connection.Connection{h}}
	b := &fakeBackend{}
	var m *Manager
	m = New(b, func(context.Context, profile.Profile) health.Result {
		m.RequestGeneration(2)
		return health.Result{TCP: true, UDP: true}
	}, func() error { return nil })
	s := m.StepConnections(context.Background(), time.Unix(100, 0), r, connection.Selection{Mode: "auto"}, connection.DefaultOrder(r), 1)
	if s.Selection.General != contract.Down || s.ActiveConnection != nil || b.alive {
		t.Fatal("late probe published stale selection")
	}
}

func TestConnectionRestartUsesRequestedAWGInsteadOfLegacyPrimary(t *testing.T) {
	srvmain := managedConnection(t, "awg", "srvmain", 10)
	srvbackup := managedConnection(t, "awg", "srvbackup", 20)
	r := &connection.Registry{Version: 2, Connections: []connection.Connection{srvmain, srvbackup}}
	awg := &fakeAWG{active: "srvmain", good: map[string]bool{"srvbackup": true}}
	m := New(&fakeBackend{}, func(context.Context, profile.Profile) health.Result { return health.Result{} }, func() error { return nil })
	m.SetAWGBackend(awg)
	s := m.StepConnections(context.Background(), time.Unix(100, 0), r, connection.Selection{Mode: "connection", ID: "srvbackup"}, connection.DefaultOrder(r), 1)
	if s.ActiveConnection == nil || s.ActiveConnection.ID != "srvbackup" || strings.Join(awg.switches, ",") != "srvbackup" {
		t.Fatal("restart returned to legacy primary instead of requested AWG")
	}
}

func TestConnectionOneProviderImpairmentKeepsHealthyAWG(t *testing.T) {
	a := managedConnection(t, "awg", "a", 10)
	h := managedConnection(t, "hy2", "h", 20)
	r := &connection.Registry{Version: 2, Connections: []connection.Connection{a, h}}
	b := &fakeBackend{}
	awg := &fakeAWG{good: map[string]bool{"a": true}}
	m := New(b, func(context.Context, profile.Profile) health.Result { return health.Result{TCP: true, UDP: true} }, func() error { return nil })
	m.SetAWGBackend(awg)
	now := time.Unix(100, 0)
	for i := 0; i < 15; i++ {
		m.StepConnections(context.Background(), now.Add(time.Duration(i)*5*time.Second), r, connection.Selection{Mode: "auto"}, connection.DefaultOrder(r), 1)
	}
	result := awgTiming(100)
	result.Targets[0] = health.TargetResult{}
	awg.result = &result
	for i := 15; i < 30; i++ {
		s := m.StepConnections(context.Background(), now.Add(time.Duration(i)*5*time.Second), r, connection.Selection{Mode: "auto"}, connection.DefaultOrder(r), 1)
		if s.Selection.General != contract.AWG || len(b.starts) != 0 {
			t.Fatal("one-provider failure caused false fallback")
		}
	}
}

// A failed forward mutation and failed rollback can leave a live wrong peer.
type uncertainAWG struct {
	fakeAWG
	uncertain bool
	probes    int
}

func (a *uncertainAWG) Switch(ctx context.Context, c connection.Connection) error {
	if a.uncertain {
		if c.ID == "b" {
			a.active = "b"
		}
		return fmt.Errorf("native AWG switch failed; owned recovery pending")
	}
	return a.fakeAWG.Switch(ctx, c)
}
func (a *uncertainAWG) Probe(ctx context.Context) health.Result {
	a.probes++
	return a.fakeAWG.Probe(ctx)
}
func TestUnconfirmedNativeRollbackCannotMeasureOrPublishPreviousIdentity(t *testing.T) {
	a := managedConnection(t, "awg", "a", 10)
	b := managedConnection(t, "awg", "b", 11)
	r := &connection.Registry{Version: 2, Connections: []connection.Connection{a, b}}
	order := connection.DefaultOrder(r)
	backend := &uncertainAWG{fakeAWG: fakeAWG{good: map[string]bool{"a": true, "b": true}}}
	m := New(&fakeBackend{}, nil, func() error { return nil })
	m.SetAWGBackend(backend)
	now := time.Unix(100, 0)
	s := m.StepConnections(context.Background(), now, r, connection.Selection{Mode: "auto"}, order, 1)
	if s.ActiveConnection == nil || s.ActiveConnection.ID != "a" {
		t.Fatal("fixture did not install A")
	}
	backend.uncertain = true
	order.Connections["awg"] = []string{"b", "a"}
	s = m.StepConnections(context.Background(), now.Add(5*time.Second), r, connection.Selection{Mode: "auto"}, order, 2)
	if backend.active != "b" {
		t.Fatal("fixture did not leave wrong physical native B")
	}
	if s.ActiveConnection != nil || s.Selection.General != contract.Down || m.NativeConnection() != nil {
		t.Fatal("unconfirmed rollback retained or published a false native identity", s)
	}
	before := backend.probes
	for i := 2; i <= 15; i++ {
		s = m.StepConnections(context.Background(), now.Add(time.Duration(i)*5*time.Second), r, connection.Selection{Mode: "auto"}, order, 2)
		if s.ActiveConnection != nil || m.NativeConnection() != nil {
			t.Fatal("unknown physical peer admitted as a named connection")
		}
	}
	if backend.probes != before {
		t.Fatal("unknown native peer measurements attributed to prior ID")
	}
	backend.uncertain = false
	s = m.StepConnections(context.Background(), now.Add(10*time.Minute), r, connection.Selection{Mode: "auto"}, order, 2)
	if s.ActiveConnection == nil || s.ActiveConnection.ID != backend.active {
		t.Fatal("successful known reinstall did not restore trustworthy identity", s)
	}
}

func TestNativeCleanupFailureRetriesMainBeforeSelectingSpare(t *testing.T) {
	t.Run("transient failure", func(t *testing.T) {
		testNativeCleanupFailure(t, 1, "main")
	})
	t.Run("persistent failure", func(t *testing.T) {
		testNativeCleanupFailure(t, 3, "reserve")
	})
}

func testNativeCleanupFailure(t *testing.T, failures int, want string) {
	t.Helper()
	main := managedConnection(t, "awg", "main", 10)
	spare := managedConnection(t, "awg", "spare", 11)
	reserve := managedConnection(t, "hy2", "reserve", 12)
	registry := &connection.Registry{Version: 2, Connections: []connection.Connection{main, spare, reserve}}
	order := connection.DefaultOrder(registry)
	awg := &fakeAWG{good: map[string]bool{"main": true, "spare": true}}
	backend := &fakeBackend{}
	manager := New(backend, func(context.Context, profile.Profile) health.Result {
		return health.Result{TCP: true, UDP: true}
	}, func() error { return nil })
	manager.SetAWGBackend(awg)
	var attempts int
	manager.SetChannelCleanup(func(channel contract.Channel, _ string) error {
		if channel == contract.AWG {
			attempts++
			if attempts <= failures {
				return fmt.Errorf("AWG conntrack unavailable")
			}
		}
		return nil
	})

	now := time.Unix(100, 0)
	step := func() Snapshot {
		snapshot := manager.StepConnections(context.Background(), now, registry, connection.Selection{Mode: "auto"}, order, 1)
		now = now.Add(health.Interval)
		return snapshot
	}
	s := step()
	if !s.Pending || s.ActiveConnection != nil || len(awg.switches) != 0 {
		t.Fatalf("first cleanup failure must leave the AWG mark unused, got pending=%v active=%v switches=%v", s.Pending, s.ActiveConnection, awg.switches)
	}
	s = step()
	if s.ActiveConnection == nil || s.ActiveConnection.ID != want {
		t.Fatalf("after retry: wanted %s, got %v (switched %v)", want, s.ActiveConnection, awg.switches)
	}
	if attempts != 2 {
		t.Fatalf("expected exactly two cleanup attempts, got %d", attempts)
	}
	if want == "main" {
		s = step()
		if s.ActiveConnection == nil || s.ActiveConnection.ID != "main" || attempts != 2 || strings.Join(awg.switches, ",") != "main" {
			t.Fatalf("healthy Main was disturbed: active=%v cleanups=%d switches=%v", s.ActiveConnection, attempts, awg.switches)
		}
		return
	}
	if len(awg.switches) != 0 {
		t.Fatalf("AWG mark reused after cleanup failed: %v", awg.switches)
	}
	stops := backend.stops
	s = step()
	if s.ActiveConnection == nil || s.ActiveConnection.ID != "reserve" || !backend.alive || backend.stops != stops || len(awg.switches) != 0 {
		t.Fatalf("ongoing AWG cleanup failure disturbed the reserve: active=%v switches=%v", s.ActiveConnection, awg.switches)
	}
	s = step()
	if s.ActiveConnection == nil || s.ActiveConnection.ID != "main" || !backend.alive || backend.stops != stops {
		t.Fatalf("AWG failed to recover without disturbing the reserve: active=%v reserve alive=%v", s.ActiveConnection, backend.alive)
	}
}

type qualifyingAWG struct {
	fakeAWG
	mainProbes  int
	mainReadyAt int
	firstProbe  time.Time
	readyDelay  time.Duration
}

func (a *qualifyingAWG) Probe(ctx context.Context) health.Result {
	if a.active != "main" {
		return a.fakeAWG.Probe(ctx)
	}
	if a.mainProbes == 0 {
		a.firstProbe = time.Now()
	}
	a.mainProbes++
	if a.mainProbes < a.mainReadyAt || time.Since(a.firstProbe) < a.readyDelay {
		return health.Result{Measured: true}
	}
	return awgTiming(100)
}

func TestNewNativeAWGHasOneBoundedQualificationRetry(t *testing.T) {
	for _, tc := range []struct {
		name        string
		mainReadyAt int
		probeBudget time.Duration
		readyDelay  time.Duration
		want        string
		probes      int
	}{
		{name: "first probe passes", mainReadyAt: 1, want: "main", probes: 1},
		{name: "second probe passes", mainReadyAt: 2, readyDelay: 200 * time.Millisecond, want: "main", probes: 2},
		{name: "both probes fail", mainReadyAt: 3, want: "spare", probes: 2},
		{name: "insufficient retry budget", mainReadyAt: 2, probeBudget: 100 * time.Millisecond, want: "spare", probes: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			main := managedConnection(t, "awg", "main", 10)
			spare := managedConnection(t, "awg", "spare", 11)
			r := &connection.Registry{Version: 2, Connections: []connection.Connection{main, spare}}
			awg := &qualifyingAWG{
				fakeAWG: fakeAWG{good: map[string]bool{"spare": true}}, mainReadyAt: tc.mainReadyAt, readyDelay: tc.readyDelay,
			}
			m := New(&fakeBackend{}, nil, nil)
			m.SetAWGBackend(awg)
			if tc.probeBudget != 0 {
				m.ProbeTimeout = tc.probeBudget
			}
			s := m.StepConnections(context.Background(), time.Unix(100, 0), r, connection.Selection{Mode: "auto"}, connection.DefaultOrder(r), 1)
			if s.ActiveConnection == nil || s.ActiveConnection.ID != tc.want {
				t.Fatalf("wanted active %s; got %v after switches %v", tc.want, s.ActiveConnection, awg.switches)
			}
			if awg.mainProbes != tc.probes {
				t.Fatalf("wanted %d Main probes; got %d", tc.probes, awg.mainProbes)
			}
			if s.AWG.Window.Samples != 1 || s.AWG.Failures != 0 {
				t.Fatalf("qualification attempts should count as one passing health sample, got %+v", s.AWG.Window)
			}
		})
	}
}
