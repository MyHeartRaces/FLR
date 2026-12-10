package transport

import (
	"context"
	"testing"
	"time"

	"github.com/MyHeartRaces/FLR/runtime/internal/connection"
	"github.com/MyHeartRaces/FLR/runtime/internal/health"
	"github.com/MyHeartRaces/FLR/runtime/internal/profile"
)

func carrierRTT(ms int64) health.Result {
	result := awgTiming(ms)
	for i := range result.Targets {
		result.Targets[i].UDPRTTMS = ms
	}
	return result
}

func timedAutoFixture(t *testing.T, native *health.Result, reserveMS int64) *warmFixture {
	t.Helper()
	a := managedConnection(t, "awg", "a", 10)
	h := managedConnection(t, "hy2", "h", 20)
	f := newWarmFixture(t, a, h)
	f.awg.result = native
	f.m.probe = func(context.Context, profile.Profile) health.Result {
		result := carrierRTT(reserveMS)
		for i := range result.Targets {
			// A slower local association must not bias the datagram comparison.
			result.Targets[i].UDPDurationMS += 100
		}
		return result
	}
	return f
}

func TestAutoPromotesFasterCarrierWithoutRetiringEitherPath(t *testing.T) {
	native := carrierRTT(50)
	f := timedAutoFixture(t, &native, 20)
	if s := f.admit(); s.ActiveConnection == nil || s.ActiveConnection.ID != "a" || s.ReserveConnection == nil || s.ReserveConnection.ID != "h" {
		t.Fatal("expected AWG with an admitted Hysteria standby")
	}
	cleaned, stopped, startCount := len(f.cleaned), f.b.stops, len(f.b.starts)
	for i := 1; i <= 6; i++ {
		s, _ := f.round(30 * time.Second)
		want := "a"
		if i >= 6 {
			want = "h"
		}
		if s.ActiveConnection == nil || s.ActiveConnection.ID != want {
			t.Fatalf("round %d: wanted %s, got %+v", i, want, s.ActiveConnection)
		}
	}
	if len(f.cleaned) != cleaned || f.b.stops != stopped || len(f.b.starts) != startCount || len(f.awg.switches) != 1 {
		t.Fatal("latency preference replaced a live carrier")
	}
	// Reordering AWG peers while Hysteria is selected must not displace
	// the healthy, still-owned native interface.
	spare := managedConnection(t, "awg", "spare", 11)
	f.r.Connections = append(f.r.Connections, spare)
	f.order.Connections["awg"] = []string{spare.ID, "a"}
	// Latency can favor the other direction, but another review must wait an
	// hour. Both peers remain running and have fresh evidence at the boundary.
	native = carrierRTT(8)
	for elapsed := 5 * time.Second; elapsed <= time.Hour; elapsed += 5 * time.Second {
		s, _ := f.round(5 * time.Second)
		want := "h"
		if elapsed == time.Hour {
			want = "a"
		}
		if s.ActiveConnection == nil || s.ActiveConnection.ID != want {
			t.Fatalf("after %v: wanted %s, got %+v", elapsed, want, s.ActiveConnection)
		}
	}
	if s := f.m.Snapshot(); s.ReserveConnection == nil || s.ReserveConnection.ID != "h" || s.ReserveWarm {
		t.Fatal("Hysteria should still carry its existing sessions")
	}
	if len(f.cleaned) != cleaned || f.b.stops != stopped || len(f.b.starts) != startCount || len(f.awg.switches) != 1 {
		t.Fatal("the preference or reorder retired a healthy carrier")
	}
}

func TestAutoLatencyNearTieStillSchedulesTheNextReviewAnHourLater(t *testing.T) {
	native := carrierRTT(21)
	f := timedAutoFixture(t, &native, 20)
	f.admit()
	for i := 0; i < 6; i++ {
		f.round(30 * time.Second)
	}
	native = carrierRTT(55)
	for elapsed := 30 * time.Second; elapsed <= time.Hour; elapsed += 30 * time.Second {
		s, _ := f.round(30 * time.Second)
		want := "a"
		if elapsed == time.Hour {
			want = "h"
		}
		if s.ActiveConnection == nil || s.ActiveConnection.ID != want {
			t.Fatalf("after %v: wanted %s, got %+v", elapsed, want, s.ActiveConnection)
		}
	}
}

func TestAutoFailsOverWithoutWaitingForLatencySamples(t *testing.T) {
	native := carrierRTT(15)
	f := timedAutoFixture(t, &native, 60)
	f.admit()
	for i := 0; i < 6; i++ {
		f.round(30 * time.Second)
	}
	native = health.Result{Measured: true}
	for i := 0; i < 3; i++ {
		f.round(5 * time.Second)
	}
	s := f.m.Snapshot()
	if s.ActiveConnection == nil || s.ActiveConnection.ID != "h" {
		t.Fatal("failed AWG should fall back immediately to the healthy standby")
	}
	native = carrierRTT(15)
	for elapsed := time.Duration(0); elapsed < 3*time.Minute; elapsed += 5 * time.Second {
		s, _ = f.round(5 * time.Second)
		if s.ActiveConnection == nil || s.ActiveConnection.ID != "h" {
			t.Fatal("health failover reset the hourly optimization limit")
		}
	}
	if !s.AWG.Healthy() {
		t.Fatal("the test must have a recovered, faster AWG path")
	}
}

func TestAutoReusesHealthyNativeWhenOptimizedHysteriaFails(t *testing.T) {
	native := carrierRTT(55)
	f := timedAutoFixture(t, &native, 20)
	f.admit()
	for i := 0; i < 6; i++ {
		f.round(30 * time.Second)
	}
	if s := f.m.Snapshot(); s.ActiveConnection == nil || s.ActiveConnection.ID != "h" {
		t.Fatal("expected the faster Hysteria path")
	}
	spare := managedConnection(t, "awg", "spare", 11)
	f.r.Connections = append(f.r.Connections, spare)
	f.order.Connections["awg"] = []string{spare.ID, "a"}
	f.b.alive = false
	s, _ := f.round(5 * time.Second)
	if s.ActiveConnection == nil || s.ActiveConnection.ID != "a" || len(f.awg.switches) != 1 {
		t.Fatalf("failover bypassed or replaced the healthy native owner: %+v", s.ActiveConnection)
	}
}

func TestAutoLatencyRequiresDatagramTimingFromBothProviders(t *testing.T) {
	native := carrierRTT(65)
	// Health may still pass when a provider returns a truncated UDP reply
	// and the query succeeds on its TCP retry, but it has no UDP RTT.
	native.Targets[1].UDPRTTMS = 0
	f := timedAutoFixture(t, &native, 15)
	f.admit()
	for i := 0; i < 7; i++ {
		s, _ := f.round(30 * time.Second)
		if s.ActiveConnection == nil || s.ActiveConnection.ID != "a" {
			t.Fatal("Auto used a partial pair of provider timings")
		}
	}
}

func TestAutoLatencyDoesNotPromoteStandbyBeingDisabled(t *testing.T) {
	native := carrierRTT(65)
	f := timedAutoFixture(t, &native, 15)
	f.admit()
	for i := 0; i < 5; i++ {
		f.round(30 * time.Second)
	}
	if err := f.m.SetWarmReserve(WarmPolicy{}); err != nil {
		t.Fatal(err)
	}
	s, _ := f.round(30 * time.Second)
	if s.ActiveConnection == nil || s.ActiveConnection.ID != "a" || s.ReserveConnection != nil {
		t.Fatalf("disabled standby was promoted or retained: %+v", s)
	}
}

func TestAutoLatencyLeavesPinnedConnectionAlone(t *testing.T) {
	for _, selection := range []connection.Selection{{Mode: "connection", ID: "a"}, {Mode: "transport", Family: "awg"}} {
		t.Run(selection.Mode, func(t *testing.T) {
			native := carrierRTT(65)
			f := timedAutoFixture(t, &native, 15)
			f.sel = selection
			for i := 0; i < 7; i++ {
				s, _ := f.round(30 * time.Second)
				if s.ActiveConnection == nil || s.ActiveConnection.ID != "a" {
					t.Fatal("explicit selection must remain on AWG")
				}
			}
			if len(f.b.starts) != 0 {
				t.Fatal("an Auto comparison started a different carrier in manual mode")
			}
		})
	}
}

func TestAutoLatencyLeavesStableEgressOnItsHealthyCarrier(t *testing.T) {
	native := carrierRTT(65)
	f := timedAutoFixture(t, &native, 15)
	f.m.SetStableEgress(true)
	f.admit()
	for i := 0; i < 7; i++ {
		s, _ := f.round(30 * time.Second)
		if s.ActiveConnection == nil || s.ActiveConnection.ID != "a" || s.ReserveConnection == nil || s.ReserveConnection.ID != "h" {
			t.Fatal("latency optimization disturbed the anchored carrier or its reserve")
		}
	}
}
