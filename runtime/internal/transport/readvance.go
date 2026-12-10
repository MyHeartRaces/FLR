package transport

import (
	"context"
	"time"

	"github.com/MyHeartRaces/FLR/runtime/internal/connection"
	"github.com/MyHeartRaces/FLR/runtime/internal/contract"
	"github.com/MyHeartRaces/FLR/runtime/internal/health"
)

// readvanceAWG runs while a healthy proxy connection is the default for new
// flows and AWG connections rank above it (they failed, or were cooling when
// the proxy was chosen). Owner decision: the warm reserve stays on and takes
// new flows first on an AWG failure; AWG candidates are then tried again in
// their configured order, main before spare, until one qualifies. The proxy
// process and its existing flows stay, including when it becomes the reserve.
//
// It runs only after a fallback (a native AWG identity was configured when the
// proxy became the default, or an AWG candidate ranked above it was tried and
// not selected in that sweep, e.g. at boot); a proxy chosen by order alone, or
// kept across an order edit, keeps its affinity.
//
// Pacing and hysteresis:
//   - The configured native identity is measured every round beside the slot
//     (connectionProbes). StepConnections decides whether a healthy native
//     path past its cool-down should become active again.
//   - A configured native ranked above the proxy that is healthy, recovering
//     (its last sample was clean) or unmeasured this round is never displaced:
//     its recovery window decides.
//   - Only when it failed its latest sample (or is absent) is the next AWG
//     candidate past its cool-down switched in, at most one per round. That
//     replacement retires only AWG conntrack (no new flows use AWG while the
//     proxy is the default). A switched-in candidate that fails its probe is
//     cooled exactly like a failed sweep attempt (30 s doubling to 5 min).
//   - A switched-in candidate must first pass HTTPS and UDP. Latency-aware Auto
//     leaves traffic on the healthy proxy while the native carrier is compared.
func (m *Manager) readvanceAWG(ctx context.Context, now time.Time, candidates []connection.Connection, activeRank int, nativeSample connectionSample, generation uint64, rankByLatency bool) {
	s := m.connectionState()
	if !s.readvance || s.awg == nil || ctx.Err() != nil || m.requestedGeneration.Load() != generation || m.state.Generation != generation || m.state.Pending || m.cleanupPending || m.slotCleanupPending {
		return
	}
	if activeRank > len(candidates) {
		activeRank = len(candidates)
	}
	configured := ""
	if s.native != nil && nativeSample.valid && nativeSample.present {
		configured = connectionKey(*s.native)
		for _, c := range candidates[:activeRank] {
			if connectionKey(c) != configured {
				continue
			}
			state := s.health[configured]
			r := nativeSample.result
			failed := r.NotMeasured == "" && (!r.TCP || !r.UDP)
			if state.Healthy() || !failed {
				return
			}
		}
	}
	for _, c := range candidates[:activeRank] {
		key := connectionKey(c)
		if c.Family != "awg" || key == configured || now.Before(m.retries[key].after) {
			continue
		}
		attempt := beginAttempt(&c, connectionIdentity(s.active), generation, "failback")
		defer m.finishAttempt(ctx, attempt)
		start := time.Now()
		err := m.cleanupChannel(contract.AWG, "native_replacement")
		attempt.Retirement = operationStage(start, err)
		if err != nil {
			// The proxy stays the default; the attempt is repeated next round.
			m.state.LastError = "native cleanup failed"
			return
		}
		err = switchCandidateAWG(ctx, s.awg, c, attempt)
		m.recordOperation("native_replacement", "native", contract.AWG, &c, err)
		m.resetRoam()
		if err != nil {
			if s.native != nil {
				delete(s.health, connectionKey(*s.native))
			}
			s.native = nil
			m.state.AWG = health.State{Last: health.Result{NotMeasured: "unavailable"}}
			if ctx.Err() == nil {
				m.cool(key, now)
			}
			return
		}
		copy := c.Clone()
		s.native = &copy
		if ctx.Err() != nil {
			// Measured next round: the native identity is monitored beside the slot.
			return
		}
		state := m.nativeProbe(ctx, now, c, true, attempt)
		if m.requestedGeneration.Load() != generation || state.Last.NotMeasured != "" {
			if state.Last.NotMeasured != "" {
				attempt.Outcome = state.Last.NotMeasured
			}
			return
		}
		if state.Healthy() && state.Last.TCP && state.Last.UDP {
			if rankByLatency {
				attempt.Outcome = "ok"
			} else {
				m.selectConnection(c, state, generation, attempt)
			}
			return
		}
		if !state.Last.TCP || !state.Last.UDP {
			m.cool(key, now)
		} else {
			attempt.Outcome = "recovering"
		}
		return
	}
}
