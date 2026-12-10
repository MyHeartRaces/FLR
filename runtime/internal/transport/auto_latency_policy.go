package transport

import (
	"time"

	"github.com/MyHeartRaces/FLR/runtime/internal/connection"
	"github.com/MyHeartRaces/FLR/runtime/internal/health"
)

// Keep ordered recovery for aggregate-only probes. A missed measurement from
// a timing-capable carrier provides no promotion evidence.
func (m *Manager) useAutoLatency(selection connection.Selection, sample connectionSample) bool {
	s := m.connectionState()
	if selection.Mode != "auto" || s.slot == nil || s.slot.Family != "hy2" || (s.warm && !m.warm.Enabled) {
		return false
	}
	key := connectionKey(*s.slot)
	for _, target := range sample.result.Targets {
		if target.UDPRTTMS > 0 || target.UDPObservation.Outcome != "" {
			s.timedSlot = key
			break
		}
	}
	return s.timedSlot == key
}

func cleanCarrierRTT(sample connectionSample) int64 {
	r := sample.result
	if !sample.valid || !sample.present || !r.Measured || r.NotMeasured != "" || !r.TCP || !r.UDP {
		return 0
	}
	var total int64
	for _, target := range r.Targets {
		if !target.TCP || !target.UDP || target.UDPRTTMS <= 0 || target.UDPRTTMS > health.RoundDeadline.Milliseconds() {
			return 0
		}
		total += target.UDPRTTMS
	}
	return (total + int64(len(r.Targets))/2) / int64(len(r.Targets))
}

// Compare only the live native carrier and the already running Hysteria slot.
// Switching a dormant peer into either slot can affect its owner's sessions.
func (m *Manager) fasterAutoCarrier(now time.Time, enabled bool, active connection.Connection, nativeSample, slotSample connectionSample) (connection.Connection, connectionSample, bool) {
	s := m.connectionState()
	if !enabled || s.native == nil || s.slot == nil {
		s.latency = autoLatencyWindow{}
		return connection.Connection{}, connectionSample{}, false
	}
	nativeRTT, slotRTT := cleanCarrierRTT(nativeSample), cleanCarrierRTT(slotSample)
	if (nativeSample.valid && nativeRTT == 0) || (slotSample.valid && slotRTT == 0) {
		s.latency = autoLatencyWindow{}
		return connection.Connection{}, connectionSample{}, false
	}
	if nativeRTT == 0 || slotRTT == 0 {
		return connection.Connection{}, connectionSample{}, false // Warm probe not yet due.
	}
	candidate, sample, currentRTT, alternateRTT := *s.slot, slotSample, nativeRTT, slotRTT
	if active.Family != "awg" {
		candidate, sample, currentRTT, alternateRTT = *s.native, nativeSample, slotRTT, nativeRTT
	}
	key := connectionKey(candidate)
	state := s.health[key]
	if !state.Healthy() || state.Degraded || now.Before(m.retries[key].after) {
		s.latency = autoLatencyWindow{}
		return connection.Connection{}, connectionSample{}, false
	}
	maxGap := max(3*health.Interval, 2*m.warm.Interval+health.Interval)
	if !s.latency.observe(now, health.Interval, maxGap, connectionKey(active), key, currentRTT, alternateRTT) {
		return connection.Connection{}, connectionSample{}, false
	}
	if now.Before(s.lastLatencyReview) {
		s.lastLatencyReview = now
	}
	if !s.lastLatencyReview.IsZero() && now.Sub(s.lastLatencyReview) < autoLatencyInterval {
		return connection.Connection{}, connectionSample{}, false
	}
	s.lastLatencyReview = now
	if s.latency.prefersAlternate() {
		return candidate, sample, true
	}
	return connection.Connection{}, connectionSample{}, false
}
