package transport

import "github.com/MyHeartRaces/FLR/runtime/internal/contract"

// SpeedTestOwner identifies an existing carrier without changing selection.
// A sample through a shared local interface or SOCKS port is discarded if its
// owner or attempt changed during the transfer.
func (m *Manager) SpeedTestOwner(id, revision string) (contract.Channel, uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.connections == nil || m.state.Pending {
		return contract.Down, 0
	}
	state := m.connections
	if state.native != nil && state.native.ID == id && state.native.Revision == revision && !m.cleanupPending {
		return contract.AWG, m.state.AttemptSequence
	}
	if state.slot != nil && state.slot.ID == id && state.slot.Revision == revision && !state.quarantine && !m.slotCleanupPending {
		return contract.Gecko, m.state.AttemptSequence
	}
	return contract.Down, 0
}
