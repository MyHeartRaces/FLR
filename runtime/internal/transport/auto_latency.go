package transport

import "time"

const (
	autoLatencySamples  = 6
	autoLatencyInterval = time.Hour
)

type autoLatencyWindow struct {
	active, alternate string
	last              time.Time
	faster            [autoLatencySamples]bool
	next, count       int
}

// observe records only contemporaneous measurements and reports when the
// window has enough distinct pairs for a review.
func (w *autoLatencyWindow) observe(now time.Time, minGap, maxGap time.Duration, active, alternate string, currentMS, alternateMS int64) bool {
	if w.active != active || w.alternate != alternate || now.Before(w.last) || now.Sub(w.last) > maxGap {
		*w = autoLatencyWindow{active: active, alternate: alternate}
	}
	if w.count > 0 && now.Sub(w.last) < minGap {
		return false
	}
	w.last = now
	// Require at least 5 ms and 10 percent of the current path's RTT.
	margin := max(int64(5), (currentMS+9)/10)
	faster := currentMS > 0 && alternateMS > 0 && currentMS-alternateMS >= margin
	w.faster[w.next] = faster
	w.next = (w.next + 1) % len(w.faster)
	w.count = min(w.count+1, len(w.faster))
	return w.count == len(w.faster)
}

// Keep the current carrier through near ties and require confirmation in the
// newest pair as well as consistent evidence across the window.
func (w *autoLatencyWindow) prefersAlternate() bool {
	if !w.faster[(w.next+len(w.faster)-1)%len(w.faster)] {
		return false
	}
	wins := 0
	for _, faster := range w.faster {
		if faster {
			wins++
		}
	}
	return wins >= len(w.faster)-1
}
