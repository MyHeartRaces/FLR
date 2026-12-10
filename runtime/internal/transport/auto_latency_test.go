package transport

import (
	"testing"
	"time"
)

func TestAutoLatencyRequiresSixPairedObservations(t *testing.T) {
	var window autoLatencyWindow
	now := time.Unix(100, 0)
	for i := 0; i < 6; i++ {
		// One latency spike on the challenger is tolerated within the window.
		alternate := int64(21)
		if i == 2 {
			alternate = 120
		}
		got := window.observe(now.Add(time.Duration(i)*time.Second), time.Second, 2*time.Second, "active", "alternate", 45, alternate) &&
			window.prefersAlternate()
		if got != (i == 5) {
			t.Fatalf("sample %d: switch=%v", i+1, got)
		}
	}
}

func TestAutoLatencyRejectsTransientAndSmallGains(t *testing.T) {
	for _, test := range []struct {
		name      string
		active    int64
		alternate [6]int64
	}{
		{"isolated spike", 25, [6]int64{25, 25, 10, 25, 25, 25}},
		{"too small", 25, [6]int64{21, 21, 21, 21, 21, 21}},
		{"small proportional gain", 150, [6]int64{139, 139, 139, 139, 139, 139}},
		{"new failure to improve", 45, [6]int64{22, 22, 22, 22, 22, 45}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var window autoLatencyWindow
			for i, alternate := range test.alternate {
				if window.observe(time.Unix(int64(i)+1, 0), time.Second, 2*time.Second, "active", "alternate", test.active, alternate) &&
					window.prefersAlternate() {
					t.Fatalf("switched at sample %d", i+1)
				}
			}
		})
	}
}

func TestAutoLatencyDiscardsStaleAndOtherConnectionEvidence(t *testing.T) {
	for _, reason := range []string{"stale", "revision change", "liveness failure"} {
		t.Run(reason, func(t *testing.T) {
			var window autoLatencyWindow
			first := time.Unix(100, 0)
			for i := 0; i < 5; i++ {
				window.observe(first.Add(time.Duration(i)*time.Second), time.Second, 2*time.Second, "active", "alternate", 50, 20)
			}
			next, id := first.Add(5*time.Second), "alternate"
			switch reason {
			case "stale":
				next = next.Add(3 * time.Second)
			case "revision change":
				id = "replacement"
			case "liveness failure":
				window = autoLatencyWindow{}
			}
			if window.observe(next, time.Second, 2*time.Second, "active", id, 50, 20) {
				t.Fatal("switched using evidence from before reset")
			}
		})
	}
}

func TestAutoLatencyIgnoresRapidRefreshes(t *testing.T) {
	var window autoLatencyWindow
	start := time.Unix(100, 0)
	for i := 0; i < 10; i++ {
		if window.observe(start.Add(time.Duration(i)*time.Second), 5*time.Second, 10*time.Second, "active", "alternate", 50, 20) {
			t.Fatal("switched using probes spaced less than five seconds apart")
		}
	}
	if window.count != 2 {
		t.Fatalf("recorded %d samples, want two", window.count)
	}
}
