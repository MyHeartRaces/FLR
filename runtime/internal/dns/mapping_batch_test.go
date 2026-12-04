package dns

import (
	"errors"
	"fmt"
	"github.com/MyHeartRaces/FLR/runtime/internal/contract"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestKernelBatchKeepsGamesUntilItsOwnDNSExpiry(t *testing.T) {
	now := time.Unix(1000, 0)
	ip := netip.MustParseAddr("203.0.113.10")
	for _, test := range []struct{ source, set string }{{"vpn-required", "required4"}, {"vpn-services", "services4"}} {
		t.Run(test.source, func(t *testing.T) {
			bindings := NewBindings()
			bindings.Replace(now, View{ID: "games", Class: contract.Games}, "games.example.org.", []AddressTTL{{IP: ip, TTL: time.Minute}})
			bindings.Replace(now, View{ID: "general", Class: contract.General, Source: test.source}, "vpn.example.org.", []AddressTTL{{IP: ip, TTL: 10 * time.Second}})
			batch := mappingBatch(now, bindings.Snapshot(now))
			for _, want := range []string{test.set + " { 203.0.113.10 timeout 10000ms }", "games4 { 203.0.113.10 timeout 60000ms }"} {
				if !strings.Contains(batch, want) {
					t.Errorf("missing independent timeout %q in:\n%s", want, batch)
				}
			}
		})
	}
}

func TestConcurrentMappingsShareCommitsAndWaitForInstallation(t *testing.T) {
	k := NewKernelMappings()
	var calls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	k.apply = func(batch string) error {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		return nil
	}
	const count = 32
	results := make(chan error, count)
	view := View{ID: "general", Class: contract.General}
	go func() {
		results <- k.Replace(view, "first.example", []AddressTTL{{IP: netip.MustParseAddr("8.8.8.8"), TTL: time.Minute}})
	}()
	<-started
	var entered sync.WaitGroup
	entered.Add(count - 1)
	for i := 1; i < count; i++ {
		go func(i int) {
			entered.Done()
			results <- k.Replace(view, fmt.Sprintf("%d.example", i), []AddressTTL{{IP: netip.MustParseAddr("9.9.9.9"), TTL: time.Minute}})
		}(i)
	}
	entered.Wait()
	time.Sleep(30 * time.Millisecond)
	select {
	case <-results:
		t.Fatal("DNS caller acknowledged before kernel commit")
	default:
	}
	close(release)
	for i := 0; i < count; i++ {
		select {
		case err := <-results:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("mapping queue stalled")
		}
	}
	if n := calls.Load(); n > 3 {
		t.Fatalf("burst caused %d serialized commits", n)
	}
}

func TestMappingCommitFailureIsReturnedToCaller(t *testing.T) {
	k := NewKernelMappings()
	expected := errors.New("kernel rejected mapping")
	k.apply = func(string) error { return expected }
	if err := k.Replace(View{ID: "general", Class: contract.General}, "a.example", []AddressTTL{{IP: netip.MustParseAddr("8.8.8.8"), TTL: time.Minute}}); !errors.Is(err, expected) {
		t.Fatalf("uncommitted mapping acknowledged: %v", err)
	}
}

func TestExistingMappingSkipsPublicationUntilExpiryExtends(t *testing.T) {
	k := NewKernelMappings()
	commits := 0
	k.apply = func(string) error {
		commits++
		return nil
	}
	view := View{ID: "general", Class: contract.General}
	ip := netip.MustParseAddr("203.0.113.10")
	for _, ttl := range []time.Duration{time.Minute, 30 * time.Second} {
		if err := k.Replace(view, "cdn.example", []AddressTTL{{IP: ip, TTL: ttl}}); err != nil {
			t.Fatal(err)
		}
	}
	if commits != 1 {
		t.Fatalf("already installed binding required %d kernel transactions, want 1", commits)
	}
	if err := k.Replace(view, "cdn.example", []AddressTTL{{IP: ip, TTL: 2 * time.Minute}}); err != nil {
		t.Fatal(err)
	}
	if commits != 2 {
		t.Fatalf("extended lifetime was not published: %d kernel transactions, want 2", commits)
	}
}

func TestMappingRetriesFailedPublicationForAnExistingAddress(t *testing.T) {
	k := NewKernelMappings()
	rejected := errors.New("kernel rejected mapping")
	k.apply = func(string) error { return rejected }
	view := View{ID: "general", Class: contract.General}
	ip := netip.MustParseAddr("203.0.113.10")
	for _, ttl := range []time.Duration{time.Minute, 30 * time.Second} {
		if err := k.Replace(view, "cdn.example", []AddressTTL{{IP: ip, TTL: ttl}}); !errors.Is(err, rejected) {
			t.Fatalf("acknowledged a binding after failed publication: %v", err)
		}
	}
}
