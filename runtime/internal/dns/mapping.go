package dns

import (
	"fmt"
	"github.com/MyHeartRaces/FLR/runtime/internal/contract"
	"github.com/MyHeartRaces/FLR/runtime/internal/dataplane"
	"github.com/MyHeartRaces/FLR/runtime/internal/policy"
	mdns "github.com/miekg/dns"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type AddressTTL struct {
	IP  netip.Addr
	TTL time.Duration
}
type View struct {
	ID         string
	Generation uint64
	Class      contract.Class
	Source     string
	Channel    contract.Channel
	// Alias is an upstream name queried for a rewritten client name.
	Alias string
	// Retain the answer for TTL-preserving reclassification without taking it
	// out of the Tunnel fallback, where Discord media discovery runs.
	tunnelDirectFallback bool
}
type namedBinding struct {
	Name    string
	View    View
	Records map[netip.Addr]time.Time
}

type mappingTarget struct {
	IP  netip.Addr
	Set string
}

type Bindings struct{ names map[string]namedBinding }

func NewBindings() *Bindings { return &Bindings{names: map[string]namedBinding{}} }
func (s *Bindings) Replace(now time.Time, v View, name string, rs []AddressTTL) {
	key := v.ID + "/" + name
	if v.Alias != "" {
		key += "/" + v.Alias
	}
	b := namedBinding{Name: name, View: v, Records: map[netip.Addr]time.Time{}}
	// Clients may still use addresses issued by an earlier answer until its TTL expires.
	for ip, expiry := range s.names[key].Records {
		if expiry.After(now) {
			b.Records[ip] = expiry
		}
	}
	for _, r := range rs {
		if r.TTL > 0 && r.IP.Is4() {
			ttl := r.TTL
			if ttl > time.Hour {
				ttl = time.Hour
			}
			expiry := now.Add(ttl)
			if expiry.After(b.Records[r.IP]) {
				b.Records[r.IP] = expiry
			}
		}
	}
	if len(b.Records) == 0 {
		delete(s.names, key)
	} else {
		s.names[key] = b
	}
}

// Classifier maps one issued address of an answer for name to the view its
// binding belongs to under the current policy; false means no binding.
type Classifier func(name string, v View, ip netip.Addr) (View, bool)

// Reclassify rebinds every outstanding address under f (a routing mode
// change), keeping each address's expiry.
func (s *Bindings) Reclassify(now time.Time, f Classifier) {
	s.names = s.reclassified(now, f).names
}

func (s *Bindings) reclassified(now time.Time, f Classifier) *Bindings {
	next := NewBindings()
	for _, b := range s.names {
		for ip, expiry := range b.Records {
			if !expiry.After(now) {
				continue
			}
			if v, ok := f(b.Name, b.View, ip); ok {
				next.Replace(now, v, b.Name, []AddressTTL{{IP: ip, TTL: expiry.Sub(now)}})
			}
		}
	}
	return next
}

// Snapshot keeps independent timeouts for overlapping routing sets. The
// dataplane decides which live set wins as each answer expires.
func (s *Bindings) Snapshot(now time.Time) map[mappingTarget]time.Time {
	out := map[mappingTarget]time.Time{}
	for name, b := range s.names {
		set := mappingSet(b.View)
		for ip, expiry := range b.Records {
			if !expiry.After(now) {
				delete(b.Records, ip)
				continue
			}
			if set == "" {
				continue
			}
			target := mappingTarget{IP: ip, Set: set}
			if expiry.After(out[target]) {
				out[target] = expiry
			}
		}
		if len(b.Records) == 0 {
			delete(s.names, name)
		}
	}
	return out
}
func AnswerRecords(m *mdns.Msg) ([]AddressTTL, error) {
	return answerRecords(m, 0)
}

func answerRecords(m *mdns.Msg, minTTL uint32) ([]AddressTTL, error) {
	if len(m.Question) != 1 {
		return nil, fmt.Errorf("DNS response must have one question")
	}
	edges := map[string]string{}
	for _, r := range m.Answer {
		if c, ok := r.(*mdns.CNAME); ok {
			edges[strings.ToLower(c.Hdr.Name)] = strings.ToLower(c.Target)
		}
	}
	seen := map[string]bool{}
	for node := strings.ToLower(m.Question[0].Name); edges[node] != ""; node = edges[node] {
		if seen[node] {
			return nil, fmt.Errorf("CNAME cycle")
		}
		seen[node] = true
	}
	names := map[string]uint32{strings.ToLower(m.Question[0].Name): ^uint32(0)}
	for rounds := 0; rounds <= len(m.Answer); rounds++ {
		changed := false
		for _, r := range m.Answer {
			if c, ok := r.(*mdns.CNAME); ok {
				ttl, present := names[strings.ToLower(c.Hdr.Name)]
				if !present {
					continue
				}
				if c.Hdr.Ttl < ttl {
					ttl = c.Hdr.Ttl
				}
				target := strings.ToLower(c.Target)
				if old, yes := names[target]; !yes || ttl < old {
					names[target] = ttl
					changed = true
				}
			}
		}
		if !changed {
			break
		}
		if rounds == len(m.Answer) {
			return nil, fmt.Errorf("CNAME cycle")
		}
	}
	out := []AddressTTL{}
	for _, r := range m.Answer {
		ttl, ok := names[strings.ToLower(r.Header().Name)]
		if !ok {
			continue
		}
		if r.Header().Ttl < ttl {
			ttl = r.Header().Ttl
		}
		ttl = max(ttl, minTTL)
		if ttl == 0 {
			continue
		}
		var ip netip.Addr
		switch a := r.(type) {
		case *mdns.A:
			ip, _ = netip.AddrFromSlice(a.A)
		case *mdns.AAAA:
			ip, _ = netip.AddrFromSlice(a.AAAA)
		default:
			continue
		}
		if ip.IsValid() {
			out = append(out, AddressTTL{IP: ip.Unmap(), TTL: time.Duration(ttl) * time.Second})
		}
	}
	return out, nil
}

type MappingWriter interface {
	Replace(View, string, []AddressTTL) error
}
type KernelMappings struct {
	mu        sync.Mutex
	applyMu   sync.Mutex
	bindings  *Bindings
	published map[mappingTarget]time.Time
	pending   []chan error
	flushing  bool
	apply     func(string) error
	// classify, once set by a routing mode change, decides the view of every
	// new binding, so an answer resolved under the previous policy cannot
	// reinstall a binding the new policy does not make.
	classify Classifier
}

func NewKernelMappings() *KernelMappings {
	return &KernelMappings{bindings: NewBindings(), apply: dataplane.Nft}
}
func (k *KernelMappings) Replace(v View, name string, rs []AddressTTL) error {
	// Empty/negative answers cannot remove outstanding issued bindings.
	positive := false
	for _, r := range rs {
		if r.IP.Is4() && r.TTL > 0 {
			positive = true
			break
		}
	}
	if !positive {
		return nil
	}
	k.mu.Lock()
	now := time.Now()
	if len(k.bindings.names) >= 4096 {
		k.bindings.Snapshot(now)
		if len(k.bindings.names) >= 4096 {
			k.mu.Unlock()
			return fmt.Errorf("DNS mapping capacity reached")
		}
	}
	if k.classify == nil {
		k.bindings.Replace(now, v, name, rs)
	} else {
		groups := map[string][]AddressTTL{}
		views := map[string]View{}
		for _, r := range rs {
			if nv, ok := k.classify(name, v, r.IP); ok {
				groups[nv.ID] = append(groups[nv.ID], r)
				views[nv.ID] = nv
			}
		}
		for id, group := range groups {
			k.bindings.Replace(now, views[id], name, group)
		}
	}
	// An in-flight transaction can still change which mappings are installed.
	if !k.flushing && mappingsCover(k.published, k.bindings.Snapshot(now)) {
		k.mu.Unlock()
		return nil
	}
	committed := make(chan error, 1)
	k.pending = append(k.pending, committed)
	if !k.flushing {
		k.flushing = true
		go k.flush()
	}
	k.mu.Unlock()
	return <-committed
}

// ApplyPolicy installs the static policy and reclassified bindings in one nft
// transaction. Failed publication keeps both the previous bindings and the
// classifier used for subsequent DNS answers.
func (k *KernelMappings) ApplyPolicy(f Classifier, static string) error {
	k.applyMu.Lock()
	defer k.applyMu.Unlock()
	k.mu.Lock()
	defer k.mu.Unlock()
	now := time.Now()
	next := k.bindings.reclassified(now, f)
	snapshot := next.Snapshot(now)
	if err := k.apply(static + mappingBatch(now, snapshot)); err != nil {
		return err
	}
	k.bindings, k.published, k.classify = next, snapshot, f
	return nil
}

func mappingsCover(published, desired map[mappingTarget]time.Time) bool {
	for target, expiry := range desired {
		if published[target].Before(expiry) {
			return false
		}
	}
	return true
}

func mappingBatch(now time.Time, snapshot map[mappingTarget]time.Time) string {
	var req strings.Builder
	for _, set := range dataplane.DomainMappingSets() {
		fmt.Fprintf(&req, "flush set inet flr %s\n", set)
	}
	for target, expiry := range snapshot {
		ttl := expiry.Sub(now).Milliseconds()
		if ttl > 0 {
			fmt.Fprintf(&req, "add element inet flr %s { %s timeout %dms }\n", target.Set, target.IP, ttl)
		}
	}
	return req.String()
}

func (k *KernelMappings) flush() {
	for {
		// Coalesce simultaneous DNS answers into one atomic kernel transaction.
		time.Sleep(5 * time.Millisecond)
		k.applyMu.Lock()
		k.mu.Lock()
		waiters := k.pending
		k.pending = nil
		now := time.Now()
		snapshot := k.bindings.Snapshot(now)
		k.mu.Unlock()
		err := k.apply(mappingBatch(now, snapshot))
		k.mu.Lock()
		if err == nil {
			k.published = snapshot
		}
		more := len(k.pending) != 0
		k.flushing = more
		k.mu.Unlock()
		k.applyMu.Unlock()
		for _, waiter := range waiters {
			waiter <- err
		}
		if !more {
			return
		}
	}
}

func mappingSet(v View) string {
	if v.tunnelDirectFallback {
		return ""
	}
	switch v.Class {
	case contract.Games:
		return "games4"
	case contract.Direct:
		switch v.Source {
		case policy.CustomDirectSource:
			return dataplane.CustomDirectDNSSet
		case "direct-essential":
			return "essential4"
		}
		return "direct_domains4"
	default:
		if v.Source == "vpn-required" {
			return "required4"
		}
		return "services4"
	}
}
