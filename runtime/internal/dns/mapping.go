package dns

import (
	"fmt"
	"github.com/MyHeartRaces/FLR/runtime/internal/contract"
	"github.com/MyHeartRaces/FLR/runtime/internal/dataplane"
	"github.com/MyHeartRaces/FLR/runtime/internal/policy"
	mdns "github.com/miekg/dns"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

type AddressTTL struct {
	IP  netip.Addr
	TTL time.Duration
}

const (
	requiredRouteGrace = 15 * time.Minute
	maxBindingNames    = 4096
)

type View struct {
	ID         string
	Generation uint64
	Class      contract.Class
	Source     string
	Channel    contract.Channel
	// Alias is an upstream name queried for a rewritten client name.
	Alias  string
	tunnel bool
}
type namedBinding struct {
	Name    string
	View    View
	Records map[netip.Addr]time.Time // DNS expiries, before any routing grace
}

// Keep required destinations on the tunnel for clients that reconnect using
// a cached address. The response and resolver cache keep their DNS TTLs.
func (v View) routeExpiry(expiry time.Time) time.Time {
	if v.tunnel && v.Class == contract.General && v.Source == "vpn-required" {
		return expiry.Add(requiredRouteGrace)
	}
	return expiry
}

func (v View) bindingKey(name string) string {
	key := v.ID + "/" + name
	if v.Alias != "" {
		key += "/" + v.Alias
	}
	return key
}

func (b *namedBinding) remember(ip netip.Addr, expiry time.Time) {
	if expiry.After(b.Records[ip]) {
		b.Records[ip] = expiry
	}
}

type mappingTarget struct {
	IP  netip.Addr
	Set string
}

type Bindings struct{ names map[string]namedBinding }

func NewBindings() *Bindings { return &Bindings{names: map[string]namedBinding{}} }
func (s *Bindings) Replace(now time.Time, v View, name string, rs []AddressTTL) {
	key := v.bindingKey(name)
	b := namedBinding{Name: name, View: v, Records: map[netip.Addr]time.Time{}}
	// A later answer may leave earlier routes valid for cached reconnects.
	old := s.names[key]
	for ip, expiry := range old.Records {
		if old.View.routeExpiry(expiry).After(now) && v.routeExpiry(expiry).After(now) {
			b.Records[ip] = expiry
		}
	}
	for _, r := range rs {
		if r.TTL > 0 && r.IP.Is4() {
			ttl := r.TTL
			if ttl > time.Hour {
				ttl = time.Hour
			}
			b.remember(r.IP, now.Add(ttl))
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
			if !b.View.routeExpiry(expiry).After(now) {
				continue
			}
			v, ok := f(b.Name, b.View, ip)
			if !ok || !v.routeExpiry(expiry).After(now) {
				continue
			}
			key := v.bindingKey(b.Name)
			binding, present := next.names[key]
			if !present {
				binding = namedBinding{Name: b.Name, View: v, Records: map[netip.Addr]time.Time{}}
			}
			binding.remember(ip, expiry)
			next.names[key] = binding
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
			expiry = b.View.routeExpiry(expiry)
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

// DNS answers that still have a valid TTL take priority over grace entries
// when reserving space for a new binding.
func (s *Bindings) evictGraceOnly(now time.Time, needed int, updates map[string]bindingUpdate) bool {
	type candidate struct {
		name       string
		lastExpiry time.Time
	}
	var candidates []candidate
	for name, binding := range s.names {
		if _, updating := updates[name]; updating {
			continue
		}
		var lastExpiry time.Time
		for _, expiry := range binding.Records {
			if expiry.After(lastExpiry) {
				lastExpiry = expiry
			}
		}
		if !lastExpiry.After(now) {
			candidates = append(candidates, candidate{name: name, lastExpiry: lastExpiry})
		}
	}
	if len(candidates) < needed {
		return false
	}
	slices.SortFunc(candidates, func(a, b candidate) int {
		return a.lastExpiry.Compare(b.lastExpiry)
	})
	for _, evicted := range candidates[:needed] {
		delete(s.names, evicted.name)
	}
	return true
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
type bindingUpdate struct {
	view    View
	records []AddressTTL
}
type KernelMappings struct {
	mu                sync.Mutex
	applyMu           sync.Mutex
	bindings          *Bindings
	published         map[mappingTarget]time.Time
	pending           []chan error
	flushing          bool
	apply             func(string) error
	publicationFailed bool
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
	updates := make(map[string]bindingUpdate)
	if k.classify == nil {
		updates[v.bindingKey(name)] = bindingUpdate{view: v, records: rs}
	} else {
		for _, r := range rs {
			if nv, ok := k.classify(name, v, r.IP); ok {
				key := nv.bindingKey(name)
				update := updates[key]
				update.view = nv
				update.records = append(update.records, r)
				updates[key] = update
			}
		}
	}
	evictedGrace := false
	if len(k.bindings.names)+len(updates) > maxBindingNames {
		k.bindings.Snapshot(now)
		newNames := 0
		for key := range updates {
			if _, exists := k.bindings.names[key]; !exists {
				newNames++
			}
		}
		if needed := len(k.bindings.names) + newNames - maxBindingNames; needed > 0 {
			evictedGrace = k.bindings.evictGraceOnly(now, needed, updates)
			if !evictedGrace {
				k.mu.Unlock()
				return fmt.Errorf("DNS mapping capacity reached")
			}
		}
	}
	for _, update := range updates {
		k.bindings.Replace(now, update.view, name, update.records)
	}
	// An in-flight transaction can still change which mappings are installed.
	if !evictedGrace && !k.flushing && !k.publicationFailed && mappingsCover(k.published, k.bindings.Snapshot(now)) {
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
	k.publicationFailed = false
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
		// Retry the whole publication, including any removed routes.
		k.publicationFailed = err != nil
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
	// Unlisted Direct addresses still need the Tunnel fallback so Discord
	// media discovery can classify their packets.
	if v.tunnel && v.Class == contract.Direct && v.Source == "" {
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
