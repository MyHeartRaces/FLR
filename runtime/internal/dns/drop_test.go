package dns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MyHeartRaces/FLR/runtime/internal/contract"
	"github.com/MyHeartRaces/FLR/runtime/internal/dataplane"
	"github.com/MyHeartRaces/FLR/runtime/internal/policy"
	mdns "github.com/miekg/dns"
)

func TestTunnelProtectsDNSRewritesAndAddresslessAliases(t *testing.T) {
	base, err := policy.Load("../policy/testdata/split")
	if err != nil {
		t.Fatal(err)
	}
	rules := policy.EmptyCustomRules()
	rules.Rules = []policy.CustomRule{{Type: policy.RuleDomain, Value: "search.example", Mode: policy.RuleVPN, Enabled: true}}
	var batch string
	k := &KernelMappings{bindings: NewBindings(), apply: func(req string) error { batch = req; return nil }}
	b := New(base, StaticRoute{Channel: contract.AWG}, k)
	if err := b.ApplyPolicy(base.WithCustom(rules).ForMode(policy.ModeTunnel), ""); err != nil {
		t.Fatal(err)
	}
	b.SetFilter(testFilter(t))
	q := new(mdns.Msg)
	for _, qtype := range []uint16{mdns.TypeHTTPS, mdns.TypeSVCB, mdns.TypeCNAME, mdns.TypeAAAA, mdns.TypeANY} {
		q.SetQuestion("search.example.", qtype)
		if r, err := b.ResolveClient(context.Background(), q, View{}); err != nil || len(r.Answer) != 0 {
			t.Fatalf("protected query type %d returned an unbound alias: %v %v", qtype, r, err)
		}
	}
	q.SetQuestion("safe.search.example.", mdns.TypeA)
	target := new(mdns.Msg)
	target.SetReply(q)
	target.Answer = []mdns.RR{rr("safe.search.example. 2 IN A 8.8.4.4")}
	b.cache.Put(View{ID: string(contract.General), Generation: 1}, q, target, time.Now())
	q.SetQuestion("search.example.", mdns.TypeA)
	r, err := b.ResolveClient(context.Background(), q, View{})
	if err != nil || len(r.Answer) != 2 || r.Answer[0].Header().Ttl > 2 || !strings.Contains(batch, "required4 { 8.8.4.4") {
		t.Fatalf("protected rewrite was not bound through the VPN: %v %v\n%s", r, err, batch)
	}
	q.SetQuestion("safe.search.example.", mdns.TypeA)
	target.SetReply(q)
	target.Answer = []mdns.RR{rr("safe.search.example. 60 IN CNAME other.example.")}
	b.cache.Put(View{ID: string(contract.General), Generation: 1}, q, target, time.Now())
	q.SetQuestion("search.example.", mdns.TypeA)
	r, err = b.ResolveClient(context.Background(), q, View{})
	if err != nil || len(r.Answer) != 0 {
		t.Fatalf("unbound rewrite alias returned to client: %v %v", r, err)
	}
}

func TestProtectedAddressCanBeBoundWithZeroDNSLifetime(t *testing.T) {
	q := new(mdns.Msg)
	q.SetQuestion("vpn.example.", mdns.TypeA)
	q.Answer = []mdns.RR{rr("vpn.example. 0 IN CNAME alias.example."), rr("alias.example. 180 IN A 8.8.4.4")}
	if records, err := AnswerRecords(q); err != nil || len(records) != 0 {
		t.Fatalf("legacy path retained a zero-TTL answer: %v %v", records, err)
	}
	if records, err := answerRecords(q, 5); err != nil || len(records) != 1 || records[0].TTL != 5*time.Second {
		t.Fatalf("protected answer lost its short binding: %v %v", records, err)
	}
}

func TestTunnelRequiredDNSKeepsRouteForCachedReconnect(t *testing.T) {
	base, err := policy.Load("../policy/testdata/split")
	if err != nil {
		t.Fatal(err)
	}
	rules := policy.EmptyCustomRules()
	const name = "protected.example.org."
	rules.Rules = []policy.CustomRule{{Type: policy.RuleDomain, Value: "protected.example.org", Mode: policy.RuleVPN, Enabled: true}}
	tunnel := base.WithCustom(rules).ForMode(policy.ModeTunnel)
	ip := netip.MustParseAddr("198.51.100.21")
	target := mappingTarget{IP: ip, Set: "required4"}
	writer := NewKernelMappings()
	writer.apply = func(string) error { return nil }
	b := New(tunnel, StaticRoute{Channel: contract.AWG}, writer)
	q := new(mdns.Msg).SetQuestion(name, mdns.TypeA)
	answer := new(mdns.Msg).SetReply(q)
	answer.Answer = []mdns.RR{rr(name + " 60 IN A " + ip.String())}
	now := time.Now()
	b.cache.Put(View{ID: string(contract.General), Generation: 1}, q, answer, now)
	reply, err := b.ResolveClient(context.Background(), q, View{})
	if err != nil || len(reply.Answer) != 1 || reply.Answer[0].Header().Ttl > 60 {
		t.Fatalf("unexpected DNS reply: %v %v", reply, err)
	}

	reconnect := now.Add(2 * time.Minute)
	if _, ok := writer.bindings.Snapshot(reconnect)[target]; !ok {
		t.Fatal("VPN-required route disappeared before a reconnect using a cached DNS answer")
	}
	if _, ok := writer.bindings.reclassified(reconnect, ClassifierFor(tunnel)).Snapshot(reconnect)[target]; !ok {
		t.Fatal("republishing the same policy discarded the route during its grace period")
	}
	for _, p := range []*policy.Policy{base.ForMode(policy.ModeTunnel), tunnel.ForMode(policy.ModeProxy)} {
		if got := writer.bindings.reclassified(reconnect, ClassifierFor(p)).Snapshot(reconnect); len(got) != 0 {
			t.Fatalf("expired DNS answer survived a change that removed its grace period: %v", got)
		}
	}
	if _, ok := writer.bindings.Snapshot(now.Add(17 * time.Minute))[target]; ok {
		t.Fatal("VPN-required route remained after the grace period expired")
	}
}

func TestNewDNSAnswerCanReplaceGracePeriodBindingsAtCapacity(t *testing.T) {
	writer := NewKernelMappings()
	var batch string
	writer.apply = func(req string) error { batch = req; return nil }
	view := View{ID: "general", Class: contract.General, Source: "vpn-required", tunnel: true}
	now := time.Now()
	old := AddressTTL{IP: netip.MustParseAddr("198.51.100.21"), TTL: time.Minute}
	oldest := AddressTTL{IP: netip.MustParseAddr("198.51.100.20"), TTL: time.Minute}
	writer.bindings.Replace(now.Add(-3*time.Minute), view, "oldest.example.org.", []AddressTTL{oldest})
	for i := 1; i < maxBindingNames; i++ {
		writer.bindings.Replace(now.Add(-2*time.Minute), view, fmt.Sprintf("old-%d.example.org.", i), []AddressTTL{old})
	}
	writer.published = writer.bindings.Snapshot(now)
	if err := writer.Replace(view, "old-1.example.org.", []AddressTTL{old}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(batch, "required4 { 198.51.100.20") {
		t.Fatalf("refreshing an existing name evicted another route: %s", batch)
	}
	fresh := AddressTTL{IP: netip.MustParseAddr("198.51.100.22"), TTL: time.Minute}
	if err := writer.Replace(view, "fresh.example.org.", []AddressTTL{fresh}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(batch, "required4 { 198.51.100.22") || !strings.Contains(batch, "required4 { 198.51.100.21") ||
		strings.Contains(batch, "198.51.100.20") {
		t.Fatalf("the kernel update did not replace only the oldest grace route: %s", batch)
	}
}

func TestDNSMappingPublicationRetriesAfterAllRoutesExpire(t *testing.T) {
	writer := NewKernelMappings()
	rejected := errors.New("nft transaction rejected")
	record := AddressTTL{IP: netip.MustParseAddr("198.51.100.20"), TTL: time.Minute}
	required := View{ID: "general", Class: contract.General, Source: "vpn-required"}
	writer.apply = func(string) error { return rejected }
	if err := writer.Replace(required, "required.example.org.", []AddressTTL{record}); !errors.Is(err, rejected) {
		t.Fatalf("wanted rejection, got %v", err)
	}
	writer.bindings.Snapshot(time.Now().Add(2 * time.Minute))

	var batch string
	writer.apply = func(req string) error { batch = req; return nil }
	unlisted := View{ID: "direct", Class: contract.Direct, tunnel: true}
	if err := writer.Replace(unlisted, "unlisted.example.org.", []AddressTTL{record}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(batch, "flush set inet flr required4") || strings.Contains(batch, "add element") {
		t.Fatalf("failed publication was not retried with the empty routing snapshot: %s", batch)
	}
}

func TestRoutingPolicyTransactionKeepsPriorBindingsOnFailure(t *testing.T) {
	base, err := policy.Load("../policy/testdata/split")
	if err != nil {
		t.Fatal(err)
	}
	var last string
	rejected := errors.New("nft transaction rejected")
	fail := false
	k := &KernelMappings{bindings: NewBindings(), apply: func(req string) error {
		last = req
		if fail {
			return rejected
		}
		return nil
	}}
	b := New(base, StaticRoute{Channel: contract.Down}, k)
	ip := netip.MustParseAddr("198.51.100.21")
	oldView, _ := ClassifierFor(base)("unlisted.example", View{}, ip)
	records := []AddressTTL{{IP: ip, TTL: time.Minute}}
	if err := k.Replace(oldView, "unlisted.example", records); err != nil {
		t.Fatal(err)
	}
	const static = "flush chain inet flr routing_default\n"
	fail = true
	if err := b.ApplyPolicy(base.ForMode(policy.ModeTunnel), static); !errors.Is(err, rejected) {
		t.Fatalf("wanted rejection, got %v", err)
	}
	if b.pol.Load() != base || !strings.HasPrefix(last, static) || strings.Contains(last, "198.51.100.21") {
		t.Fatalf("failed publication changed the broker or was not transactional: %s", last)
	}
	fail = false
	if err := k.Replace(oldView, "unlisted.example", records); err != nil || !strings.Contains(last, "services4 { 198.51.100.21") {
		t.Fatalf("failed publication altered installed classifier: %v\n%s", err, last)
	}
	if err := b.ApplyPolicy(base.ForMode(policy.ModeTunnel), static); err != nil {
		t.Fatal(err)
	}
	if err := k.Replace(oldView, "unlisted.example", records); err != nil || strings.Contains(last, "direct_domains4 { 198.51.100.21") || strings.Contains(last, "services4 { 198.51.100.21") {
		t.Fatalf("late answer did not use the committed classifier: %v\n%s", err, last)
	}
}

func TestTunnelDNSFallbackDoesNotPreemptDiscordLearning(t *testing.T) {
	tunnel := tunnelWithDirectDomainException(t)
	const ordinary, explicit = "ordinary.example.org.", "exception.example.org."
	var batch string
	writer := NewKernelMappings()
	writer.apply = func(req string) error { batch = req; return nil }
	b := New(tunnel, StaticRoute{Channel: contract.AWG}, writer)
	resolve := func(name, ip string) {
		t.Helper()
		q := new(mdns.Msg).SetQuestion(name, mdns.TypeA)
		answer := new(mdns.Msg).SetReply(q)
		answer.Answer = []mdns.RR{rr(name + " 240 IN A " + ip)}
		b.cache.Put(View{ID: "direct", Generation: 1}, q, answer, time.Now())
		reply, err := b.ResolveClient(context.Background(), q, View{})
		if err != nil || len(reply.Answer) != 1 {
			t.Fatalf("DNS reply for %s: %v %v", name, reply, err)
		}
	}
	resolve(ordinary, "198.51.100.21")
	resolve(explicit, "198.51.100.22")
	if strings.Contains(batch, "198.51.100.21") || !strings.Contains(batch, "custom_direct_dns4 { 198.51.100.22 timeout ") {
		t.Fatalf("only explicit Direct may preempt Discord endpoint learning:\n%s", batch)
	}
	if err := b.ApplyPolicy(tunnel.ForMode(policy.ModeProxy), ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(batch, "services4 { 198.51.100.21 timeout ") {
		t.Fatalf("still-valid DNS answer was lost on mode change:\n%s", batch)
	}
	snapshot := writer.bindings.reclassified(time.Now().Add(4*time.Minute), ClassifierFor(tunnel.ForMode(policy.ModeProxy)))
	if len(snapshot.names) != 0 {
		t.Fatal("reclassification extended an issued DNS answer past its TTL")
	}
	if err := b.ApplyPolicy(tunnel, ""); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(batch, "198.51.100.21") || !strings.Contains(batch, "custom_direct_dns4 { 198.51.100.22 timeout ") {
		t.Fatalf("reclassification reinstalled a Direct binding for the fallback answer:\n%s", batch)
	}
}

func TestRoutingModeReclassifiesBindingsBothWays(t *testing.T) {
	base, err := policy.Load("../policy/testdata/split")
	if err != nil {
		t.Fatal(err)
	}
	var last string
	k := &KernelMappings{bindings: NewBindings(), apply: func(req string) error { last = req; return nil }}
	bank, broadIP, vpn := netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("5.255.255.5"), netip.MustParseAddr("198.51.100.3")
	split := ClassifierFor(base)
	add := func(c Classifier, name string, ip netip.Addr) {
		t.Helper()
		v, ok := c(name, View{Generation: 1}, ip)
		if !ok {
			t.Fatal("no binding for", name)
		}
		if err := k.Replace(v, name, []AddressTTL{{IP: ip, TTL: time.Hour}}); err != nil {
			t.Fatal(err)
		}
	}
	add(split, "api.ozon.ru", bank)
	add(split, "unlisted.example", broadIP)
	add(split, "mirror.yandex.ru", vpn)
	for _, want := range []string{"essential4 { 198.51.100.1", "direct_domains4 { 5.255.255.5", "required4 { 198.51.100.3"} {
		if !strings.Contains(last, want) {
			t.Fatalf("split: missing %q in\n%s", want, last)
		}
	}
	if err := k.ApplyPolicy(ClassifierFor(base.ForMode(policy.ModeFull)), ""); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(last, "essential4 {") || strings.Contains(last, "direct_domains4 {") || !strings.Contains(last, "required4 { 198.51.100.3") || !strings.Contains(last, "services4 {") {
		t.Fatalf("full: direct bindings must move to the VPN sets:\n%s", last)
	}
	// An answer resolved under the old policy cannot reinstall a direct binding.
	add(split, "api.ozon.ru", bank)
	if strings.Contains(last, "essential4 {") {
		t.Fatalf("late split answer reinstalled a direct binding:\n%s", last)
	}
	if err := k.ApplyPolicy(ClassifierFor(base), ""); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"essential4 { 198.51.100.1", "direct_domains4 { 5.255.255.5"} {
		if !strings.Contains(last, want) {
			t.Fatalf("back to split: missing %q in\n%s", want, last)
		}
	}
	if v, ok := split("printer.lan", View{}, bank); ok || v.Class == contract.Local {
		t.Fatal("local names get no binding")
	}
}

func tunnelWithDirectDomainException(t *testing.T) *policy.Policy {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "rulesets"), 0700); err != nil {
		t.Fatal(err)
	}
	meta := `{"format":"flint2-home-vpn-routing-policy","version":3,"default_class":"vpn-general"}`
	if err := os.WriteFile(filepath.Join(dir, "policy.json"), []byte(meta), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range policy.RulesetNames() {
		raw := `{"version":3,"rules":[]}`
		switch name {
		case "vpn-required":
			raw = `{"version":3,"rules":[{"domain_suffix":["vpn.example.org"],"ip_cidr":["203.0.113.0/24"]}]}`
		case "local-domains":
			raw = `{"version":3,"rules":[{"domain_suffix":["lan"]}]}`
		}
		if err := os.WriteFile(filepath.Join(dir, "rulesets", name+".json"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	base, err := policy.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	rules := policy.EmptyCustomRules()
	rules.Rules = []policy.CustomRule{{ID: "except", Type: policy.RuleDomain, Value: "exception.example.org", Mode: policy.RuleDirect, Enabled: true}}
	return base.WithCustom(rules).ForTunnelProfile()
}

func TestTunnelDirectDomainExceptionPrecedesImportedVPNAddresses(t *testing.T) {
	tunnel := tunnelWithDirectDomainException(t)
	batch, err := dataplane.Build(tunnel, dataplane.Options{
		WAN: "eth1", LAN: "br-lan", DNSPort: "1054",
		Selection: contract.Selection{General: contract.AWG, Games: contract.AWG},
	})
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("203.0.113.10")
	if tunnel.ClassifyIP(ip) != policy.General {
		t.Fatal("the test address must match the imported VPN subnet")
	}
	v, ok := ClassifierFor(tunnel)("exception.example.org", View{}, ip)
	if !ok || v.Class != contract.Direct {
		t.Fatalf("exception resolved to %v", v)
	}
	set := mappingSet(v)
	direct := strings.Index(batch.Nft, "ip daddr @"+set+" ")
	required := strings.Index(batch.Nft, "ip daddr @required_static4 ")
	if direct < 0 || required < 0 || direct >= required {
		t.Fatalf("exception set %s must be checked before imported VPN addresses", set)
	}
}

func TestDirectDomainExceptionRequiresAddressLookup(t *testing.T) {
	tunnel := tunnelWithDirectDomainException(t)
	const name = "exception.example.org."
	var batch string
	writer := NewKernelMappings()
	writer.apply = func(req string) error { batch = req; return nil }
	b := New(tunnel, StaticRoute{Channel: contract.AWG}, writer)
	for _, test := range []struct {
		label, name, answer string
		qtype               uint16
		view                View
		wantAnswer          bool
	}{
		{label: "explicit HTTPS", name: name, qtype: mdns.TypeHTTPS, answer: "HTTPS 1 . ipv4hint=203.0.113.10"},
		{label: "explicit SVCB", name: name, qtype: mdns.TypeSVCB, answer: "SVCB 1 . ipv4hint=203.0.113.10"},
		{label: "ordinary Direct", name: "ordinary.example.org.", qtype: mdns.TypeHTTPS, answer: "HTTPS 1 . ipv4hint=203.0.113.10", wantAnswer: true},
		{label: "local name", name: "router.lan.", qtype: mdns.TypeHTTPS, answer: "HTTPS 1 . ipv4hint=203.0.113.10", view: View{ID: "local", Class: contract.Local, Generation: 1}, wantAnswer: true},
		{label: "device override", name: name, qtype: mdns.TypeHTTPS, answer: "HTTPS 1 . ipv4hint=203.0.113.10", view: View{ID: "device", Class: contract.General, Generation: 1, Source: "device-profile"}, wantAnswer: true},
		{label: "direct session", name: name, qtype: mdns.TypeSVCB, answer: "SVCB 1 . ipv4hint=203.0.113.10", view: View{ID: "session:test", Class: contract.Direct, Generation: 1}, wantAnswer: true},
	} {
		t.Run(test.label, func(t *testing.T) {
			q := new(mdns.Msg).SetQuestion(test.name, test.qtype)
			answer := new(mdns.Msg).SetReply(q)
			answer.Answer = []mdns.RR{rr(test.name + " 240 IN " + test.answer)}
			cacheView := test.view
			if cacheView.ID == "" {
				cacheView = View{ID: "direct", Generation: 1}
			}
			b.cache.Put(cacheView, q, answer, time.Now())
			reply, err := b.Resolve(context.Background(), q, test.view)
			if err != nil || reply.Rcode != mdns.RcodeSuccess || (len(reply.Answer) != 0) != test.wantAnswer {
				t.Fatalf("got %v with %v, want answer=%v", reply, err, test.wantAnswer)
			}
		})
	}
	if batch != "" {
		t.Fatalf("the service queries must not publish IPv4 routes: %s", batch)
	}
	q := new(mdns.Msg).SetQuestion(name, mdns.TypeA)
	answer := new(mdns.Msg).SetReply(q)
	answer.Answer = []mdns.RR{rr(name + " 240 IN A 203.0.113.10")}
	b.cache.Put(View{ID: "direct", Generation: 1}, q, answer, time.Now())
	reply, err := b.Resolve(context.Background(), q, View{})
	if err != nil || len(reply.Answer) != 1 || !strings.Contains(batch, "custom_direct_dns4 { 203.0.113.10 timeout ") {
		t.Fatalf("the A reply did not install its Direct routing exception: %v %v\n%s", reply, err, batch)
	}
}

func TestDirectDomainExceptionFollowsFilteredAddressLookup(t *testing.T) {
	const name, target = "exception.example.org.", "target.example.org."
	for _, test := range []struct {
		label, from, to, cache, set string
	}{
		{label: "exception at the queried name", from: name, to: target, cache: "direct", set: "custom_direct_dns4"},
		{label: "exception at the target", from: target, to: name, cache: "direct", set: "custom_direct_dns4"},
		{label: "VPN at the target", from: name, to: "vpn.example.org.", cache: "general", set: "required4"},
	} {
		t.Run(test.label, func(t *testing.T) {
			f, err := ParseFilter(encodeFilter("0123456789abcdef", nil, nil, nil, nil, map[string]string{normalizeName(test.from): test.to}))
			if err != nil {
				t.Fatal(err)
			}
			var batch string
			writer := NewKernelMappings()
			writer.apply = func(req string) error { batch = req; return nil }
			b := New(tunnelWithDirectDomainException(t), StaticRoute{Channel: contract.AWG}, writer)
			b.SetFilter(f)
			q := new(mdns.Msg).SetQuestion(test.from, mdns.TypeCNAME)
			if reply, err := b.ResolveClient(context.Background(), q, View{}); err != nil || len(reply.Answer) != 0 {
				t.Errorf("the filter exposed an alias before its address was bound: %v %v", reply, err)
			}
			q.SetQuestion(test.to, mdns.TypeA)
			answer := new(mdns.Msg).SetReply(q)
			answer.Answer = []mdns.RR{rr(test.to + " 240 IN A 203.0.113.10")}
			b.cache.Put(View{ID: test.cache, Generation: 1}, q, answer, time.Now())
			q.SetQuestion(test.from, mdns.TypeA)
			reply, err := b.ResolveClient(context.Background(), q, View{})
			if err != nil || len(reply.Answer) != 2 || !strings.Contains(batch, test.set+" { 203.0.113.10 timeout ") {
				t.Fatalf("the rewritten A reply did not install %s: %v %v\n%s", test.set, reply, err, batch)
			}
		})
	}
}

func TestDirectExceptionLifetimeAndSharedVPNBinding(t *testing.T) {
	now := time.Now()
	ip := netip.MustParseAddr("203.0.113.10")
	ordinary := View{ID: "direct", Class: contract.Direct}
	exception := View{ID: "direct", Class: contract.Direct, Source: policy.CustomDirectSource}
	vpn := View{ID: "general", Class: contract.General, Source: "vpn-required"}
	exceptionTarget := mappingTarget{IP: ip, Set: "custom_direct_dns4"}
	vpnTarget := mappingTarget{IP: ip, Set: "required4"}
	ordinaryTarget := mappingTarget{IP: ip, Set: "direct_domains4"}
	for _, reverse := range []bool{false, true} {
		s := NewBindings()
		if reverse {
			s.Replace(now, exception, "exception.example.org", []AddressTTL{{IP: ip, TTL: time.Minute}})
		}
		s.Replace(now, ordinary, "ordinary.example.org", []AddressTTL{{IP: ip, TTL: time.Hour}})
		if !reverse {
			s.Replace(now, exception, "exception.example.org", []AddressTTL{{IP: ip, TTL: time.Minute}})
		}
		got := s.Snapshot(now)[exceptionTarget]
		if !got.Equal(now.Add(time.Minute)) {
			t.Fatalf("ordinary answer changed the explicit exception: %+v", got)
		}
		s.Replace(now, vpn, "protected.example.org", []AddressTTL{{IP: ip, TTL: time.Minute}})
		live := s.Snapshot(now)
		if !live[vpnTarget].Equal(now.Add(time.Minute)) || !live[exceptionTarget].Equal(now.Add(time.Minute)) {
			t.Fatalf("missing an issued answer for the shared address: %+v", live)
		}
		left := s.Snapshot(now.Add(2 * time.Minute))
		if len(left) != 1 || !left[ordinaryTarget].Equal(now.Add(time.Hour)) {
			t.Fatalf("ordinary Direct binding could not resume after expiry: %+v", left)
		}
	}
}
