package policy

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/MyHeartRaces/FLR/runtime/internal/contract"
)

type Class = contract.Class

const (
	Local   = contract.Local
	Direct  = contract.Direct
	General = contract.General
	Games   = contract.Games
)

type match struct {
	exact    map[string]bool
	suffix   map[string]bool
	keywords []string
	regex    []*regexp.Regexp
	prefixes []netip.Prefix
	ipv4     []ipv4Range
}

type ipv4Range struct{ first, last uint32 }

// Each ruleset only needs a membership test. Merging its IPv4 ranges permits
// binary search even when the original prefixes overlap or nest.
func indexIPv4(prefixes []netip.Prefix) []ipv4Range {
	var ranges []ipv4Range
	for _, prefix := range prefixes {
		if !prefix.Addr().Is4() {
			continue
		}
		first := v4(prefix.Addr())
		hostMask := uint32((uint64(1) << (32 - prefix.Bits())) - 1)
		ranges = append(ranges, ipv4Range{first, first | hostMask})
	}
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].first < ranges[j].first })
	merged := ranges[:0]
	for _, next := range ranges {
		if len(merged) == 0 || uint64(next.first) > uint64(merged[len(merged)-1].last)+1 {
			merged = append(merged, next)
		} else {
			last := &merged[len(merged)-1]
			last.last = max(last.last, next.last)
		}
	}
	return merged
}

type Policy struct {
	sources       map[string]*match
	defaultClass  Class
	bypass        bool
	tunnel        bool
	customVPNOnly *match
	stockProfiles bool
}

// Bypass reports whether LAN traffic uses native OpenWrt networking.
func (p *Policy) Bypass() bool { return p.bypass }

// IsTunnel reports whether the view uses the Tunnel routing policy. A
// rejected Tunnel profile falls back to the full VPN view.
func (p *Policy) IsTunnel() bool { return p.tunnel && !p.bypass }

// DefaultClass is the egress for a destination without an explicit match.
func (p *Policy) DefaultClass() Class {
	if p.defaultClass == Direct {
		return Direct
	}
	return General
}

var sources = []string{"local-domains", "local-ips", "vpn-required", "direct-essential", "game-platforms", "vpn-services", "roscom-direct-domains", "roscom-direct-ips"}

func Load(dir string) (*Policy, error) {
	b, e := os.ReadFile(filepath.Join(dir, "policy.json"))
	if e != nil {
		return nil, e
	}
	var meta struct {
		Format        string `json:"format"`
		Version       int    `json:"version"`
		Default       string `json:"default_class"`
		StockProfiles bool   `json:"stock_profiles"`
	}
	if e = json.Unmarshal(b, &meta); e != nil {
		return nil, e
	}
	if meta.Format != "flint2-home-vpn-routing-policy" || meta.Version != 3 || meta.Default != "vpn-general" {
		return nil, fmt.Errorf("unsupported policy contract")
	}
	p := &Policy{sources: make(map[string]*match), stockProfiles: meta.StockProfiles}
	for _, name := range sources {
		b, e = os.ReadFile(filepath.Join(dir, "rulesets", name+".json"))
		if e != nil {
			return nil, fmt.Errorf("%s: %w", name, e)
		}
		var rs struct {
			Version int                          `json:"version"`
			Rules   []map[string]json.RawMessage `json:"rules"`
		}
		if e = json.Unmarshal(b, &rs); e != nil {
			return nil, fmt.Errorf("%s: %w", name, e)
		}
		if rs.Version != 3 {
			return nil, fmt.Errorf("%s: unsupported ruleset version", name)
		}
		m := &match{exact: make(map[string]bool), suffix: make(map[string]bool)}
		for _, rule := range rs.Rules {
			for key, value := range rule {
				var values []string
				if e = json.Unmarshal(value, &values); e != nil {
					return nil, fmt.Errorf("%s/%s: %w", name, key, e)
				}
				for _, v := range values {
					switch key {
					case "domain":
						m.exact[normalize(v)] = true
					case "domain_suffix":
						m.suffix[normalize(v)] = true
					case "domain_keyword":
						m.keywords = append(m.keywords, strings.ToLower(v))
					case "domain_regex":
						r, e := regexp.Compile(v)
						if e != nil {
							return nil, fmt.Errorf("%s: %w", name, e)
						}
						m.regex = append(m.regex, r)
					case "ip_cidr":
						prefix, e := netip.ParsePrefix(v)
						if e != nil {
							return nil, fmt.Errorf("%s: %w", name, e)
						}
						m.prefixes = append(m.prefixes, prefix.Masked())
					default:
						return nil, fmt.Errorf("%s: unsupported matcher %s", name, key)
					}
				}
				if len(values) == 0 {
					switch key {
					case "domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr":
					default:
						return nil, fmt.Errorf("%s: unsupported matcher %s", name, key)
					}
				}
			}
		}
		m.ipv4 = indexIPv4(m.prefixes)
		p.sources[name] = m
	}
	return p, nil
}

func normalize(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}
func (m *match) domain(s string) bool {
	s = normalize(s)
	if m.exact[s] {
		return true
	}
	for part := s; part != ""; {
		if m.suffix[part] {
			return true
		}
		i := strings.IndexByte(part, '.')
		if i < 0 {
			break
		}
		part = part[i+1:]
	}
	for _, kw := range m.keywords {
		if strings.Contains(s, kw) {
			return true
		}
	}
	for _, r := range m.regex {
		if r.MatchString(s) {
			return true
		}
	}
	return false
}
func (m *match) ip(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.Is4() && len(m.ipv4) > 0 {
		addr := v4(ip)
		i := sort.Search(len(m.ipv4), func(i int) bool { return m.ipv4[i].last >= addr })
		return i < len(m.ipv4) && m.ipv4[i].first <= addr
	}
	for _, p := range m.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
func (p *Policy) IsRequiredVPN(name string) bool   { return p.sources["vpn-required"].domain(name) }
func (p *Policy) ClassifyDomain(name string) Class { c, _ := p.DomainDecision(name); return c }
func (p *Policy) DomainDecision(name string) (Class, string) {
	if p.sources["local-domains"].domain(name) {
		return Local, "local-domains"
	}
	// Custom rules (custom.go) precede every list except local destinations.
	if class, ok := p.customDomain(name); ok {
		return class, customDecisionSource(class)
	}
	for _, r := range []struct {
		source string
		class  Class
	}{
		{"local-domains", Local}, {"vpn-required", General}, {"direct-essential", Direct}, {"game-platforms", Games},
		{"vpn-services", General}, {"roscom-direct-domains", Direct},
	} {
		if p.sources[r.source].domain(name) {
			return r.class, r.source
		}
	}
	return p.DefaultClass(), ""
}
func (p *Policy) ClassifyIP(ip netip.Addr) Class {
	if p.sources["local-ips"].ip(ip) {
		return Local
	}
	if class, ok := p.customIP(ip); ok {
		return class
	}
	if p.sources["vpn-required"].ip(ip) {
		return General
	}
	if p.sources["direct-essential"].ip(ip) {
		return Direct
	}
	if p.sources["game-platforms"].ip(ip) {
		return Games
	}
	if p.sources["vpn-services"].ip(ip) {
		return General
	}
	if p.sources["roscom-direct-ips"].ip(ip) {
		return Direct
	}
	return p.DefaultClass()
}
func (p *Policy) CIDRs(source string) []netip.Prefix {
	m := p.sources[source]
	if m == nil {
		return nil
	}
	return append([]netip.Prefix(nil), m.prefixes...)
}

// ImageDir holds the neutral recovery policy and stock routing profiles.
// OverlayDir holds an owner's
// private policy (routing lists, direct services); it lives under
// /etc/flr-runtime, so sysupgrade keeps it, and it is never part of the image.
const (
	ImageDir   = "/usr/share/flint-vpn/policy"
	OverlayDir = "/etc/flr-runtime/policy"
)

// LoadInstalled loads the Full proxy overlay or stock profile for legacy
// CLI callers. The image's neutral recovery policy handles rejected files.
func LoadInstalled() (p *Policy, dir string, overlayErr error, err error) {
	return LoadStockAt(OverlayDir, ImageDir, ModeSplit, false)
}

func loadInstalled(overlay, image string) (*Policy, string, error, error) {
	p, overlayErr := loadOverlay(overlay)
	if p != nil {
		return p, overlay, nil, nil
	}
	p, err := Load(image)
	return p, image, overlayErr, err
}

func loadOverlay(overlay string) (*Policy, error) {
	if _, e := os.Stat(filepath.Join(overlay, "policy.json")); e == nil {
		p, e := Load(overlay)
		if e == nil {
			return p, nil
		}
		return nil, fmt.Errorf("private policy overlay ignored: %w", e)
	} else if !os.IsNotExist(e) {
		return nil, fmt.Errorf("private policy overlay unreadable: %w", e)
	} else if _, e := os.Lstat(overlay); !os.IsNotExist(e) {
		return nil, fmt.Errorf("private policy overlay is missing policy.json")
	}
	return nil, nil
}

// InstalledDir is the directory LoadInstalled would use, for callers that
// take a directory (the legacy CLI default).
func InstalledDir() string {
	if _, dir, _, e := LoadInstalled(); e == nil {
		return dir
	}
	return ImageDir
}

// Routing presets choose the fallback egress and which direct lists are used.
// The installed policy keeps its original split-mode format.
const (
	ModeSplit        = "split"
	ModeProxy        = "proxy"
	ModeTunnel       = "tunnel"
	ModeDirect       = "direct"
	ModeFullDomestic = "full_domestic"
	ModeFull         = "full"
)

func ValidMode(m string) bool {
	switch m {
	case ModeSplit, ModeTunnel, ModeDirect, ModeProxy, ModeFullDomestic, ModeFull:
		return true
	}
	return false
}

// modeOff lists the sources excluded by each rule-based preset.
func modeOff(mode string) []string {
	switch mode {
	case ModeProxy:
		return []string{"direct-essential", "roscom-direct-domains", "roscom-direct-ips"}
	case ModeFull, ModeTunnel:
		return []string{"direct-essential", "roscom-direct-domains", "roscom-direct-ips", CustomDirectSource}
	case ModeFullDomestic:
		return []string{"roscom-direct-domains", "roscom-direct-ips"}
	}
	return nil
}

// ForMode returns a read-only view of p for a routing mode. The view shares the
// matchers of p; sources the mode switches off match nothing. An unknown or
// empty mode is the split view (p itself).
func (p *Policy) ForMode(mode string) *Policy {
	if mode == ModeDirect {
		empty := &match{}
		v := &Policy{sources: make(map[string]*match, len(sources)), defaultClass: Direct, bypass: true}
		for _, name := range sources {
			v.sources[name] = empty
		}
		return v
	}
	off := modeOff(mode)
	if off == nil {
		return p
	}
	v := &Policy{sources: make(map[string]*match, len(p.sources))}
	if mode == ModeTunnel {
		v.tunnel = true
		v.defaultClass = Direct
	}
	for name, m := range p.sources {
		v.sources[name] = m
	}
	for _, name := range off {
		v.sources[name] = &match{exact: map[string]bool{}, suffix: map[string]bool{}}
	}
	if mode == ModeTunnel && p.customVPNOnly != nil {
		v.sources[CustomVPNSource] = p.customVPNOnly
	}
	return v
}

// ForTunnelProfile uses a separately managed Tunnel policy. Its stored lists
// and explicit Direct exceptions are active with an ISP default.
func (p *Policy) ForTunnelProfile() *Policy {
	view := *p
	view.tunnel = true
	view.defaultClass = Direct
	return &view
}
