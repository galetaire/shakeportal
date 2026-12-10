package hns

// ShakePortal's own Handshake resolver: no Handshake resolver, no hnsd, no
// peers. For a name under the top-level name T:
//
//  1. T's on-chain record comes from the proof services (onchain.go): its DS
//     records (the DNSSEC anchor) and its nameservers (GLUE, SYNTH or NS).
//  2. Those nameservers are asked directly, without recursion, following
//     delegations down to the name.
//  3. Every answer is checked here from the on-chain DS: T's DNSKEY set, each
//     DS of a delegation, then the answer itself. A signed zone whose
//     signatures do not verify is an error (fail closed), never "insecure".
//
// It implements letsdane's resolver interface, so letsdane uses a TLSA
// record only when it is proven this way.
//
// Not proven (they make an answer "insecure", never a forged "secure"):
// denial of existence (NSEC/NSEC3) and delegations without DS. An attacker
// could use them only to make letsdane skip DANE for a site, and then the
// browser sees the site's own certificate, which it does not trust.

import (
	"context"
	"encoding/base32"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

var errNXDomain = errors.New("no such name")

const (
	maxDelegations = 10
	maxDepth       = 4 // CNAMEs and nameserver names looked up on the way
	lookupTimeout  = 20 * time.Second
	maxCacheTTL    = time.Hour
	minCacheTTL    = 30 * time.Second
	// How long nameservers that didn't answer are passed over for the
	// network's resolver
	downFor = 10 * time.Minute
	// When a nameserver hasn't answered for this long, the zone's next one
	// is asked too
	nextServer = time.Second
	// How long the address of a nameserver is looked for
	nsWait = 6 * time.Second
)

type answer struct {
	records []dns.RR // the records of the asked type, after any CNAME
	secure  bool     // proven from the on-chain DS
	how     string   // how the on-chain record was accepted
	expires time.Time
}

type keyEntry struct {
	keys    []*dns.DNSKEY
	expires time.Time
}

type hnsResolver struct {
	chain   *onChain
	isICANN func(name string) bool
	// Addresses of ICANN names (nameservers like ns1.example.com)
	icannIP  func(ctx context.Context, host string) ([]net.IP, error)
	exchange func(ctx context.Context, m *dns.Msg, server string) (*dns.Msg, error)
	now      func() time.Time
	logf     func(format string, a ...any)

	report func(site, status, detail string)

	// The network's resolvers ("ip:port"), asked when a signed zone's own
	// nameservers don't answer: a network that lets devices reach only its
	// own resolver (one that resolves Handshake names, as Dit does) drops
	// the queries to them. The resolver only carries the answers: they're
	// checked with DNSSEC from the on-chain DS as always.
	resolvers func() []string

	mu      sync.Mutex
	down    map[string]time.Time // nameserver sets that didn't answer, until when
	nsIPs   map[string][]net.IP  // ICANN nameservers' addresses, as last found
	keys    map[string]keyEntry
	answers map[rrsetKey]*answer
	sane    map[string]*saneEntry
}

func newHNSResolver(chain *onChain, isICANN func(string) bool) *hnsResolver {
	return &hnsResolver{
		chain:   chain,
		isICANN: isICANN,
		icannIP: func(ctx context.Context, host string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(ctx, "ip", host)
		},
		exchange: exchangeDNS,
		now:      wallNow,
		logf:     func(string, ...any) {},
		report:   func(string, string, string) {},
		keys:     map[string]keyEntry{},
		down:     map[string]time.Time{},
		nsIPs:    map[string][]net.IP{},
		answers:  map[rrsetKey]*answer{},
		sane:     map[string]*saneEntry{},
	}
}

// exchangeTries: how exchangeDNS asks a server, each try after the one
// before gets no answer in time. One UDP packet lost on the way (on Wi-Fi or
// mobile data, often) used to fail the whole lookup, and a name served by a
// single nameserver had nowhere else to turn; TCP last, which resends lost
// packets itself and gets through networks that drop UDP.
var exchangeTries = []struct {
	net     string
	timeout time.Duration
}{
	{"udp", 1500 * time.Millisecond},
	{"udp", 2500 * time.Millisecond},
	{"tcp", 4 * time.Second},
}

// exchangeDNS asks one server: over UDP, again if no answer comes, then over
// TCP; and over TCP at once if the answer is truncated. Only a timeout is
// tried again: a refusal or a broken answer is the server's answer.
func exchangeDNS(ctx context.Context, m *dns.Msg, server string) (*dns.Msg, error) {
	var err error
	for _, try := range exchangeTries {
		c := &dns.Client{Net: try.net, Timeout: try.timeout}
		var res *dns.Msg
		res, _, err = c.ExchangeContext(ctx, m, server)
		if err == nil && res.Truncated && try.net == "udp" {
			tcp := &dns.Client{Net: "tcp", Timeout: 6 * time.Second}
			res, _, err = tcp.ExchangeContext(ctx, m, server)
		}
		if err == nil {
			return res, nil
		}
		var timeout net.Error
		if !errors.As(err, &timeout) || !timeout.Timeout() || ctx.Err() != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("no answer over UDP or TCP: %w", err)
}

func tldOf(name string) string {
	labels := dns.SplitDomainName(name)
	if len(labels) == 0 {
		return ""
	}
	return strings.ToLower(labels[len(labels)-1])
}

// ---------- letsdane's resolver interface ----------

func (r *hnsResolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, bool, error) {
	if ip := net.ParseIP(strings.TrimSuffix(host, ".")); ip != nil {
		return []net.IP{ip}, false, nil
	}
	if r.isICANN(host) {
		ips, err := r.icannIP(ctx, host)
		return ips, false, err
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	qtypes := []uint16{dns.TypeA, dns.TypeAAAA}
	switch network {
	case "ip4":
		qtypes = qtypes[:1]
	case "ip6":
		qtypes = qtypes[1:]
	}
	var ips []net.IP
	secure := true
	var lastErr error
	for _, qtype := range qtypes {
		a, err := r.resolve(ctx, host, qtype, 0)
		if err != nil {
			lastErr = err
			secure = false
			continue
		}
		secure = secure && a.secure
		for _, rr := range a.records {
			switch t := rr.(type) {
			case *dns.A:
				ips = append(ips, t.A)
			case *dns.AAAA:
				ips = append(ips, t.AAAA)
			}
		}
	}
	if len(ips) == 0 {
		if lastErr == nil {
			lastErr = fmt.Errorf("%s has no address", host)
		}
		return nil, false, lastErr
	}
	return ips, secure, nil
}

func (r *hnsResolver) LookupTLSA(ctx context.Context, service, proto, name string) ([]*dns.TLSA, bool, error) {
	if net.ParseIP(strings.TrimSuffix(name, ".")) != nil || r.isICANN(name) {
		return nil, false, nil
	}
	site := strings.ToLower(strings.TrimSuffix(name, "."))
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()

	// 1. Stateless DANE: proofs in the site's own certificate
	if service == "443" {
		tlsa, how, err := r.saneTLSA(ctx, site)
		if err == nil && len(tlsa) > 0 {
			r.report(site, SiteVerifiedSANE, "TLSA proven from the proofs in its own certificate ("+how+")")
			return tlsa, true, nil
		}
		if err != nil && !errors.Is(err, errNoCertProofs) && ctx.Err() == nil {
			r.logf("%s: certificate proofs not usable (%v), asking its nameservers", site, err)
		}
	}

	// 2. Ask the site's nameservers, checked from the on-chain DS
	tlsaName, err := dns.TLSAName(dns.Fqdn(name), service, proto)
	if err != nil {
		return nil, false, err
	}
	a, err := r.resolve(ctx, tlsaName, dns.TypeTLSA, 0)
	if errors.Is(err, errNXDomain) {
		if rec, _ := r.chain.lookup(ctx, tldOf(name)); rec != nil && !rec.Exists {
			r.report(site, SiteFailed, "no such name on the Handshake chain")
		} else {
			r.report(site, SiteNotDANE, "no TLSA record")
		}
		return nil, false, nil
	}
	if err != nil {
		if isBogus(err) {
			r.report(site, SiteRefused, err.Error())
		} else {
			r.report(site, SiteFailed, err.Error())
		}
		return nil, false, err
	}
	var out []*dns.TLSA
	for _, rr := range a.records {
		if t, ok := rr.(*dns.TLSA); ok {
			out = append(out, t)
		}
	}
	switch {
	case len(out) == 0:
		r.report(site, SiteNotDANE, "no TLSA record")
	case a.secure && strings.Contains(a.how, "NOT checked"):
		r.report(site, SiteVerifiedUnchecked, "TLSA proven from the on-chain DS ("+a.how+")")
	case a.secure:
		r.report(site, SiteVerified, "TLSA proven from the on-chain DS ("+a.how+")")
	default:
		r.report(site, SiteUnsigned, "TLSA record found but not signed, so not used")
	}
	return out, a.secure, nil
}

// ---------- resolution ----------

// resolveAny resolves a name that may be an ICANN name (a CNAME target)
func (r *hnsResolver) resolveAny(ctx context.Context, name string, qtype uint16, depth int) (*answer, error) {
	if !r.isICANN(name) {
		return r.resolve(ctx, name, qtype, depth)
	}
	if qtype != dns.TypeA && qtype != dns.TypeAAAA {
		return &answer{}, nil
	}
	ips, err := r.icannIP(ctx, name)
	if err != nil {
		return nil, err
	}
	a := &answer{how: "ICANN name " + strings.TrimSuffix(name, ".")}
	for _, ip := range ips {
		hdr := dns.RR_Header{Name: dns.Fqdn(name), Class: dns.ClassINET, Ttl: 300}
		if v4 := ip.To4(); v4 != nil && qtype == dns.TypeA {
			hdr.Rrtype = dns.TypeA
			a.records = append(a.records, &dns.A{Hdr: hdr, A: v4})
		} else if v4 == nil && qtype == dns.TypeAAAA {
			hdr.Rrtype = dns.TypeAAAA
			a.records = append(a.records, &dns.AAAA{Hdr: hdr, AAAA: ip})
		}
	}
	return a, nil
}

func (r *hnsResolver) cached(k rrsetKey) *answer {
	r.mu.Lock()
	defer r.mu.Unlock()
	if a, ok := r.answers[k]; ok && r.now().Before(a.expires) {
		return a
	}
	return nil
}

func (r *hnsResolver) store(k rrsetKey, a *answer, ttl time.Duration) {
	ttl = min(max(ttl, minCacheTTL), maxCacheTTL)
	a.expires = r.now().Add(ttl)
	r.mu.Lock()
	r.answers[k] = a
	r.mu.Unlock()
}

func minTTL(set []dns.RR) time.Duration {
	ttl := maxCacheTTL
	for _, rr := range set {
		ttl = min(ttl, time.Duration(rr.Header().Ttl)*time.Second)
	}
	return ttl
}

// resolve looks up qname/qtype, starting at the top-level name's
// nameservers from the chain
func (r *hnsResolver) resolve(ctx context.Context, qname string, qtype uint16, depth int) (*answer, error) {
	qname = strings.ToLower(dns.Fqdn(qname))
	if depth > maxDepth {
		return nil, errors.New("too many CNAMEs or nameserver lookups")
	}
	key := rrsetKey{qname, qtype}
	if a := r.cached(key); a != nil {
		if a.records == nil && !a.secure && a.how == "nxdomain" {
			return nil, errNXDomain
		}
		return a, nil
	}

	tld := tldOf(qname)
	rec, err := r.chain.lookup(ctx, tld)
	if err != nil {
		return nil, err
	}
	if !rec.Exists {
		r.store(key, &answer{how: "nxdomain"}, time.Minute)
		return nil, fmt.Errorf("%s is not on the Handshake chain: %w", tld, errNXDomain)
	}
	zone := dns.Fqdn(tld)
	// TXT at the top-level name itself, from its on-chain record, as hnsd's
	// root answers it even when the name has nameservers. Proven when the
	// record's tree root is one of the checked block headers'.
	if qtype == dns.TypeTXT && qname == zone {
		if txt := rec.Resource.txtRecords(zone); len(txt) > 0 {
			a := &answer{records: txt, secure: rec.Checked, how: rec.How + ", TXT on the chain"}
			r.store(key, a, onChainTTL*time.Second)
			return a, nil
		}
	}
	// No nameservers: the name has no zone, so nothing else exists under it
	if !rec.Resource.hasNameservers() {
		if qname == zone {
			a := &answer{how: rec.How}
			r.store(key, a, time.Minute)
			return a, nil
		}
		r.store(key, &answer{how: "nxdomain"}, time.Minute)
		return nil, errNXDomain
	}
	servers, err := r.chainServers(ctx, rec.Resource, depth)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", tld, err)
	}
	ds := rec.Resource.dsRecords(zone)
	secure := len(ds) > 0
	now := r.now()

	for step := 0; step < maxDelegations; step++ {
		var keys []*dns.DNSKEY
		if secure {
			if keys, err = r.zoneKeys(ctx, zone, servers, ds); err != nil {
				return nil, fmt.Errorf("DNSSEC of %s fails: %w", strings.TrimSuffix(zone, "."), err)
			}
		}
		msg, err := r.ask(ctx, servers, qname, qtype, secure)
		if err != nil {
			return nil, err
		}
		sets, sigs := splitSets(msg.Answer)

		// The answer, or a CNAME to follow
		for _, rtype := range []uint16{qtype, dns.TypeCNAME} {
			set := sets[rrsetKey{qname, rtype}]
			if len(set) == 0 || (rtype == dns.TypeCNAME && qtype == dns.TypeCNAME) {
				continue
			}
			setSecure := secure
			if secure {
				signer, signerKeys, ok, err := r.signerKeys(ctx, zone, keys, servers, qname, sigs[rrsetKey{qname, rtype}])
				if err != nil {
					return nil, err
				}
				setSecure = ok
				if ok {
					if err := verifySet(set, sigs[rrsetKey{qname, rtype}], signer, signerKeys, now); err != nil {
						return nil, fmt.Errorf("%s %s: %w", strings.TrimSuffix(qname, "."), dns.TypeToString[rtype], asBogus(err))
					}
				}
			}
			if rtype == qtype {
				a := &answer{records: set, secure: setSecure, how: rec.How}
				r.store(key, a, minTTL(set))
				return a, nil
			}
			next, err := r.resolveAny(ctx, set[0].(*dns.CNAME).Target, qtype, depth+1)
			if err != nil {
				return nil, err
			}
			return &answer{records: next.records, secure: setSecure && next.secure, how: rec.How}, nil
		}

		// A delegation to a child zone
		if child, nsNames := referral(msg, zone, qname); child != "" {
			authSets, authSigs := splitSets(msg.Ns)
			if secure {
				childDS := authSets[rrsetKey{child, dns.TypeDS}]
				if len(childDS) == 0 {
					// Not proven unsigned (no NSEC check): treated as insecure
					secure = false
				} else {
					if err := verifySet(childDS, authSigs[rrsetKey{child, dns.TypeDS}], zone, keys, now); err != nil {
						return nil, fmt.Errorf("delegation to %s: %w", strings.TrimSuffix(child, "."), asBogus(err))
					}
					ds = nil
					for _, rr := range childDS {
						ds = append(ds, rr.(*dns.DS))
					}
				}
			}
			if servers, err = r.referralServers(ctx, msg, nsNames, depth); err != nil {
				return nil, fmt.Errorf("delegation to %s: %w", strings.TrimSuffix(child, "."), err)
			}
			zone = child
			continue
		}

		// No such name, or no records of this type (not proven: insecure)
		if msg.Rcode == dns.RcodeNameError {
			r.store(key, &answer{how: "nxdomain"}, time.Minute)
			return nil, errNXDomain
		}
		a := &answer{how: rec.How}
		r.store(key, a, time.Minute)
		return a, nil
	}
	return nil, errors.New("too many delegations")
}

// signerKeys finds the trusted keys of the zone that signed an answer. A
// server that hosts a child zone too may answer from it directly: then the
// child's DS is asked for and checked first. ok is false when that child has
// no DS (an unsigned child zone).
func (r *hnsResolver) signerKeys(ctx context.Context, zone string, keys []*dns.DNSKEY, servers []string, qname string, sigs []*dns.RRSIG) (string, []*dns.DNSKEY, bool, error) {
	signer := zone
	for _, sig := range sigs {
		s := strings.ToLower(dns.Fqdn(sig.SignerName))
		if s != zone && dns.IsSubDomain(zone, s) && dns.IsSubDomain(s, qname) {
			signer = s
		}
	}
	if signer == zone {
		return zone, keys, true, nil
	}
	msg, err := r.ask(ctx, servers, signer, dns.TypeDS, true)
	if err != nil {
		return "", nil, false, err
	}
	sets, sigsDS := splitSets(msg.Answer)
	childDS := sets[rrsetKey{signer, dns.TypeDS}]
	if len(childDS) == 0 {
		return signer, nil, false, nil
	}
	if err := verifySet(childDS, sigsDS[rrsetKey{signer, dns.TypeDS}], zone, keys, r.now()); err != nil {
		return "", nil, false, fmt.Errorf("DS of %s: %w", strings.TrimSuffix(signer, "."), asBogus(err))
	}
	var ds []*dns.DS
	for _, rr := range childDS {
		ds = append(ds, rr.(*dns.DS))
	}
	childKeys, err := r.zoneKeys(ctx, signer, servers, ds)
	if err != nil {
		return "", nil, false, fmt.Errorf("DNSSEC of %s fails: %w", strings.TrimSuffix(signer, "."), err)
	}
	return signer, childKeys, true, nil
}

// zoneKeys returns the DNSKEY set of zone, checked against its DS records
func (r *hnsResolver) zoneKeys(ctx context.Context, zone string, servers []string, ds []*dns.DS) ([]*dns.DNSKEY, error) {
	cacheKey := zone + "|" + ds[0].Digest
	r.mu.Lock()
	if e, ok := r.keys[cacheKey]; ok && r.now().Before(e.expires) {
		r.mu.Unlock()
		return e.keys, nil
	}
	r.mu.Unlock()

	msg, err := r.ask(ctx, servers, zone, dns.TypeDNSKEY, true)
	if err != nil {
		return nil, err
	}
	sets, sigs := splitSets(msg.Answer)
	set := sets[rrsetKey{zone, dns.TypeDNSKEY}]
	var all, anchored []*dns.DNSKEY
	for _, rr := range set {
		key := rr.(*dns.DNSKEY)
		all = append(all, key)
		for _, d := range ds {
			if dsMatches(key, d) {
				anchored = append(anchored, key)
				break
			}
		}
	}
	if len(all) == 0 {
		return nil, asBogus(errors.New("the zone sent no DNSKEY records"))
	}
	if len(anchored) == 0 {
		return nil, asBogus(errors.New("no DNSKEY matches the DS record"))
	}
	now := r.now()
	if err := verifySet(set, sigs[rrsetKey{zone, dns.TypeDNSKEY}], zone, anchored, now); err != nil {
		return nil, fmt.Errorf("DNSKEY set: %w", asBogus(err))
	}
	ttl := minTTL(set)
	for _, sig := range sigs[rrsetKey{zone, dns.TypeDNSKEY}] {
		if left := time.Unix(int64(sig.Expiration), 0).Sub(now); left < ttl {
			ttl = left
		}
	}
	r.mu.Lock()
	r.keys[cacheKey] = keyEntry{keys: all, expires: now.Add(min(max(ttl, minCacheTTL), maxCacheTTL))}
	r.mu.Unlock()
	return all, nil
}

// ask sends a non-recursive DNSSEC query to the zone's servers, in turn.
// signed: the answer will be checked against keys anchored on the chain, so
// when none of the servers answers at all, the network's resolvers may
// carry it instead (and the servers are passed over for downFor).
func (r *hnsResolver) ask(ctx context.Context, servers []string, qname string, qtype uint16, signed bool) (*dns.Msg, error) {
	set := strings.Join(servers, ",")
	var resolvers []string
	if signed && r.resolvers != nil {
		resolvers = resolverAddrs(r.resolvers())
	}
	if len(resolvers) > 0 && r.isDown(set) {
		why := fmt.Errorf("no nameserver answered for %s (%s, not answering for the last few minutes)", strings.TrimSuffix(qname, "."), set)
		return r.askResolvers(ctx, resolvers, qname, qtype, why)
	}

	m := new(dns.Msg)
	m.SetQuestion(qname, qtype)
	m.RecursionDesired = false
	m.SetEdns0(1232, true)
	res, reached, lastErr := r.askEach(ctx, servers, m)
	if res != nil {
		return res, nil
	}
	if lastErr == nil {
		lastErr = ctx.Err()
	}
	err := fmt.Errorf("no nameserver answered for %s: %v", strings.TrimSuffix(qname, "."), lastErr)
	if reached || len(resolvers) == 0 || ctx.Err() != nil {
		return nil, err
	}
	r.mu.Lock()
	r.down[set] = r.now().Add(downFor)
	r.mu.Unlock()
	r.logf("resolver: %s doesn't answer; asking the network's resolver (%s) for %d minutes", set, strings.Join(resolvers, ", "), int(downFor.Minutes()))
	return r.askResolvers(ctx, resolvers, qname, qtype, err)
}

// askEach asks the servers in turn, the next one as soon as one fails or
// takes over nextServer, and returns the first usable answer. reached: a
// server answered, even if with an error.
func (r *hnsResolver) askEach(ctx context.Context, servers []string, m *dns.Msg) (res *dns.Msg, reached bool, lastErr error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		server string
		res    *dns.Msg
		err    error
	}
	results := make(chan result, len(servers))
	asked, running := 0, 0
	next := func() {
		if asked < len(servers) {
			server := servers[asked]
			asked++
			running++
			go func() {
				res, err := r.exchange(ctx, m.Copy(), server)
				results <- result{server, res, err}
			}()
		}
	}
	next()
	slow := time.NewTicker(nextServer)
	defer slow.Stop()
	for running > 0 {
		select {
		case a := <-results:
			running--
			if a.err != nil {
				lastErr = a.err
			} else {
				reached = true
				if a.res.Rcode == dns.RcodeSuccess || a.res.Rcode == dns.RcodeNameError {
					return a.res, true, nil
				}
				lastErr = fmt.Errorf("%s answered %s", a.server, dns.RcodeToString[a.res.Rcode])
			}
			next()
			slow.Reset(nextServer)
		case <-slow.C:
			next()
		case <-ctx.Done():
			return nil, reached, lastErr
		}
	}
	return nil, reached, lastErr
}

func (r *hnsResolver) isDown(set string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	until, ok := r.down[set]
	if ok && !r.now().Before(until) {
		delete(r.down, set)
		return false
	}
	return ok
}

// askResolvers asks the network's resolvers to recurse, with checking
// disabled (CD): the records come with their signatures, and ask's callers
// check them. why: the nameservers' failure, kept in the error.
func (r *hnsResolver) askResolvers(ctx context.Context, resolvers []string, qname string, qtype uint16, why error) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(qname, qtype)
	m.RecursionDesired = true
	m.CheckingDisabled = true
	m.SetEdns0(1232, true)
	var lastErr error
	for _, server := range resolvers {
		if ctx.Err() != nil {
			break
		}
		res, err := r.exchange(ctx, m, server)
		if err != nil {
			lastErr = err
			continue
		}
		// Only Handshake top-level names are asked here: one that's on the
		// chain but "doesn't exist" means a resolver without Handshake
		if res.Rcode == dns.RcodeNameError && dns.CountLabel(qname) == 1 {
			lastErr = fmt.Errorf("%s doesn't resolve Handshake names", server)
			continue
		}
		if res.Rcode != dns.RcodeSuccess && res.Rcode != dns.RcodeNameError {
			lastErr = fmt.Errorf("%s answered %s", server, dns.RcodeToString[res.Rcode])
			continue
		}
		return res, nil
	}
	if lastErr == nil {
		lastErr = ctx.Err()
	}
	return nil, fmt.Errorf("%w; nor did the network's resolver: %v", why, lastErr)
}

// resolverAddrs: "ip" or "ip:port" to "ip:port", once each; others dropped
func resolverAddrs(list []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range list {
		s = strings.TrimSpace(s)
		addr := ""
		if host, port, err := net.SplitHostPort(s); err == nil && net.ParseIP(host) != nil && port != "" {
			addr = net.JoinHostPort(host, port)
		} else if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
			addr = net.JoinHostPort(ip.String(), "53")
		}
		if addr != "" && !seen[addr] {
			seen[addr] = true
			out = append(out, addr)
		}
	}
	return out
}

// referral: is msg a delegation from zone to a child zone that encloses
// qname? Returns the child and its nameserver names.
func referral(msg *dns.Msg, zone, qname string) (string, []string) {
	if len(msg.Answer) > 0 {
		return "", nil
	}
	child := ""
	var names []string
	for _, rr := range msg.Ns {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		owner := strings.ToLower(dns.Fqdn(ns.Hdr.Name))
		if owner == zone || !dns.IsSubDomain(zone, owner) || !dns.IsSubDomain(owner, qname) {
			continue
		}
		if child == "" {
			child = owner
		}
		if owner == child {
			names = append(names, strings.ToLower(dns.Fqdn(ns.Ns)))
		}
	}
	return child, names
}

// synthIP decodes hsd's synthetic nameserver names: _<base32hex(ip)>._synth.
func synthIP(name string) net.IP {
	labels := dns.SplitDomainName(name)
	if len(labels) != 2 || labels[1] != "_synth" || !strings.HasPrefix(labels[0], "_") {
		return nil
	}
	raw, err := base32.HexEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(labels[0][1:]))
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return nil
	}
	return net.IP(raw)
}

// allAddresses looks up several nameservers at once. It fails only when
// none has an address and a lookup failed: that's not knowing, rather than
// the name having no nameservers.
func (r *hnsResolver) allAddresses(ctx context.Context, names []string, depth int) ([]net.IP, error) {
	ctx, cancel := context.WithTimeout(ctx, nsWait)
	defer cancel()
	found := make([][]net.IP, len(names))
	errs := make([]error, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			found[i], errs[i] = r.nsAddresses(ctx, name, depth)
		}()
	}
	wg.Wait()
	var ips []net.IP
	var failed error
	for i := range names {
		ips = append(ips, found[i]...)
		if errs[i] != nil && failed == nil {
			failed = fmt.Errorf("couldn't find the address of its nameserver %s: %w", strings.TrimSuffix(names[i], "."), errs[i])
		}
	}
	if len(ips) == 0 && failed != nil {
		return nil, failed
	}
	return ips, nil
}

// nsAddresses looks up a nameserver name: ICANN names through the phone's
// DNS (or as it last found them), Handshake names with this resolver
func (r *hnsResolver) nsAddresses(ctx context.Context, name string, depth int) ([]net.IP, error) {
	if ip := synthIP(name); ip != nil {
		return []net.IP{ip}, nil
	}
	if strings.HasPrefix(tldOf(name), "_") {
		return nil, nil // such as 0x…._eth: not in DNS, nor a Handshake name
	}
	if r.isICANN(name) {
		ips, err := r.icannIP(ctx, strings.TrimSuffix(name, "."))
		r.mu.Lock()
		defer r.mu.Unlock()
		if err != nil {
			if last := r.nsIPs[name]; len(last) > 0 {
				return last, nil
			}
			return nil, err
		}
		r.nsIPs[name] = ips
		return ips, nil
	}
	var ips []net.IP
	var failed error
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		a, err := r.resolve(ctx, name, qtype, depth+1)
		if err != nil {
			if !errors.Is(err, errNXDomain) {
				failed = err
			}
			continue
		}
		for _, rr := range a.records {
			switch t := rr.(type) {
			case *dns.A:
				ips = append(ips, t.A)
			case *dns.AAAA:
				ips = append(ips, t.AAAA)
			}
		}
	}
	if len(ips) > 0 {
		failed = nil
	}
	return ips, failed
}

// serverList: "ip:53" for each address, IPv4 first (not every network has
// IPv6), without duplicates
func serverList(ips []net.IP) []string {
	sort.SliceStable(ips, func(i, j int) bool { return ips[i].To4() != nil && ips[j].To4() == nil })
	seen := map[string]bool{}
	var out []string
	for _, ip := range ips {
		s := net.JoinHostPort(ip.String(), "53")
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// chainServers: the top-level name's nameservers, from its on-chain record
func (r *hnsResolver) chainServers(ctx context.Context, res *hnsResource, depth int) ([]string, error) {
	ips := append([]net.IP{}, res.Synth...)
	glued := map[string]bool{}
	for _, g := range res.Glue {
		ips = append(ips, g.IP)
		glued[g.Name] = true
	}
	if len(ips) == 0 {
		var names []string
		for _, ns := range res.NS {
			if !glued[ns] {
				names = append(names, ns)
			}
		}
		var err error
		if ips, err = r.allAddresses(ctx, names, depth); err != nil {
			return nil, err
		}
	}
	if len(ips) == 0 {
		return nil, errNoNameservers
	}
	return serverList(ips), nil
}

// referralServers: a child zone's nameservers, from the glue in the
// referral, else looked up by name
func (r *hnsResolver) referralServers(ctx context.Context, msg *dns.Msg, names []string, depth int) ([]string, error) {
	wanted := map[string]bool{}
	for _, n := range names {
		wanted[n] = true
	}
	var ips []net.IP
	for _, rr := range msg.Extra {
		owner := strings.ToLower(dns.Fqdn(rr.Header().Name))
		if !wanted[owner] {
			continue
		}
		switch t := rr.(type) {
		case *dns.A:
			ips = append(ips, t.A)
		case *dns.AAAA:
			ips = append(ips, t.AAAA)
		}
	}
	if len(ips) == 0 {
		var err error
		if ips, err = r.allAddresses(ctx, names, depth); err != nil {
			return nil, err
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("no address for any of its nameservers")
	}
	return serverList(ips), nil
}
