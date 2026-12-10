// Package hns is ShakePortal's Handshake engine: it resolves Handshake names
// and proves the answers without trusting any resolver.
//
//   - Block headers are synced from Handshake peers and verified here, like a
//     light wallet, from a checkpoint built in (headersync.go, checkpoint.go).
//   - A top-level name's on-chain record (its DS records and nameservers)
//     comes as an Urkel proof from a peer, or from the Stateless DANE proof
//     services as a fallback, checked against a tree root of those headers
//     (onchain.go, peerproof.go).
//   - Its nameservers are asked directly and every answer is checked with
//     DNSSEC from the on-chain DS (resolver.go).
//   - Certificates that carry their own proofs (Stateless DANE, HIP-17, as
//     Castell makes them) are verified offline (sane.go).
//
// A Resolver implements letsdane's resolver interface (LookupIP, LookupTLSA)
// and also looks up TXT records (LookupTXT), as Ona needs for addresses.
package hns

import (
	"context"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// DefaultServices: the public Stateless DANE proof services, the fallback
// when no Handshake peer gives a proof
var DefaultServices = defaultServices

type Config struct {
	// Where the verified headers are kept (headers.bin)
	DataDir string
	// Count the headers saved by the last run as synced, if their newest
	// block is under 12 hours old (when hsd calls itself synced): names
	// resolve at once instead of after the first sync. They were verified
	// before they were saved.
	TrustSaved bool
	// Proof services ("https://host"); nil means DefaultServices
	Services []string
	// Required: whether a name is under an ICANN top-level domain (those are
	// looked up by the system, never proven here)
	IsICANN func(name string) bool
	// Optional: the network's DNS resolvers ("ip" or "ip:port"), asked when a
	// signed Handshake zone's own nameservers don't answer at all, as on a
	// network that lets devices reach only its resolver. They only carry the
	// answers: these are still proven with DNSSEC from the on-chain DS, so
	// only a resolver that resolves Handshake names (such as Dit, or hnsd)
	// helps. Called for each lookup, so it can follow network changes.
	Resolvers func() []string
	// Keep the proofs of the names looked up in DataDir (proofs.json), so
	// that they resolve right away the next time, with no peer to wait for.
	// It's a list of top-level names someone with the file can read.
	SaveProofs bool
	// Optional: the engine's log, and each decision about a site (Site* statuses)
	Logf   func(format string, a ...any)
	Report func(site, status, detail string)
}

type Resolver struct {
	headers *headerSync
	r       *hnsResolver
}

// New loads the saved headers (or the built-in checkpoint). Call Run to
// keep them synced; until the first sync, roots are only accepted when the
// proof services agree on them, and the results say so.
func New(cfg Config) (*Resolver, error) {
	if cfg.IsICANN == nil {
		return nil, errors.New("hns: Config.IsICANN is required")
	}
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	services := cfg.Services
	if services == nil {
		services = DefaultServices
	}
	headers, err := newHeaderSync(filepath.Join(cfg.DataDir, "headers.bin"), logf)
	if err != nil {
		return nil, err
	}
	if cfg.TrustSaved && headers.trustSaved() {
		logf("headers: using the saved headers until the next sync")
	}
	chain := newOnChain(services, &http.Client{Timeout: 15 * time.Second})
	chain.checkRoot = headers.checkRoot
	chain.rootAge = headers.rootAge
	chain.peerProof = newProofPeers(headers).prove
	chain.tipRoot = headers.tipRoot
	chain.logf = logf
	if cfg.SaveProofs {
		chain.saveFile = filepath.Join(cfg.DataDir, "proofs.json")
		chain.load()
	}
	r := newHNSResolver(chain, cfg.IsICANN)
	r.logf = logf
	r.resolvers = cfg.Resolvers
	if cfg.Report != nil {
		r.report = cfg.Report
	}
	return &Resolver{headers: headers, r: r}, nil
}

// Run syncs headers now and every 30 minutes, until ctx ends.
func (e *Resolver) Run(ctx context.Context) { e.headers.run(ctx) }

// Synced: the verified tip's height, once headers have been synced from
// peers since New (or loaded recent enough, with Config.TrustSaved).
func (e *Resolver) Synced() (height int, ok bool) {
	e.headers.mu.Lock()
	defer e.headers.mu.Unlock()
	if e.headers.syncedAt.IsZero() {
		return 0, false
	}
	return int(e.headers.chain.tip().height), true
}

// LookupIP: letsdane's interface. secure is always false (addresses are
// not used for trust; certificates are checked against TLSA records).
func (e *Resolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, bool, error) {
	return e.r.LookupIP(ctx, network, host)
}

// LookupTLSA: letsdane's interface. Records only count when secure.
func (e *Resolver) LookupTLSA(ctx context.Context, service, proto, name string) ([]*dns.TLSA, bool, error) {
	return e.r.LookupTLSA(ctx, service, proto, name)
}

// TXT is the answer for a TXT lookup.
type TXT struct {
	// Each record's strings, joined
	Values []string
	// Proven with DNSSEC from the on-chain DS
	Secure bool
	// The name doesn't exist. Not proven: absence isn't checked (NSEC)
	NXDomain bool
	// How the top-level name's on-chain record was accepted
	How string
}

// LookupTXT looks a TXT record up, proven from the chain when Secure. TXT at
// a top-level name comes from its on-chain record when it has any, as
// hnsd's root answers it.
func (e *Resolver) LookupTXT(ctx context.Context, name string) (TXT, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	a, err := e.r.resolveAny(ctx, dns.Fqdn(name), dns.TypeTXT, 0)
	if errors.Is(err, errNXDomain) {
		return TXT{NXDomain: true}, nil
	}
	if err != nil {
		return TXT{}, err
	}
	out := TXT{Secure: a.secure, How: a.how}
	for _, rr := range a.records {
		if t, ok := rr.(*dns.TXT); ok {
			out.Values = append(out.Values, strings.Join(t.Txt, ""))
		}
	}
	return out, nil
}

// MakeCheckpoint downloads and verifies headers from hsd's checkpoint to the
// tip and writes the newest ones to file (the build's checkpoint.bin).
func MakeCheckpoint(ctx context.Context, file string) error { return makeCheckpoint(ctx, file) }

// TopLevel: a name's top-level label, lower case ("" for the root)
func TopLevel(name string) string { return tldOf(name) }
