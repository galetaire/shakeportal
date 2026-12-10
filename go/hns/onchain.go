package hns

// A top-level name's on-chain record, from the public Stateless DANE proof
// services. A service only hands over an Urkel proof; the proof is checked
// here against the tree root it names, so a service cannot invent or change
// a record for that root.
//
// The root itself must be a tree root of the block headers the app synced
// and checked (headersync.go), at most 15 days old: then a service cannot
// lie at all, it can only fail to answer. Only while the headers are not
// synced yet (the first seconds, or no peer reachable) a root is accepted
// when every service that answers gives the same root and record, and the
// log says it was NOT checked.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

var defaultServices = []string{"https://sdaneproofs.htools.work", "https://sdaneproofs.woodburn.au"}

const (
	recordTTL   = time.Hour
	negativeTTL = 10 * time.Minute
	// The oldest tree root a proof service's answer may have for a lookup.
	// The tree is committed every 36 blocks (about 6 hours), so a service
	// that keeps up is never far behind; an older copy can hold a record
	// that has changed since (sdaneproofs.htools.work served galetaire's
	// from 8 days before, with a nameserver that was gone). Two days is
	// also the transfer lockup: a name's new owner shows within it.
	// Certificates carrying their own proofs keep maxProofRootAge.
	maxServiceRootAge = 2 * 24 * time.Hour
)

// tldRecord is what the chain says about a top-level name
type tldRecord struct {
	TLD      string
	Exists   bool
	Resource *hnsResource
	Root     []byte
	How      string // how the root was accepted, for the log
	// Its root is one of the synced and checked block headers' (not only
	// agreed by the proof services)
	Checked bool
	fetched time.Time
	// The encoded proof, to save it (savedproofs.go)
	proof []byte
	// Loaded from the last run: its root is yet to be checked
	saved bool
}

type onChain struct {
	services []string
	client   *http.Client
	now      func() time.Time
	logf     func(format string, a ...any)
	// checkRoot says whether a root is one of the verified chain (nil: none
	// available, as in tests)
	checkRoot func(ctx context.Context, root []byte) (string, error)
	// rootAge: how old the block with this tree root is, if the verified
	// chain has it (nil: not known, as in some tests)
	rootAge func(root []byte) (time.Duration, bool)
	// peerProof gets the record from a Handshake peer (peerproof.go),
	// tried before the proof services (nil: services only)
	peerProof func(ctx context.Context, tld string) (*provenRecord, error)
	// tipRoot: the newest tree root of the verified chain (nil: not known).
	// The tree only changes when a new one is committed, so a record proven
	// under it is the current one, however long ago it was fetched.
	tipRoot func() ([32]byte, error)
	// Where proofs are saved for the next run ("": they aren't)
	saveFile string

	mu      sync.Mutex
	cache   map[string]*tldRecord
	fetches map[string]*tldFetch
	saveMu  sync.Mutex
}

// tldFetch: a record on its way, for every lookup that wants it
type tldFetch struct {
	done chan struct{}
	rec  *tldRecord
	err  error
}

func newOnChain(services []string, client *http.Client) *onChain {
	return &onChain{services: services, client: client, now: wallNow, logf: func(string, ...any) {}, cache: map[string]*tldRecord{}, fetches: map[string]*tldFetch{}}
}

// one service's answer, already checked against its own root
type provenRecord struct {
	service string
	root    []byte
	value   []byte // nil: the proof says the name does not exist
	proof   []byte // as it was encoded
}

func (o *onChain) fetch(ctx context.Context, service, tld string) (*provenRecord, error) {
	u := service + "/proofs/" + url.PathEscape(tld) + "?urkel"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	res, err := o.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 256*1024))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	var doc struct {
		Urkel string `json:"urkel"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("unexpected answer: %v", err)
	}
	blob, err := hex.DecodeString(strings.TrimSpace(doc.Urkel))
	if err != nil || len(blob) == 0 {
		return nil, errors.New("no Urkel proof in the answer")
	}
	proofs, err := decodeUrkelBlob(blob)
	if err != nil {
		return nil, err
	}
	// The first proof that leads to the root it names
	var lastErr error
	for _, p := range proofs {
		value, err := p.proof.verify(p.root, nameKey(tld))
		if err != nil {
			lastErr = err
			continue
		}
		return &provenRecord{service: service, root: p.root, value: value, proof: p.raw}, nil
	}
	return nil, fmt.Errorf("the proof does not verify: %v", lastErr)
}

// keptWait: how long a lookup waits for a new proof while it has a recent
// one it could use
const keptWait = 3 * time.Second

// lookup returns the on-chain record of tld: the one kept while it's
// current, else a new one. When a new one doesn't come, or not soon, one
// proven up to maxServiceRootAge ago still counts, as a service's would.
func (o *onChain) lookup(ctx context.Context, tld string) (*tldRecord, error) {
	tld = strings.ToLower(strings.TrimSuffix(tld, "."))
	kept := o.kept(ctx, tld)
	if kept != nil && o.current(kept) {
		return kept, nil
	}
	if kept != nil && !o.usable(kept) {
		kept = nil
	}
	f := o.start(tld)
	var soon <-chan time.Time
	if kept != nil {
		t := time.NewTimer(keptWait)
		defer t.Stop()
		soon = t.C
	}
	select {
	case <-f.done:
		if f.err == nil {
			return f.rec, nil
		}
		if kept != nil {
			o.logf("%s: %v; using the proof from %s ago", tld, f.err, o.now().Sub(kept.fetched).Round(time.Minute))
			return kept, nil
		}
		return nil, f.err
	case <-soon:
		return kept, nil // the new one is kept when it comes
	case <-ctx.Done():
		if kept != nil {
			return kept, nil
		}
		return nil, fmt.Errorf("no proof for %s in time", tld)
	}
}

// kept: the record in the cache, one from the last run only once its root
// is checked
func (o *onChain) kept(ctx context.Context, tld string) *tldRecord {
	o.mu.Lock()
	rec := o.cache[tld]
	o.mu.Unlock()
	if rec == nil || !rec.saved {
		return rec
	}
	if o.checkRoot == nil {
		return nil
	}
	how, err := o.checkRoot(ctx, rec.Root)
	if err != nil {
		return nil
	}
	checked := *rec
	checked.saved, checked.Checked, checked.How = false, true, how+", "+rec.How
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.cache[tld] == rec {
		o.cache[tld] = &checked
	}
	return &checked
}

// current: rec is what a new lookup would find
func (o *onChain) current(rec *tldRecord) bool {
	ttl := recordTTL
	if !rec.Exists {
		ttl = negativeTTL
	}
	if o.now().Sub(rec.fetched) < ttl {
		return true
	}
	if o.tipRoot == nil || !rec.Checked {
		return false
	}
	root, err := o.tipRoot()
	return err == nil && bytes.Equal(root[:], rec.Root)
}

// usable: rec may stand in when no new proof comes
func (o *onChain) usable(rec *tldRecord) bool {
	if o.rootAge == nil || !rec.Checked {
		return false
	}
	age, ok := o.rootAge(rec.Root)
	return ok && age <= maxServiceRootAge
}

// start gets tld's record, unless that's under way already. It goes on when
// the lookup that began it gives up, so the next one finds it.
func (o *onChain) start(tld string) *tldFetch {
	o.mu.Lock()
	defer o.mu.Unlock()
	if f := o.fetches[tld]; f != nil {
		return f
	}
	f := &tldFetch{done: make(chan struct{})}
	o.fetches[tld] = f
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
		defer cancel()
		f.rec, f.err = o.get(ctx, tld)
		o.mu.Lock()
		delete(o.fetches, tld)
		o.mu.Unlock()
		close(f.done)
	}()
	return f
}

// get gets a new proof of tld's record, from the peers or the services
func (o *onChain) get(ctx context.Context, tld string) (*tldRecord, error) {
	if rec := o.fromPeer(ctx, tld); rec != nil {
		return o.remember(tld, rec), nil
	}

	answers := make([]*provenRecord, len(o.services))
	errs := make([]error, len(o.services))
	var wg sync.WaitGroup
	for i, service := range o.services {
		wg.Add(1)
		go func() {
			defer wg.Done()
			answers[i], errs[i] = o.fetch(ctx, service, tld)
		}()
	}
	wg.Wait()

	rec, err := o.accept(ctx, tld, answers, errs)
	if err != nil {
		// No current copy from the services either: the peers again, with
		// what's left of the lookup's time
		if rec := o.fromPeer(ctx, tld); rec != nil {
			return o.remember(tld, rec), nil
		}
		return nil, err
	}
	return o.remember(tld, rec), nil
}

func (o *onChain) remember(tld string, rec *tldRecord) *tldRecord {
	rec.fetched = o.now()
	o.mu.Lock()
	o.cache[tld] = rec
	o.mu.Unlock()
	o.save()
	return rec
}

// peerProofTimeout: how long peers get, leaving the proof services the rest
// of the lookup's time
const peerProofTimeout = 8 * time.Second

// fromPeer: the record proven by a Handshake peer for a root of the verified
// chain, or nil (then the proof services are asked)
func (o *onChain) fromPeer(ctx context.Context, tld string) *tldRecord {
	if o.peerProof == nil || o.checkRoot == nil {
		return nil
	}
	pctx, cancel := context.WithTimeout(ctx, peerProofTimeout)
	a, err := o.peerProof(pctx, tld)
	cancel()
	if err != nil {
		if !errors.Is(err, errHeadersNotSynced) {
			o.logf("%s: no proof from peers (%v), asking the proof services", tld, err)
		}
		return nil
	}
	how, err := o.checkRoot(ctx, a.root)
	if err != nil {
		o.logf("%s: peer proof root not accepted (%v), asking the proof services", tld, err)
		return nil
	}
	rec, err := recordFrom(tld, a, how+", proof from "+a.service)
	if err != nil {
		o.logf("%s: %v", tld, err)
		return nil
	}
	rec.Checked = true
	return rec
}

// accept picks the answer with the newest root the verified chain knows,
// no older than maxServiceRootAge. Without synced headers it falls back to
// agree.
func (o *onChain) accept(ctx context.Context, tld string, answers []*provenRecord, errs []error) (*tldRecord, error) {
	if o.checkRoot == nil {
		return agree(tld, o.services, answers, errs)
	}
	var problems []string
	var best *provenRecord
	var bestHow string
	var bestAge time.Duration
	for i, a := range answers {
		if a == nil {
			problems = append(problems, fmt.Sprintf("%s: %v", hostOf(o.services[i]), errs[i]))
			continue
		}
		how, err := o.checkRoot(ctx, a.root)
		if errors.Is(err, errHeadersNotSynced) {
			rec, err := agree(tld, o.services, answers, errs)
			if rec != nil {
				rec.How += ", NOT checked: block headers not synced yet"
			}
			return rec, err
		}
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", hostOf(a.service), err))
			continue
		}
		var age time.Duration
		if o.rootAge != nil {
			age, _ = o.rootAge(a.root)
			if age > maxServiceRootAge {
				problems = append(problems, fmt.Sprintf("%s: its copy is %s old", hostOf(a.service), age.Round(time.Hour)))
				continue
			}
		}
		if best == nil || age < bestAge {
			best, bestHow, bestAge = a, how, age
		}
	}
	if best == nil {
		return nil, fmt.Errorf("no current proof for %s with a root of the verified chain (%s)", tld, strings.Join(problems, "; "))
	}
	rec, err := recordFrom(tld, best, bestHow+", proof from "+hostOf(best.service))
	if rec != nil {
		rec.Checked = true
	}
	return rec, err
}

// agree turns the services' answers into one record: every service that
// answered must give the same root and the same value
func agree(tld string, services []string, answers []*provenRecord, errs []error) (*tldRecord, error) {
	var first *provenRecord
	var problems []string
	answered := 0
	for i, a := range answers {
		if a == nil {
			problems = append(problems, fmt.Sprintf("%s: %v", hostOf(services[i]), errs[i]))
			continue
		}
		answered++
		if first == nil {
			first = a
			continue
		}
		if !bytes.Equal(a.root, first.root) || !bytes.Equal(a.value, first.value) {
			return nil, fmt.Errorf("proof services disagree about %s (%s and %s): refusing it", tld, hostOf(first.service), hostOf(a.service))
		}
	}
	if first == nil {
		return nil, fmt.Errorf("no proof service answered for %s (%s)", tld, strings.Join(problems, "; "))
	}
	how := fmt.Sprintf("root %x… agreed by %d services", first.root[:6], answered)
	if answered == 1 {
		how = fmt.Sprintf("root %x… from %s only (others: %s)", first.root[:6], hostOf(first.service), strings.Join(problems, "; "))
	}
	return recordFrom(tld, first, how)
}

// recordFrom decodes a proven value into the TLD's record
func recordFrom(tld string, a *provenRecord, how string) (*tldRecord, error) {
	rec := &tldRecord{TLD: tld, Root: a.root, How: how, proof: a.proof}
	if a.value == nil {
		return rec, nil // proven not to exist
	}
	state, err := decodeNameState(a.value)
	if err != nil || state.name != tld {
		return nil, fmt.Errorf("the proven value is not the state of %s", tld)
	}
	res, err := parseResource(state.resource)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", tld, err)
	}
	rec.Exists, rec.Resource = true, res
	return rec, nil
}

func hostOf(service string) string {
	if u, err := url.Parse(service); err == nil && u.Host != "" {
		return u.Host
	}
	return service
}
