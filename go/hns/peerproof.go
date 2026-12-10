package hns

// Name proofs straight from Handshake peers, as hnsd gets them: ask a full
// node for the Urkel proof of a top-level name under the tree root of our
// own verified tip. The proof is checked against that root, which is in the
// verified chain by construction, so the peer is not trusted. This takes the
// proof services out of the normal path; they stay as a fallback.
//
// A peer that answers does so in a round trip or two; some never answer at
// all. So a few are asked at once, another is added whenever none has
// answered for a moment, and the first proof that verifies wins. Lookups
// share the connections, each carrying any number of requests at a time.

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sort"
	"sync"
	"time"
)

const (
	// A kept connection idle longer than this is closed: a phone's or a
	// router's connection left idle is often dropped without a word
	peerIdleMax = time.Minute
	// How many peers are asked at once when no connection is kept
	proofStart = 3
	// When none has answered for this long, one more is asked
	proofHedge = 700 * time.Millisecond
	// How many connections are kept for the next proofs
	keptPeers = 3
	// A peer that failed, or didn't answer, is asked last for this long
	peerBadFor = 10 * time.Minute
)

type proofPeers struct {
	sync *headerSync
	now  func() time.Time

	mu      sync.Mutex
	conns   map[string]*proofConn
	dialing map[string]*dialCall
	bad     map[string]time.Time // until when
	rank    map[string]int       // a random order of the peers, kept
}

// dialCall: a connection being made, which outlives the lookup that began it
type dialCall struct {
	done  chan struct{}
	users int // lookups waiting for it
	conn  *proofConn
	err   error
}

func newProofPeers(s *headerSync) *proofPeers {
	return &proofPeers{sync: s, now: wallNow, conns: map[string]*proofConn{}, dialing: map[string]*dialCall{},
		bad: map[string]time.Time{}, rank: map[string]int{}}
}

// wallNow is the time by the wall clock: Go's own reading also counts by a
// clock that stops while a phone sleeps, so what was kept for a minute
// before hours of sleep would still look fresh after it.
func wallNow() time.Time { return time.Now().Round(0) }

// prove returns a record proven by a peer for the current tip's root
func (pp *proofPeers) prove(ctx context.Context, tld string) (*provenRecord, error) {
	root, err := pp.sync.tipRoot()
	if err != nil {
		return nil, err
	}
	key := nameKey(tld)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// The peers connected already, then the others
	queue := pp.connected()
	ask := 1
	others := make(chan []string, 1)
	seen := map[string]bool{}
	for _, addr := range queue {
		seen[addr] = true
	}
	go func() { others <- pp.byRank(pp.sync.peers(ctx)) }()
	add := func(addrs []string) {
		others = nil
		for _, addr := range addrs {
			if !seen[addr] {
				seen[addr] = true
				queue = append(queue, addr)
			}
		}
	}
	if len(queue) == 0 {
		ask = proofStart
		select {
		case addrs := <-others:
			add(addrs)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if len(queue) == 0 {
			return nil, errors.New("no peers: the DNS seeds did not answer")
		}
	}

	type result struct {
		rec *provenRecord
		err error
	}
	results := make(chan result)
	running := 0
	start := func(n int) {
		for ; n > 0 && len(queue) > 0; n-- {
			addr := queue[0]
			queue = queue[1:]
			running++
			go func() {
				rec, err := pp.proveBy(ctx, addr, root, key)
				select {
				case results <- result{rec, err}:
				case <-ctx.Done():
				}
			}()
		}
	}
	start(ask)
	hedge := time.NewTicker(proofHedge)
	defer hedge.Stop()
	var lastErr error
	for running > 0 || len(queue) > 0 || others != nil {
		select {
		case r := <-results:
			running--
			if r.err == nil {
				return r.rec, nil
			}
			lastErr = r.err
			start(1)
		case addrs := <-others:
			add(addrs)
			if running == 0 {
				start(proofStart)
			}
		case <-hedge.C:
			start(1)
		case <-ctx.Done():
			if lastErr == nil {
				lastErr = errors.New("no peer answered in time")
			}
			return nil, lastErr
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no peer answered")
	}
	return nil, lastErr
}

// proveBy: the proof from one peer. A peer that fails, or that hasn't
// answered when another has, is closed and asked last for a while.
func (pp *proofPeers) proveBy(ctx context.Context, addr string, root [32]byte, key []byte) (*provenRecord, error) {
	c, release, err := pp.conn(ctx, addr)
	defer release()
	if err != nil {
		if ctx.Err() == nil {
			pp.drop(addr)
		}
		return nil, fmt.Errorf("%s: %w", addr, err)
	}
	asked := time.Now()
	raw, err := c.ask(ctx, root, key)
	if err != nil {
		// Another peer may just have been quicker
		if ctx.Err() == nil || time.Since(asked) >= proofHedge {
			pp.drop(addr)
		}
		return nil, fmt.Errorf("%s: %w", addr, err)
	}
	rec, err := provenBy("peer "+addr, root[:], key, raw)
	if err != nil {
		// A peer whose proof does not verify is not used again
		pp.drop(addr)
		return nil, fmt.Errorf("%s sent a proof that does not verify: %w", addr, err)
	}
	pp.mu.Lock()
	delete(pp.bad, addr)
	c.used(pp.now())
	pp.mu.Unlock()
	return rec, nil
}

// provenBy checks an encoded proof against root
func provenBy(service string, root, key, raw []byte) (*provenRecord, error) {
	proof, err := decodeUrkelProof(&reader{data: raw})
	if err != nil {
		return nil, err
	}
	value, err := proof.verify(root, key)
	if err != nil {
		return nil, err
	}
	return &provenRecord{service: service, root: append([]byte{}, root...), value: value, proof: raw}, nil
}

// connected: the peers with a usable connection, the last used first
func (pp *proofPeers) connected() []string {
	pp.mu.Lock()
	defer pp.mu.Unlock()
	var out []string
	for addr, c := range pp.conns {
		if c.dead() || pp.now().Sub(c.lastUsed) > peerIdleMax {
			c.close()
			delete(pp.conns, addr)
			continue
		}
		out = append(out, addr)
	}
	sort.Slice(out, func(i, j int) bool { return pp.conns[out[i]].lastUsed.After(pp.conns[out[j]].lastUsed) })
	return out
}

// byRank: addrs in one random order for all lookups, so they share
// connections; the ones that failed lately last
func (pp *proofPeers) byRank(addrs []string) []string {
	pp.mu.Lock()
	defer pp.mu.Unlock()
	now := pp.now()
	out := append([]string{}, addrs...)
	for _, addr := range out {
		if _, ok := pp.rank[addr]; !ok {
			pp.rank[addr] = rand.Int()
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		bi, bj := now.Before(pp.bad[out[i]]), now.Before(pp.bad[out[j]])
		if bi != bj {
			return bj
		}
		return pp.rank[out[i]] < pp.rank[out[j]]
	})
	return out
}

// conn: the connection to addr, made if there's none; lookups that want the
// same one share it. release says the caller is done with it.
func (pp *proofPeers) conn(ctx context.Context, addr string) (c *proofConn, release func(), err error) {
	pp.mu.Lock()
	defer pp.mu.Unlock()
	if c := pp.conns[addr]; c != nil && !c.dead() {
		c.users++
		return c, func() { pp.release(c) }, nil
	}
	call := pp.dialing[addr]
	if call == nil {
		call = &dialCall{done: make(chan struct{})}
		pp.dialing[addr] = call
		go pp.dial(addr, call)
	}
	call.users++
	pp.mu.Unlock()
	var gaveUp error
	select {
	case <-call.done:
	case <-ctx.Done():
		gaveUp = ctx.Err()
	}
	pp.mu.Lock()
	if call.conn == nil { // not made, or not yet
		call.users--
		if gaveUp == nil {
			gaveUp = call.err
		}
		return nil, func() {}, gaveUp
	}
	return call.conn, func() { pp.release(call.conn) }, gaveUp
}

func (pp *proofPeers) dial(addr string, call *dialCall) {
	ctx, cancel := context.WithTimeout(context.Background(), peerProofTimeout)
	p, err := pp.sync.dial(ctx, addr)
	cancel()
	pp.mu.Lock()
	defer pp.mu.Unlock()
	delete(pp.dialing, addr)
	if err != nil {
		call.err = err
	} else {
		call.conn = newProofConn(p, pp.now())
		call.conn.users = call.users
		if old := pp.conns[addr]; old != nil {
			old.close()
		}
		pp.conns[addr] = call.conn
		pp.trim()
	}
	close(call.done)
}

func (pp *proofPeers) release(c *proofConn) {
	pp.mu.Lock()
	defer pp.mu.Unlock()
	c.users--
	pp.trim()
}

// drop closes addr's connection and asks it last for a while
func (pp *proofPeers) drop(addr string) {
	pp.mu.Lock()
	defer pp.mu.Unlock()
	pp.bad[addr] = pp.now().Add(peerBadFor)
	if c := pp.conns[addr]; c != nil {
		c.close()
		delete(pp.conns, addr)
	}
}

// trim closes the connections over keptPeers that no lookup is using, those
// used longest ago first. The caller holds mu.
func (pp *proofPeers) trim() {
	var free []string
	for addr, c := range pp.conns {
		if c.dead() {
			delete(pp.conns, addr)
		} else if c.users == 0 {
			free = append(free, addr)
		}
	}
	sort.Slice(free, func(i, j int) bool { return pp.conns[free[i]].lastUsed.Before(pp.conns[free[j]].lastUsed) })
	for _, addr := range free {
		if len(pp.conns) <= keptPeers {
			return
		}
		pp.conns[addr].close()
		delete(pp.conns, addr)
	}
}

// ---------- one connection ----------

type proofKey [64]byte // tree root, name key

type proofConn struct {
	p        *peer
	lastUsed time.Time // both guarded by proofPeers.mu
	users    int       // lookups using it
	idle     *time.Timer

	mu      sync.Mutex
	waiting map[proofKey][]chan []byte
	err     error // why it ended
	ended   chan struct{}
}

func newProofConn(p *peer, now time.Time) *proofConn {
	c := &proofConn{p: p, lastUsed: now, waiting: map[proofKey][]chan []byte{}, ended: make(chan struct{})}
	c.idle = time.AfterFunc(peerIdleMax, c.close)
	go c.read()
	return c
}

// used notes a proof got from it
func (c *proofConn) used(now time.Time) {
	c.lastUsed = now
	c.idle.Reset(peerIdleMax)
}

func (c *proofConn) read() {
	for {
		cmd, payload, err := c.p.receive(time.Time{})
		if err != nil {
			c.end(err)
			return
		}
		switch cmd {
		case msgPing:
			c.p.send(msgPong, payload)
		case msgProof:
			if len(payload) < 64 {
				continue
			}
			key := proofKey(payload[:64])
			c.mu.Lock()
			for _, ch := range c.waiting[key] {
				ch <- payload[64:] // has room for it
			}
			delete(c.waiting, key)
			c.mu.Unlock()
		}
	}
}

// ask asks for a name's proof under root, and waits for it
func (c *proofConn) ask(ctx context.Context, root [32]byte, name []byte) ([]byte, error) {
	var key proofKey
	copy(key[:32], root[:])
	copy(key[32:], name)
	ch := make(chan []byte, 1)
	c.mu.Lock()
	first := len(c.waiting[key]) == 0
	c.waiting[key] = append(c.waiting[key], ch)
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		for i, w := range c.waiting[key] {
			if w == ch {
				c.waiting[key] = append(c.waiting[key][:i:i], c.waiting[key][i+1:]...)
				break
			}
		}
		if len(c.waiting[key]) == 0 {
			delete(c.waiting, key)
		}
	}()
	if first {
		if err := c.p.send(msgGetProof, key[:]); err != nil {
			c.end(err)
			return nil, err
		}
	}
	select {
	case raw := <-ch:
		return raw, nil
	case <-c.ended:
		return nil, c.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *proofConn) dead() bool {
	select {
	case <-c.ended:
		return true
	default:
		return false
	}
}

func (c *proofConn) close() { c.end(errors.New("connection closed")) }

func (c *proofConn) end(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.ended:
	default:
		c.err = err
		close(c.ended)
		c.idle.Stop()
		c.p.close()
	}
}

// tipRoot: the tree root of the verified tip, if the headers are synced
func (s *headerSync) tipRoot() ([32]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.syncedAt.IsZero() || s.age(s.chain.tip()) >= maxTipAge {
		return [32]byte{}, errHeadersNotSynced
	}
	return s.chain.tip().header.TreeRoot, nil
}
