package hns

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// pipePeer: a peer on an in-memory connection; the far end runs remote
func pipePeer(addr string, remote func(net.Conn)) *peer {
	near, far := net.Pipe()
	go remote(far)
	return &peer{conn: near, r: bufio.NewReader(near), addr: addr}
}

// silent reads what it's sent and never answers: a connection dropped on
// the way, as idle ones often are
func silent(c net.Conn) { io.Copy(io.Discard, c) }

// badProofs answers each getproof with a proof that doesn't decode
func badProofs(c net.Conn) {
	r := bufio.NewReader(c)
	for {
		head := make([]byte, 9)
		if _, err := io.ReadFull(r, head); err != nil {
			return
		}
		payload := make([]byte, binary.LittleEndian.Uint32(head[5:]))
		if _, err := io.ReadFull(r, payload); err != nil {
			return
		}
		if head[4] != msgGetProof {
			continue
		}
		answer := append(append([]byte{}, payload...), 0xff, 0xff, 0xff)
		msg := binary.LittleEndian.AppendUint32(nil, mainnetMagic)
		msg = append(msg, msgProof)
		msg = binary.LittleEndian.AppendUint32(msg, uint32(len(answer)))
		c.Write(append(msg, answer...))
	}
}

// realProof: a real proof of woodburn's record, and its tree root
func realProof(t *testing.T) (root [32]byte, proof []byte) {
	t.Helper()
	text, err := os.ReadFile("testdata/nathan.woodburn.urkel.hex")
	if err != nil {
		t.Fatal(err)
	}
	blob, err := hex.DecodeString(strings.TrimSpace(string(text)))
	if err != nil {
		t.Fatal(err)
	}
	proofs, err := decodeUrkelBlob(blob)
	if err != nil {
		t.Fatal(err)
	}
	copy(root[:], proofs[0].root)
	return root, proofs[0].raw
}

// withRoot makes root the tree root of the block this far below the tip
// and, from 0, of the tip
func withRoot(s *headerSync, root [32]byte, below uint32) {
	e := s.chain.at(s.chain.tip().height - below)
	h := *e.header
	h.TreeRoot = root
	e.header = &h
	s.chain.roots[root] = e
}

// goodProofs answers each getproof for woodburn with the real proof
func goodProofs(t *testing.T) func(net.Conn) {
	_, proof := realProof(t)
	return func(c net.Conn) {
		r := bufio.NewReader(c)
		for {
			head := make([]byte, 9)
			if _, err := io.ReadFull(r, head); err != nil {
				return
			}
			payload := make([]byte, binary.LittleEndian.Uint32(head[5:]))
			if _, err := io.ReadFull(r, payload); err != nil {
				return
			}
			if head[4] == msgGetProof {
				writeMsg(c, msgProof, append(payload, proof...))
			}
		}
	}
}

func writeMsg(c net.Conn, cmd byte, payload []byte) {
	msg := binary.LittleEndian.AppendUint32(nil, mainnetMagic)
	msg = append(msg, cmd)
	msg = binary.LittleEndian.AppendUint32(msg, uint32(len(payload)))
	c.Write(append(msg, payload...))
}

// testPeers: proofPeers with these peers, asked in this order
func testPeers(t *testing.T, remotes ...func(net.Conn)) (*proofPeers, *atomic.Int32) {
	s := testSync(t)
	root, _ := realProof(t)
	withRoot(s, root, 0)
	var dials atomic.Int32
	var addrs []string
	by := map[string]func(net.Conn){}
	for i, remote := range remotes {
		addr := fmt.Sprintf("192.0.2.%d:12038", i+1)
		addrs = append(addrs, addr)
		by[addr] = remote
	}
	s.peers = func(context.Context) []string { return addrs }
	s.dial = func(_ context.Context, addr string) (*peer, error) {
		dials.Add(1)
		return pipePeer(addr, by[addr]), nil
	}
	pp := newProofPeers(s)
	for i, addr := range addrs {
		pp.rank[addr] = i
	}
	t.Cleanup(func() {
		pp.mu.Lock()
		defer pp.mu.Unlock()
		for _, c := range pp.conns {
			c.close()
		}
	})
	return pp, &dials
}

func proveWoodburn(pp *proofPeers) (*provenRecord, time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), peerProofTimeout)
	defer cancel()
	start := time.Now()
	rec, err := pp.prove(ctx, "woodburn")
	return rec, time.Since(start), err
}

// Peers that never answer, or answer badly, don't hold a lookup up
func TestPeerProofPassesOverSilentPeers(t *testing.T) {
	// The only one that answers is the fourth: one past those asked at once
	pp, _ := testPeers(t, silent, silent, silent, goodProofs(t))
	rec, took, err := proveWoodburn(pp)
	if err != nil || len(rec.value) == 0 {
		t.Fatalf("%+v %v", rec, err)
	}
	if took > proofHedge+time.Second {
		t.Errorf("took %s", took)
	}
	// They're asked last from now on
	for until := time.Now().Add(time.Second); ; time.Sleep(10 * time.Millisecond) {
		order := pp.byRank([]string{"192.0.2.1:12038", "192.0.2.4:12038"})
		if order[0] == "192.0.2.4:12038" {
			break
		}
		if time.Now().After(until) {
			t.Errorf("the silent peer is still first: %v", order)
			break
		}
	}
	// One with a wrong proof is passed over at once
	pp, _ = testPeers(t, badProofs, badProofs, badProofs, goodProofs(t))
	if _, took, err := proveWoodburn(pp); err != nil || took > proofHedge {
		t.Errorf("bad proofs: %s %v", took, err)
	}
	// And when none answers, it ends with the lookup's time
	pp, _ = testPeers(t, silent)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := pp.prove(ctx, "woodburn"); err == nil || time.Since(start) > time.Second {
		t.Errorf("%v after %s", err, time.Since(start))
	}
}

// A kept connection that has gone quiet is passed over, and closed
func TestPeerProofReplacesASilentConnection(t *testing.T) {
	pp, _ := testPeers(t, goodProofs(t))
	quiet := newProofConn(pipePeer("192.0.2.9:12038", silent), pp.now())
	pp.conns["192.0.2.9:12038"] = quiet
	if _, took, err := proveWoodburn(pp); err != nil || took > proofHedge+time.Second {
		t.Errorf("%s %v", took, err)
	}
	for until := time.Now().Add(time.Second); !quiet.dead(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatal("the quiet connection is kept")
		}
	}
}

// A connection idle over peerIdleMax isn't tried at all
func TestPeerProofDropsAnIdleConnection(t *testing.T) {
	pp, dials := testPeers(t, goodProofs(t))
	pp.conns["192.0.2.9:12038"] = newProofConn(pipePeer("192.0.2.9:12038", silent), pp.now().Add(-peerIdleMax-time.Second))
	if _, took, err := proveWoodburn(pp); err != nil || took > proofHedge || dials.Load() == 0 {
		t.Errorf("took %s, %d new connections, %v", took, dials.Load(), err)
	}
}

// Many lookups at once, as when Ona opens, share a few connections
func TestPeerProofsShareConnections(t *testing.T) {
	good := goodProofs(t)
	pp, dials := testPeers(t, good, good, good, good, good)
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, took, err := proveWoodburn(pp); err != nil || took > time.Second {
				t.Errorf("%s %v", took, err)
			}
		}()
	}
	wg.Wait()
	if n := dials.Load(); n > proofStart {
		t.Errorf("%d connections", n)
	}
}

// A record is kept while the tree root it was proven under is the newest,
// and one up to maxServiceRootAge old stands in when no new one comes
func TestKeptRecords(t *testing.T) {
	root, proof := realProof(t)
	for name, c := range map[string]struct {
		below  uint32 // the root's block, below the tip
		synced bool
		found  bool
	}{
		"the newest root": {0, true, true},
		"7 hours old":     {40, true, true},
		"8 days old":      {1100, true, false},
		"not synced":      {0, false, false},
	} {
		s := testSync(t)
		withRoot(s, root, c.below)
		if !c.synced {
			s.syncedAt = time.Time{}
		}
		asked := 0
		// As the last run saved it, two hours ago: past recordTTL
		file := filepath.Join(t.TempDir(), "proofs.json")
		saved, _ := json.Marshal([]savedProof{{"woodburn", hex.EncodeToString(root[:]), proof, time.Now().Add(-2 * time.Hour).Unix()}})
		os.WriteFile(file, saved, 0o600)
		o := newOnChain(nil, nil)
		o.checkRoot, o.rootAge, o.tipRoot, o.saveFile = s.checkRoot, s.rootAge, s.tipRoot, file
		o.peerProof = func(context.Context, string) (*provenRecord, error) {
			asked++
			return nil, errors.New("no peer")
		}
		o.load()
		rec, err := o.lookup(context.Background(), "woodburn")
		if c.found != (err == nil) {
			t.Errorf("%s: %+v %v", name, rec, err)
			continue
		}
		if err == nil && (!rec.Checked || len(rec.Resource.DS) == 0) {
			t.Errorf("%s: %+v", name, rec)
		}
		if name == "the newest root" && asked > 0 {
			t.Errorf("%s: the peers were asked all the same", name)
		}
		if name == "7 hours old" && asked == 0 {
			t.Errorf("%s: no newer proof was asked for", name)
		}
	}
}

// A slow lookup doesn't wait long for a new proof when it has a recent one
func TestKeptRecordWhenSlow(t *testing.T) {
	root, _ := realProof(t)
	s := testSync(t)
	withRoot(s, root, 40)
	o := newOnChain(nil, nil)
	o.checkRoot, o.rootAge, o.tipRoot = s.checkRoot, s.rootAge, s.tipRoot
	o.peerProof = func(ctx context.Context, _ string) (*provenRecord, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	o.cache["woodburn"] = &tldRecord{TLD: "woodburn", Exists: true, Resource: &hnsResource{}, Root: root[:], Checked: true, fetched: time.Now().Add(-2 * time.Hour)}
	start := time.Now()
	if _, err := o.lookup(context.Background(), "woodburn"); err != nil || time.Since(start) > keptWait+time.Second {
		t.Errorf("%s %v", time.Since(start), err)
	}
	// With none, it waits only as long as its caller
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start = time.Now()
	if _, err := o.lookup(ctx, "other"); err == nil || time.Since(start) > time.Second {
		t.Errorf("%s %v", time.Since(start), err)
	}
}

// What's saved loads again; a changed proof doesn't
func TestSavedProofs(t *testing.T) {
	root, proof := realProof(t)
	s := testSync(t)
	withRoot(s, root, 0)
	file := filepath.Join(t.TempDir(), "proofs.json")
	open := func() *onChain {
		o := newOnChain(nil, nil)
		o.checkRoot, o.rootAge, o.tipRoot, o.saveFile = s.checkRoot, s.rootAge, s.tipRoot, file
		o.load()
		return o
	}
	o := open()
	o.peerProof = func(context.Context, string) (*provenRecord, error) {
		return provenBy("peer", root[:], nameKey("woodburn"), proof)
	}
	if _, err := o.lookup(context.Background(), "woodburn"); err != nil {
		t.Fatal(err)
	}
	again := open()
	rec, err := again.lookup(context.Background(), "woodburn")
	if err != nil || !rec.Checked || !strings.Contains(rec.How, "saved") {
		t.Errorf("%+v %v", rec, err)
	}
	var list []savedProof
	data, _ := os.ReadFile(file)
	json.Unmarshal(data, &list)
	if len(list) != 1 {
		t.Fatalf("saved: %s", data)
	}
	list[0].Proof[len(list[0].Proof)-1] ^= 1
	data, _ = json.Marshal(list)
	os.WriteFile(file, data, 0o600)
	if o := open(); len(o.cache) != 0 {
		t.Error("a changed proof was loaded")
	}
	// Nothing is saved unless it's asked for
	o = newOnChain(nil, nil)
	o.remember("woodburn", &tldRecord{Checked: true, proof: proof, Root: root[:]})
}

// A peer that has no headers for us doesn't say so: a sync mustn't wait
func TestSyncDoesNotWaitForSilentPeers(t *testing.T) {
	s := testSync(t)
	tip := s.chain.tip().height
	s.peers = func(context.Context) []string { return []string{"a", "b", "c", "d"} }
	s.dial = func(_ context.Context, addr string) (*peer, error) {
		p := pipePeer(addr, silent)
		p.height = tip
		return p, nil
	}
	start := time.Now()
	if err := s.sync(context.Background()); err != nil || time.Since(start) > time.Second {
		t.Errorf("all at our height: %s %v", time.Since(start), err)
	}
	// One says it has none, the others claim more and say nothing
	s = testSync(t)
	s.peers = func(context.Context) []string { return []string{"a", "b", "c", "d"} }
	s.dial = func(_ context.Context, addr string) (*peer, error) {
		p := pipePeer(addr, silent)
		if p.height = tip + 1; addr == "c" {
			p.height = tip
		}
		return p, nil
	}
	start = time.Now()
	if err := s.sync(context.Background()); err != nil || time.Since(start) > secondPeerWait+time.Second {
		t.Errorf("one at our height: %s %v", time.Since(start), err)
	}
}

func TestVersionHeight(t *testing.T) {
	v := versionPayload()
	binary.LittleEndian.PutUint32(v[len(v)-5:], 359512)
	if h := versionHeight(v); h != 359512 {
		t.Errorf("height %d", h)
	}
	for n := range v[:len(v)-5] {
		versionHeight(v[:n]) // cut short: no panic
	}
}

// When the DNS seeds don't answer, the peers they gave before are used
func TestKnownPeers(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	fresh := func() *headerSync { return &headerSync{file: filepath.Join(dir, "headers.bin"), now: time.Now} }
	none := func(context.Context) []string { return nil }
	if got := fresh().knownPeers(ctx, none); len(got) != 0 {
		t.Errorf("%v", got)
	}
	want := []string{"192.0.2.1:12038", "[2001:db8::1]:12038"}
	fresh().knownPeers(ctx, func(context.Context) []string { return want })
	if got := fresh().knownPeers(ctx, none); !slices.Equal(got, want) {
		t.Errorf("%v", got)
	}
}

// A nameserver whose address can't be looked up just now isn't a name
// without nameservers; its last address does meanwhile
func TestNameserverAddresses(t *testing.T) {
	w := newTestWorld(t)
	rec := w.resolver.chain.cache["testtld"]
	rec.Resource.Glue, rec.Resource.NS = nil, []string{"ns1.example.com.", "0xabc._eth."}
	down := true
	w.resolver.icannIP = func(context.Context, string) ([]net.IP, error) {
		if down {
			return nil, errors.New("no network")
		}
		return []net.IP{net.ParseIP("10.0.0.1")}, nil
	}
	ask := func() error {
		w.resolver.answers = map[rrsetKey]*answer{}
		_, err := w.resolver.resolve(context.Background(), "testtld.", dns.TypeA, 0)
		return err
	}
	if err := ask(); err == nil || errors.Is(err, errNoNameservers) || !strings.Contains(err.Error(), "ns1.example.com") {
		t.Errorf("no network: %v", err)
	}
	down = false
	if err := ask(); err != nil {
		t.Errorf("found: %v", err)
	}
	down = true
	if err := ask(); err != nil {
		t.Errorf("found before: %v", err)
	}
}

// A nameserver that's slow to answer doesn't hold up the next one
func TestAskEachServer(t *testing.T) {
	r := newHNSResolver(newOnChain(nil, nil), func(string) bool { return false })
	r.exchange = func(ctx context.Context, m *dns.Msg, server string) (*dns.Msg, error) {
		if server == "slow" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return new(dns.Msg).SetReply(m), nil
	}
	start := time.Now()
	if _, err := r.ask(context.Background(), []string{"slow", "quick"}, "x.", dns.TypeA, true); err != nil || time.Since(start) > nextServer+time.Second {
		t.Errorf("%s %v", time.Since(start), err)
	}
}

// A first sync from two peers that go quiet once they've sent everything,
// as hsd nodes do, doesn't wait on either
func TestFirstSyncFromQuietPeers(t *testing.T) {
	first, headers, err := decodeWindow(builtinCheckpoint)
	if err != nil {
		t.Fatal(err)
	}
	serve := func(c net.Conn) {
		at := map[[32]byte]int{}
		for i, h := range headers {
			at[h.hash()] = i
		}
		r := bufio.NewReader(c)
		for {
			head := make([]byte, 9)
			if _, err := io.ReadFull(r, head); err != nil {
				return
			}
			payload := make([]byte, binary.LittleEndian.Uint32(head[5:]))
			if _, err := io.ReadFull(r, payload); err != nil {
				return
			}
			n, off, _ := readVarint(payload)
			for i := range int(n) {
				from, ok := at[[32]byte(payload[off+32*i:off+32*i+32])]
				if !ok {
					continue
				}
				send := headers[from+1 : min(len(headers), from+1+maxHeadersPerMessage)]
				if len(send) > 0 {
					msg := []byte{0xfd, 0, 0}
					binary.LittleEndian.PutUint16(msg[1:], uint16(len(send)))
					for _, h := range send {
						msg = append(msg, h.encode()...)
					}
					writeMsg(c, msgHeaders, msg)
				}
				break
			}
		}
	}
	s := testSync(t)
	now := s.now()
	s.now = func() time.Time { return now }
	if s.chain, err = newHeaderChain(first, headers[:minWindow]); err != nil {
		t.Fatal(err)
	}
	s.syncedAt = time.Time{}
	tip := first + uint32(len(headers)) - 1
	s.peers = func(context.Context) []string { return []string{"a", "b"} }
	s.dial = func(_ context.Context, addr string) (*peer, error) {
		p := pipePeer(addr, serve)
		p.height = tip
		return p, nil
	}
	start := time.Now()
	if err := s.sync(context.Background()); err != nil || s.chain.tip().height != tip || s.syncedAt.IsZero() {
		t.Fatalf("at block %d of %d: %v", s.chain.tip().height, tip, err)
	}
	if took := time.Since(start); took > 4*time.Second {
		t.Errorf("took %s", took)
	}
}
