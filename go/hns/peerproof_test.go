package hns

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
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

func proofPeersForTest(t *testing.T) (*proofPeers, *atomic.Int32) {
	s := testSync(t)
	var dials atomic.Int32
	s.peers = func(context.Context) []string { return []string{"192.0.2.1:12038"} }
	s.dial = func(_ context.Context, addr string) (*peer, error) {
		dials.Add(1)
		return pipePeer(addr, badProofs), nil
	}
	return newProofPeers(s), &dials
}

// A kept connection that has gone quiet gets keptPeerWait, then a new
// connection is made within the lookup's time
func TestPeerProofReplacesASilentConnection(t *testing.T) {
	pp, dials := proofPeersForTest(t)
	pp.peer = pipePeer("192.0.2.9:12038", silent)
	pp.lastUsed = pp.now()
	ctx, cancel := context.WithTimeout(context.Background(), peerProofTimeout)
	defer cancel()
	start := time.Now()
	pp.prove(ctx, "galetaire") // the new peer's proof doesn't decode: an error, but quickly
	took := time.Since(start)
	if dials.Load() != 1 {
		t.Errorf("%d new connections, want 1", dials.Load())
	}
	if took < keptPeerWait || took > keptPeerWait+2*time.Second {
		t.Errorf("took %s", took)
	}
}

// A connection idle over peerIdleMax isn't tried at all
func TestPeerProofDropsAnIdleConnection(t *testing.T) {
	pp, dials := proofPeersForTest(t)
	pp.peer = pipePeer("192.0.2.9:12038", silent)
	pp.lastUsed = pp.now().Add(-peerIdleMax - time.Second)
	start := time.Now()
	pp.prove(context.Background(), "galetaire")
	if took := time.Since(start); took > time.Second || dials.Load() == 0 {
		t.Errorf("took %s, %d new connections", took, dials.Load())
	}
}

// getProof keeps to the lookup's deadline
func TestGetProofKeepsToTheDeadline(t *testing.T) {
	p := pipePeer("192.0.2.9:12038", silent)
	defer p.close()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := p.getProof(ctx, [32]byte{}, nameKey("galetaire")); err == nil {
		t.Fatal("no error")
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("took %s", took)
	}
}
