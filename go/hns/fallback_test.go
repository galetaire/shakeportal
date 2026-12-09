package hns

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// recursive answers as a Handshake-aware resolver would: from the zone
// that holds the name, DS records from the parent's side of the cut
func (w *testWorld) recursive(q dns.Question) *dns.Msg {
	qname := strings.ToLower(q.Name)
	for _, child := range []*testZone{w.sub, w.plain} {
		if q.Qtype == dns.TypeDS && qname == child.name {
			m := new(dns.Msg)
			m.SetReply(&dns.Msg{Question: []dns.Question{q}})
			for _, rr := range w.tld.cuts[child.name] {
				if rr.Header().Rrtype == dns.TypeDS || (rr.Header().Rrtype == dns.TypeRRSIG && rr.(*dns.RRSIG).TypeCovered == dns.TypeDS) {
					m.Answer = append(m.Answer, rr)
				}
			}
			return m
		}
		if dns.IsSubDomain(child.name, qname) {
			return child.answer(q)
		}
	}
	return w.tld.answer(q)
}

// fallbackWorld: testtld's nameserver never answers; the network's
// resolver at 192.0.2.53 answers with how
type fallbackWorld struct {
	*testWorld
	mu    sync.Mutex
	asked map[string]int // queries per server
}

func newFallbackWorld(t *testing.T, how func(w *testWorld, m *dns.Msg) (*dns.Msg, error)) *fallbackWorld {
	t.Helper()
	f := &fallbackWorld{testWorld: newTestWorld(t), asked: map[string]int{}}
	f.resolver.resolvers = func() []string { return []string{"192.0.2.53"} }
	f.resolver.exchange = func(_ context.Context, m *dns.Msg, server string) (*dns.Msg, error) {
		f.mu.Lock()
		f.asked[server]++
		f.mu.Unlock()
		switch server {
		case "192.0.2.53:53":
			if !m.RecursionDesired || !m.CheckingDisabled {
				return nil, errors.New("the resolver was asked without RD and CD")
			}
			return how(f.testWorld, m)
		case "10.0.0.1:53":
			return nil, &net.OpError{Op: "read", Net: "udp", Err: errTimeout{}}
		}
		return nil, errors.New("unexpected server " + server)
	}
	return f
}

type errTimeout struct{}

func (errTimeout) Error() string { return "i/o timeout" }
func (errTimeout) Timeout() bool { return true }

func (f *fallbackWorld) count(server string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.asked[server]
}

func dit(w *testWorld, m *dns.Msg) (*dns.Msg, error) { return w.recursive(m.Question[0]), nil }

// The zone's nameserver doesn't answer: the network's resolver carries the
// answers, still proven, and the nameserver is passed over afterwards
func TestFallbackThroughTheNetworksResolver(t *testing.T) {
	f := newFallbackWorld(t, dit)
	for name, want := range map[string]bool{"testtld": true, "sub.testtld": true} {
		tlsa, secure, err := lookupTLSA(t, f.resolver, name)
		if err != nil || len(tlsa) != 1 || secure != want {
			t.Errorf("%s: %d TLSA, secure %v (want %v), err %v", name, len(tlsa), secure, want, err)
		}
	}
	// An unsigned child zone can't be told from stripped signatures through
	// a resolver (no referral to show the cut): refused, never trusted
	if tlsa, _, err := lookupTLSA(t, f.resolver, "plain.testtld"); err == nil {
		t.Errorf("plain.testtld through the resolver: %v, no error", tlsa)
	}
	if n := f.count("10.0.0.1:53"); n != 1 {
		t.Errorf("the silent nameserver was asked %d times, want once", n)
	}
	// After downFor, it's asked again
	f.resolver.now = func() time.Time { return time.Now().Add(downFor + time.Minute) }
	f.resolver.answers = map[rrsetKey]*answer{}
	f.resolver.keys = map[string]keyEntry{}
	if _, _, err := lookupTLSA(t, f.resolver, "testtld"); err != nil {
		t.Fatal(err)
	}
	if n := f.count("10.0.0.1:53"); n != 2 {
		t.Errorf("after %s the nameserver was asked %d times in all, want twice", downFor, n)
	}
}

// A resolver that changes an answer is caught by the signatures
func TestFallbackRefusesAForgedAnswer(t *testing.T) {
	f := newFallbackWorld(t, func(w *testWorld, m *dns.Msg) (*dns.Msg, error) {
		res := w.recursive(m.Question[0])
		for _, rr := range res.Answer {
			if tlsa, ok := rr.(*dns.TLSA); ok {
				tlsa.Certificate = strings.Repeat("0", 64)
			}
		}
		return res, nil
	})
	if tlsa, secure, err := lookupTLSA(t, f.resolver, "testtld"); err == nil || !isBogus(err) {
		t.Fatalf("forged TLSA accepted: %v secure %v, err %v", tlsa, secure, err)
	}
	// And one that drops the signatures
	f = newFallbackWorld(t, func(w *testWorld, m *dns.Msg) (*dns.Msg, error) {
		res := w.recursive(m.Question[0])
		var kept []dns.RR
		for _, rr := range res.Answer {
			if rr.Header().Rrtype != dns.TypeRRSIG || rr.(*dns.RRSIG).TypeCovered == dns.TypeDNSKEY {
				kept = append(kept, rr)
			}
		}
		res.Answer = kept
		return res, nil
	})
	if _, _, err := lookupTLSA(t, f.resolver, "testtld"); err == nil {
		t.Fatal("an unsigned answer was accepted")
	}
}

// A resolver without Handshake says the name doesn't exist: an error that
// says so, never "no such name"
func TestFallbackResolverWithoutHandshake(t *testing.T) {
	f := newFallbackWorld(t, func(w *testWorld, m *dns.Msg) (*dns.Msg, error) {
		res := new(dns.Msg)
		res.SetRcode(m, dns.RcodeNameError)
		return res, nil
	})
	_, _, err := lookupTLSA(t, f.resolver, "testtld")
	if err == nil || errors.Is(err, errNXDomain) || !strings.Contains(err.Error(), "doesn't resolve Handshake names") || !strings.Contains(err.Error(), "no nameserver answered") {
		t.Fatalf("err %v", err)
	}
	t.Log(err)
}

// No DS on the chain: nothing could check the resolver's answers, so it
// isn't asked
func TestFallbackOnlyForSignedZones(t *testing.T) {
	f := newFallbackWorld(t, dit)
	f.setChainDS(t, "")
	if _, _, err := lookupTLSA(t, f.resolver, "testtld"); err == nil {
		t.Fatal("no error")
	}
	if n := f.count("192.0.2.53:53"); n != 0 {
		t.Errorf("the resolver was asked %d times for an unsigned zone", n)
	}
}

// No resolvers given: the nameserver's error, as before
func TestFallbackWithoutResolvers(t *testing.T) {
	f := newFallbackWorld(t, dit)
	f.resolver.resolvers = nil
	_, _, err := lookupTLSA(t, f.resolver, "testtld")
	if err == nil || strings.Contains(err.Error(), "network's resolver") {
		t.Fatalf("err %v", err)
	}
}

func TestResolverAddrs(t *testing.T) {
	got := strings.Join(resolverAddrs([]string{"192.168.1.27", "192.168.1.27:53", " 10.0.0.1:5300", "fe80::1", "[2001:db8::1]", "dit.local", ""}), " ")
	want := "192.168.1.27:53 10.0.0.1:5300 [fe80::1]:53 [2001:db8::1]:53"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
