package hns

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// shortTries makes exchangeDNS's tries quick for a test
func shortTries(t *testing.T) {
	old := exchangeTries
	exchangeTries = []struct {
		net     string
		timeout time.Duration
	}{{"udp", 200 * time.Millisecond}, {"udp", 200 * time.Millisecond}, {"tcp", 500 * time.Millisecond}}
	t.Cleanup(func() { exchangeTries = old })
}

func answerTXT(w dns.ResponseWriter, q *dns.Msg) {
	res := new(dns.Msg)
	res.SetReply(q)
	res.Answer = append(res.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{"hi"}})
	w.WriteMsg(res)
}

// serve runs handler over UDP, and over TCP on the same port if tcp is set
func serve(t *testing.T, udp, tcp dns.HandlerFunc) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	us := &dns.Server{PacketConn: pc, Handler: udp}
	go us.ActivateAndServe()
	t.Cleanup(func() { us.Shutdown() })
	addr := pc.LocalAddr().String()
	if tcp != nil {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		ts := &dns.Server{Listener: l, Handler: tcp}
		go ts.ActivateAndServe()
		t.Cleanup(func() { ts.Shutdown() })
	}
	return addr
}

func query() *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion("hi._nostr.example.", dns.TypeTXT)
	return m
}

// A lost packet: the first query gets no answer, the second does
func TestExchangeAsksAgainAfterALostPacket(t *testing.T) {
	shortTries(t)
	var got atomic.Int32
	addr := serve(t, func(w dns.ResponseWriter, q *dns.Msg) {
		if got.Add(1) == 1 {
			return
		}
		answerTXT(w, q)
	}, nil)
	res, err := exchangeDNS(context.Background(), query(), addr)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Answer) != 1 || got.Load() != 2 {
		t.Fatalf("answers %d after %d queries", len(res.Answer), got.Load())
	}
}

// A network that drops UDP: TCP gets through
func TestExchangeFallsBackToTCP(t *testing.T) {
	shortTries(t)
	var udp atomic.Int32
	addr := serve(t, func(w dns.ResponseWriter, q *dns.Msg) { udp.Add(1) }, answerTXT)
	res, err := exchangeDNS(context.Background(), query(), addr)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Answer) != 1 || udp.Load() != 2 {
		t.Fatalf("answers %d after %d UDP queries", len(res.Answer), udp.Load())
	}
}

// No answer at all: every try, then a clear error
func TestExchangeGivesUp(t *testing.T) {
	shortTries(t)
	addr := serve(t, func(w dns.ResponseWriter, q *dns.Msg) {}, func(w dns.ResponseWriter, q *dns.Msg) {})
	start := time.Now()
	_, err := exchangeDNS(context.Background(), query(), addr)
	if err == nil {
		t.Fatal("no error")
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("took %s", took)
	}
	t.Log(err)
}

// The lookup's own deadline still ends the tries
func TestExchangeKeepsToTheDeadline(t *testing.T) {
	shortTries(t)
	addr := serve(t, func(w dns.ResponseWriter, q *dns.Msg) {}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := exchangeDNS(ctx, query(), addr); err == nil {
		t.Fatal("no error")
	}
	if took := time.Since(start); took > 600*time.Millisecond {
		t.Fatalf("took %s", took)
	}
}
