package hns

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestLookupTXT(t *testing.T) {
	w := newTestWorld(t)
	w.tld.add(t, rr(t, `_nostr.testtld. 3600 IN TXT "v=nostr1;pk=aa" ";inbox=wss://ona.testtld"`))
	w.sub.add(t, rr(t, `hi._nostr.sub.testtld. 3600 IN TXT "v=nostr1;pk=bb"`))
	w.plain.add(t, rr(t, `_nostr.plain.testtld. 3600 IN TXT "v=nostr1;pk=cc"`))
	r := &Resolver{r: w.resolver}
	ctx := context.Background()
	for name, want := range map[string]struct {
		value  string
		secure bool
	}{
		"_nostr.testtld":        {"v=nostr1;pk=aa;inbox=wss://ona.testtld", true},
		"hi._nostr.sub.testtld": {"v=nostr1;pk=bb", true},
		"_nostr.plain.testtld":  {"v=nostr1;pk=cc", false},
	} {
		got, err := r.LookupTXT(ctx, name)
		if err != nil || len(got.Values) != 1 || got.Values[0] != want.value || got.Secure != want.secure {
			t.Errorf("%s: %+v, err %v; want %q secure %v", name, got, err, want.value, want.secure)
		}
	}
	if got, err := r.LookupTXT(ctx, "missing._nostr.testtld"); err != nil || len(got.Values) != 0 || got.Secure {
		t.Errorf("missing name: %+v, %v", got, err)
	}

	// A changed record in a signed zone is refused, not "insecure"
	k := rrsetKey{"_nostr.testtld.", dns.TypeTXT}
	w = newTestWorld(t)
	w.tld.add(t, rr(t, `_nostr.testtld. 3600 IN TXT "v=nostr1;pk=aa"`))
	w.tld.data[k][0] = rr(t, `_nostr.testtld. 3600 IN TXT "v=nostr1;pk=evil"`)
	if got, err := (&Resolver{r: w.resolver}).LookupTXT(ctx, "_nostr.testtld"); err == nil {
		t.Errorf("a changed TXT record must be refused, got %+v", got)
	}
}

func TestNewNeedsIsICANN(t *testing.T) {
	if _, err := New(Config{DataDir: t.TempDir()}); err == nil {
		t.Error("New without IsICANN must fail")
	}
}

// Needs the network: run with SHAKEPORTAL_LIVE=1. The whole engine as Ona
// uses it: headers synced from peers, then an address record proven.
func TestLookupTXTLive(t *testing.T) {
	if os.Getenv("SHAKEPORTAL_LIVE") != "1" {
		t.Skip("set SHAKEPORTAL_LIVE=1 to resolve real Handshake names")
	}
	r, err := New(Config{DataDir: t.TempDir(), IsICANN: func(name string) bool {
		switch TopLevel(name) {
		case "com", "net", "org", "io", "au", "work", "domains", "dev", "app", "xyz", "ninja":
			return true
		}
		return false
	}, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	if err := r.headers.sync(ctx); err != nil {
		t.Fatalf("header sync: %v", err)
	}
	got, err := r.LookupTXT(ctx, "hi._nostr.belikebill")
	if err != nil || !got.Secure || len(got.Values) == 0 || !strings.HasPrefix(got.Values[0], "v=nostr1") {
		t.Fatalf("hi._nostr.belikebill: %+v, %v", got, err)
	}
	t.Logf("hi._nostr.belikebill: %q (%s)", got.Values, got.How)
}
