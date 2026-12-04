package main

import (
	"bytes"
	"testing"

	"github.com/galetaire/ShakePortal/go/hns"
)

func TestSiteReportsAndLetsdaneRefusals(t *testing.T) {
	var out bytes.Buffer
	rep := newSiteReporter(&out)
	rep.report("belikebill", hns.SiteVerified, "TLSA  proven")
	rep.report("belikebill", hns.SiteVerified, "TLSA proven") // same: not repeated
	f := &logFilter{out: &bytes.Buffer{}, reporter: rep}
	f.Write([]byte("[WARN] tunnel: 502 CONNECT belikebill:443 dial remote host failed: tls: dane authentication failed\n"))
	want := "@site belikebill verified TLSA proven\n@site belikebill refused its certificate does not match its proven TLSA record\n"
	if out.String() != want {
		t.Errorf("got %q", out.String())
	}
}
