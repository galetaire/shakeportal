package hns

import "errors"

// How a Handshake site was checked, passed to Config.Report for each
// decision about a site (the app shows them in its site list)
const (
	SiteVerifiedSANE      = "verified-sane"      // proofs from its own certificate
	SiteVerified          = "verified"           // DNSSEC from the on-chain DS
	SiteVerifiedUnchecked = "verified-unchecked" // same, root not checked yet
	SiteNotDANE           = "not-dane"           // no TLSA record: not re-signed
	SiteUnsigned          = "unsigned"           // TLSA without DNSSEC: not used
	SiteRefused           = "refused"            // DNSSEC or certificate check failed
	SiteFailed            = "failed"             // not found or unreachable
)

// A DNSSEC check that failed (as opposed to a network problem)
type bogusError struct{ err error }

func (e *bogusError) Error() string { return e.err.Error() }
func (e *bogusError) Unwrap() error { return e.err }

func asBogus(err error) error {
	if err == nil || isBogus(err) {
		return err
	}
	return &bogusError{err}
}

func isBogus(err error) bool {
	var b *bogusError
	return errors.As(err, &b)
}

// IsBogus: did err come from a DNSSEC or proof check that failed, rather
// than from the network?
func IsBogus(err error) bool { return isBogus(err) }
