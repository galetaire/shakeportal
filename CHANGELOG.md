# Changelog

## [0.3.3] - 2026-12-11

### Added

- Handshake sites load as soon as the portal opens: block headers saved
  under 12 hours ago are used until the first sync finishes.
- When a site's own nameservers can't be reached, its records are asked of
  the network's DNS servers (at home, Dit) and still checked with DNSSEC
  from the on-chain record.

### Fixed

- A Handshake site whose nameserver missed one question (a packet lost on
  Wi-Fi or mobile data) failed to load: the question is now asked again,
  then over TCP.
- A name could resolve with its on-chain record from days before, served by
  a proof service that had fallen behind, and fail against nameservers it
  no longer uses. Proof services' copies over two days old are refused, the
  newest one wins, and the peers are asked again.
- The connection kept to a Handshake peer, once dropped quietly by the
  phone or the router, made the next name wait on it and fail. A quiet
  connection is now replaced within the lookup's time, and an idle one
  before it's used.
- One Handshake peer that never answers held every name up for seconds.
  Several peers are asked at once now, and the first proof that checks out
  is used.
- Syncing took 13 to 24 seconds, waiting on peers that don't answer when
  they have no new blocks. It takes about 2.
- A name whose nameserver's address couldn't be looked up was reported as
  having no nameservers.

## [0.3.2] - 2026-11-28

### Added

- Plain http:// Handshake sites now show in the site list, marked as not
  encrypted (DANE only applies to HTTPS), or as failed with the reason.

### Changed

- The main button says Open portal / Close portal, and the status Portal
  open / Portal closed.
- A round logo at the top of the screen, and a new subtitle.

## [0.3.1] - 2026-11-21

### Changed

- New app icon.
- Published under the MIT license.

## [0.3.0] - 2026-11-21

First public release, as ShakePortal.

### Added

- Handshake sites in Chrome on Wi-Fi and mobile data, through a local proxy
  that the app's VPN sets for the whole phone. The VPN routes no traffic.
- DANE checking with no trusted resolver: each top-level name's on-chain
  record comes as a proof from Handshake peers (two public proof services as
  a fallback), checked against block headers the phone syncs and verifies
  itself; the site's own DNS answers are checked with DNSSEC from it.
- Stateless DANE: sites whose certificate carries its own proofs are
  verified from the certificate alone.
- A local CA, created on the phone, that can only sign Handshake names
  (never .com or any other ICANN name).
- The screen shows how each Handshake site was checked, the CA's
  fingerprint and whether it is installed.
