# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project status

Shipped and released — latest tag `v0.19.0`. 21 packages, released via
goreleaser (binaries, checksums, Homebrew tap).

plat is both a CLI and a **published Go library**. Two packages are public
API and cannot be changed without breaking consumers: the root package
`github.com/patramsey/plat` (client, options, errors, and aliases) and
`github.com/patramsey/plat/model` (the record types and their provenance).
Both have pinned api-surface goldens under `testdata/` — see the Public API
section below before exporting anything.

Working today: domain lookups, IP-address lookups, and ASN lookups — each merged from RDAP and WHOIS with per-field provenance, rendered human/plain/JSON/NDJSON.

`plat-plan.md` is the original design document. It remains useful for the *reasoning* behind the architecture, data model, and CLI surface, but it is **no longer authoritative on current state** — it predates the IP and ASN features and describes work as unstarted that has since shipped. Where the plan and the code disagree, the code wins. Prefer reading the code, `README.md`, and `CHANGELOG.md` for what exists now.

## What plat is

A Go CLI that looks up ownership of a **domain, IP address, or autonomous system** by querying WHOIS and RDAP concurrently, merges the results into one record with **per-field provenance** (which source supplied each value, and where sources conflict), and renders it via a styled terminal UI (Lip Gloss v2) or stable JSON.

For domains the two sources are registry and registrar; for IPs and ASNs they are the responsible RIR's RDAP and WHOIS. All three object types share the same merge engine, provenance model, and renderers.

## Commands

Standard Go tooling:
- Build: `go build ./...`
- Test: `go test ./...` (single package: `go test ./internal/merge/...`)
- Lint: `golangci-lint run`
- Release: `goreleaser` (binaries + checksums + Homebrew tap)
- Demo GIF: `vhs` (charmbracelet/vhs)

Live/integration tests are opt-in via build tag: `go test -tags=live ./...` — excluded from CI, hits real WHOIS/RDAP infra.

## Architecture

```
plat.go, alias.go,       # PUBLIC: the library. Client/Options/Result/errors,
  errors.go, encode.go,  #   plus type aliases re-exporting model's types so a
  doc.go                 #   caller rarely needs the second import.
model/                   # PUBLIC: unified Record/IPRecord/ASNRecord, Field[T]
                         #   provenance, field-key constants, FieldOrder,
                         #   Precedence/Rank, Classify. Promoted out of
                         #   internal/ in v0.8.0 so pkg.go.dev can document it.
cmd/plat/                # main.go, cobra root command, gendocs (man/completions)
internal/
  domain/                # input normalization: lowercase, IDN -> punycode, validation
  bootstrap/             # IANA RDAP bootstrap (dns.json) fetch + cache + go:embed fallback
  rdap/                  # RDAP client: registry query + registrar link-following
  whois/                 # WHOIS client: port-43 dialer + referral chasing
    parse/               # heuristic key/value parser + per-registry quirks
  collect/               # concurrent fan-out: registry/registrar RDAP + WHOIS -> SourceRecords
  source/                # pre-merge shapes collect produces and merge consumes
                         #   (SourceRecord & friends) + the two normalisation
                         #   helpers collect needs. Inputs to the merge, not
                         #   results of it -- which is why they stayed internal
                         #   when model/ went public.
  assess/                # judgements about a merged record: locked/at risk, minor
                         #   vs. serious conflicts, shared by every renderer
  merge/                 # merge engine: source records -> unified Record
  render/
    human/                # lipgloss-styled TTY output
    plain/                # no-frills text for pipes
    machine/              # JSON / NDJSON encoders
  clipboard/             # --copy: OS clipboard command, or OSC 52 via the terminal
  spinner/               # animated progress indicator for long-running lookups
testdata/                # golden files: recorded RDAP JSON + WHOIS blobs
                         #   plus api-surface.txt, the root package's pinned surface
```

Each RDAP/WHOIS client (`internal/rdap`, `internal/whois`) carries its own
small timeout/dialer/user-agent defaults rather than sharing a `netx`
package — their retry and connection-handling needs (HTTP client vs. raw
`net.Dialer`) diverged enough that a shared abstraction wasn't worth it.

### Lookup flow (`plat example.com`)

1. Normalize input (lowercase, strip scheme, IDN -> punycode via `golang.org/x/net/idna`; keep Unicode for display).
2. Resolve the TLD's RDAP base URL from the cached IANA bootstrap file.
3. Fan out concurrently (`errgroup`, per-source contexts, 5s default timeout):
   - Registry RDAP (`GET {bootstrap-url}/domain/{name}`)
   - Registry WHOIS (resolve TLD server via `whois.iana.org`)
   - Registrar RDAP and registrar WHOIS are **dependent second hops** (followed from the registry responses' `related` link / `Registrar WHOIS Server:` referral), not parallel branches.
4. Each source yields a `SourceRecord` (normalized fields + raw payload + latency + errors) — a source erroring is normal, not fatal. A WHOIS answer is classified before it counts: not found, refused, rate-limited, restricted (a reserved name), *unavailable* (no service for the name), or **unreadable** — parsed to nothing and matched no known wording, which is a failed source, never an empty success (#120).
5. The merge engine combines sources into one `Record` with provenance and a conflict list.
6. The renderer selected by flags/TTY detection emits output.

### Data model

Every field is a `Field[T]` carrying both its value and the list of sources that supplied it (`registry-rdap | registrar-rdap | registry-whois | registrar-whois`) — this per-field provenance is the core differentiator of the tool, not an afterthought. Dates normalize to UTC RFC 3339 (WHOIS needs a tolerant multi-format parser). Status codes normalize to EPP names across RDAP (RFC 8056) and WHOIS vocabularies. GDPR redaction is modeled explicitly (not treated as a literal contact name) — recognize RDAP remarks/RFC 9537 `redacted` extension signals.

Each source's `model.SourceResult` is OK, NotFound, failed (`Err`), or `Unavailable`: the server answered, but only to say it has no service for this name (a retired WHOIS, an unsupported TLD, a server that refuses every query). `model.Classify` leaves unavailable sources out, so a free `.shop` name is "not registered" on RDAP's 404 alone. Rate limits and restricted names stay failures: the first might have held the record, and the second is information about the name.

### Merge precedence

Most to least trusted, per field: **registrar RDAP → registry RDAP → registrar WHOIS → registry WHOIS** (RDAP is structured; registrar data is thick where registry data is thin, e.g. .com). Exceptions:
- A redacted value never beats a populated value regardless of source rank.
- Timestamp disagreements beyond ~24h clock-skew tolerance become a recorded `Conflict`, keeping the highest-precedence value. A date-only value (no time of day) gets 36h, since it names a local day in an unknown zone.
- Some facts live at the registry, so its answer wins over a registrar's despite the ranking: nameservers (the registrars' union only when no registry source lists any), DNSSEC (the registry publishes the DS record) and EPP status. A differing registrar copy is a conflict. Nameserver sets differing only in case, trailing dot, or Unicode vs punycode are the same set.
- `updated` is the most recent date any source gives; `expires` is the earliest on a conflict.
- Check a DNSSEC change against DNS (`dig +short DS name`), not against another source: `signedDelegation` read as unsigned went unnoticed for months because the sources agreed.
- Domain status unions across sources, except that an EPP status is state the registry holds: one that only a registrar lists, or a `client*` set that differs, is a `status` conflict and the registry's set wins (`statusConflict`). A registrar omitting `server*` locks or adding a label of its own is not a conflict.
- Values are compared after normalisation, not verbatim: in `comparisonKey`, the domain by its punycode fold, registrar URLs by host and path, phones by digits; nameservers by their punycode fold in `foldNS`. Each normaliser exists because a sweep found sources disagreeing only in formatting; the displayed value is never changed.
- Disagreements are never silently dropped — they surface in both human and JSON output. `model.Conflict.Minor` decides which get the quiet mark (`≠`, `[differs]`, `"minor": true`) instead of ⚠: fields a sweep of 30 well-known domains showed to differ routinely. A field where a difference could mean a hijack or an outage must stay ⚠.

### Protocol quirks to preserve

- **WHOIS server quirks** (Verisign domain-prefix handling, .jp `/e` suffix, DENIC `-T dn,ace`, ARIN's `n + ` for IP queries and `a + ` for ASNs) belong in the per-server tables in `internal/whois/quirks.go`, not scattered `if` statements. `registryFallback` names a TLD's WHOIS server when IANA lists none (`.uk`). `iana_servers.txt` is a snapshot of IANA's answers for TLDs with no RDAP, used only when whois.iana.org cannot be reached (`routeTLD`). IP and ASN lookups take the RIR from the bootstrap data (`RIRServerFor`) and skip IANA. That data routes by large blocks, so `rirChain` in `handover.go` asks the next RIR when an answer only describes a range another one runs, as RDAP does by redirect; it picks from plat's own table, never from the answer's `ReferralServer`, which ARIN's customers also set. A caller's own `WHOISIANAServer` turns both off. `latin1Hosts` lists the servers that answer in ISO 8859-1 (registro.br, RIPE); parsing uses the decoded text while `Raw` keeps the bytes. A registrar referral is not followed when it names the registry itself or is not a host. **Every server an answer names is a referral** (IANA `refer:`, `Registrar WHOIS Server:`, RDAP `port43`, the registrar RDAP link): `followReferral` in `internal/whois/guard.go` allows it only on port 43, and with plat's own dialer and HTTP client `internal/netguard` refuses one that resolves to a non-public address (GHSA-8q76-8r67-p8g8). Servers the caller configures, and plat's own tables, are not referrals. A new path that dials a server named in an answer must go through the same check.
- **WHOIS parsing**: generic `key: value` extraction with a synonym table, then per-registry template overrides for irregular formats (.de, .uk indentation, .jp brackets). Templates should be data-driven (embedded YAML) so adding registry coverage is a small PR, not a code change. Single-valued fields keep their **first** occurrence: contact objects that follow the domain reuse its keys. IP answers are first narrowed to the smallest listed network (`mostSpecificNetwork`): APNIC puts JPNIC's and KRNIC's records after its own, and RDAP gives theirs.
- **WHOIS markers** (`notFoundMarkers`, `unsupportedMarkers`, `rateLimitMarkers`, `restrictedMarkers` in `parse.go`) are raw-text substrings, so a marker that also appears in a *registered* answer makes a taken domain look free. Check every new one against registered answers **by queried name**, not by "some field parsed" — a registered answer that parses to nothing (`nic.bo`) is exactly the one that disproves a marker, and missing it shipped the v0.9.0 `.bo` regression (#116). Record that answer as a fixture; `TestParse_NoRegisteredFixtureTripsAMarker` then guards it.
- **RDAP client**: `Accept: application/rdap+json`, follow redirects, distinguish 404 (not found) from network errors, handle 429 + `Retry-After` with one polite retry (only if the wait fits the deadline). Prefer hand-rolling (~300 lines, RFC 9083 structs) over `github.com/openrdap/rdap` to avoid its cache/bootstrap opinions.
- **RDAP shapes seen in the wild**: the gTLD profile nests the abuse contact inside the registrar entity (ARIN: inside the registrant); RIPE gives maintainers the `registrant` role (prefer the entity whose vCard `kind` is `org`; an `individual` named only by its own handle is a maintainer, never the holder); AFRINIC puts the org handle in `name`. `rdap.nic.sn` answers 406: it serves WHOIS text in JSON, so it is `Unavailable`. Twelve servers (`rdap.nic.cat`, `.eus`, `.scot`, …) offer only RSA key exchange — the default client retries once with those suites after a TLS handshake failure and remembers the host; a caller's own `http.Client` never gets the fallback. A request that fails on an HTTP/2 connection is likewise retried once over HTTP/1.1, because `rdap.registro.br` breaks when one connection carries several requests.
- Reject single-label input, reject private/reserved TLDs (.internal, .local) with a friendly error, handle trailing dots and `xn--` input.

### Untrusted text

Every string in a source record is server text, and may carry terminal escapes. `source.CleanAll` strips control characters at the end of each `collect.Collect*`, so records and `Meta.Err` are clean for every renderer and library user; `Raw` stays exact. Text that reaches a terminal by another path (a `--diff` snapshot, a `--file` name) must go through `source.Clean` or `CleanText` too.

### Exit codes

`0` any source returned data · `1` domain-not-found on all sources · `2` usage error (including reserved IPs, ASNs and TLDs) · `3` total lookup failure (including unreadable answers and restricted names) · `4` `--diff` found changes.

Changing which inputs get which exit code is **Breaking**, even when it fixes a wrong answer: scripts key on these. It goes under Changed in CHANGELOG.md and forces a minor release.

## Rendering (Lip Gloss v2)

This is a render-and-exit tool for v1 — **not** an interactive Bubble Tea app (that's a stretch goal). Key v2-specific constraints from the plan:
- Print via Lip Gloss writer functions (`lipgloss.Println`/`Sprint`/`Fprint`), not raw `fmt` — they handle color downsampling and strip ANSI on non-TTY automatically, which is most of the pipe-safety requirement.
- Detect background explicitly once at startup via `lipgloss.HasDarkBackground(os.Stdin, os.Stdout)`. Do **not** use the v2 `compat` adaptive-color package — it's a v1-migration shim, not for new code.
- Respect `NO_COLOR` and non-TTY by routing to the `plain` renderer (aligned `key: value`, zero ANSI) rather than trying to strip ANSI after the fact.
- Import path is `charm.land/lipgloss/v2`.

## Machine output contract

`-o json` emits the unified `Record` (camelCase, `"schemaVersion": 1`, provenance per field, RFC 3339 timestamps) — treat this schema as a public API; breaking changes bump `schemaVersion`. Additive fields are omitted unless set (`"unavailable"` on a source, `"minor"` on a conflict); `input` and `summary` are what plat adds itself. `--raw` adds embedded raw source payloads. `-o ndjson` for multi-domain invocations. A name that can't be looked up in machine mode reports its error to stderr as JSON (`{error, code, domain, input}`; the codes are `machine.ErrorCode`, and `skills/plat/SKILL.md` and `docs/schema.md` list them, so change all three together); errors about the invocation itself (bad flags, an empty `--file`) name no domain and stay plain text. stdout stays schema-clean.

## Testing approach

- Golden files in `testdata/` — about 85 recorded WHOIS answers and 9 RDAP responses — covering thin .com, thick .org, ccTLD dialects, all five RIRs, IDNs, not-found / refused / rate-limited / restricted answers for many registries, and registered answers that parse to nothing. Parser/merge tests run fully offline against these. New recordings are named `*-recorded.txt`.
- Fixtures are **recordings**, not illustrations. Trim legal preamble;
  never reshape a key, invent a field, or write a fixture to match what
  the parser currently does. A fabricated fixture does not merely fail
  to catch a bug — it asserts the bug is correct. `eurid-eu-example.txt`
  claimed a `Status:` line EURid does not emit, and `templates_test.go`
  asserted two nameservers from it while real `.eu` returned zero. The
  same happened with `.uk` (#85), `.nl` (#96), and a registrar RDAP fake
  whose top-level abuse entity hid that plat never read nested ones
  (#133). Keep CRLF where the registry sent it. Where no real answer
  exists for a scenario, use an inline input labelled synthetic in the
  test, not a fixture file.
- `httptest` for mocking RDAP; a small local TCP listener for WHOIS to test referral chasing, timeouts, and per-server quirks. A fake answer cannot refer to a listener at `127.0.0.1:NNNN`, because plat refuses a referral by port or to loopback. Refer to a name instead and dial through `internal/testnet`: `Net` maps names to listeners, and `Registry` hands out a name per listener so a helper can return names in place of addresses. A registrar RDAP link to an `httptest` server needs the test to pass its own `HTTPClient`.
- Merge engine gets table-driven tests over precedence, redaction override, and conflict detection.
- Renderer snapshot tests run with color forced off.
- Goldens for IP/ASN cover all five RIRs (ARIN, RIPE, APNIC, LACNIC, AFRINIC), whose WHOIS vocabularies genuinely differ. **Every serious bug in the IP and ASN features surfaced only past ARIN** — verify live against multiple RIRs, not just the first one that works.
- **Live sweeps find what review misses.** Most bugs in v0.9.0–v0.11.0 came from sweeping real registries: for each TLD, `nic.<tld>` plus a name that cannot exist, through `plat --file … -o ndjson --raw`. Bulk stdout stays in input order and stderr errors carry their name, so results align by dropping the errored names. Watch for free names that come back as records. Replay recorded answers through the real parser (a throwaway `zz_*_test.go`, deleted after) to measure a change before shipping it.
- CI enforces a 90% whole-project coverage floor (`go tool cover`, actual ~96%). Codecov's `project` status does not post on this repo, so that floor is the real gate — see the comments in `.github/workflows/ci.yml` and `codecov.yml`, which explain why the two numbers there are not interchangeable.
- **Required checks.** The `protect main` ruleset requires `lint`, `test`, `govulncheck` and the six `build (os, arch)` jobs, matched by job name, with no bypass. Renaming, removing or adding one of those jobs means updating the ruleset in the same change, or every PR waits on a check that never reports. `codecov/patch` is deliberately not required: it doesn't post on PRs that touch no Go code. A green code PR has 10 checks and a docs-only PR 9.
- `govulncheck` runs on every PR, weekly, and in the release workflow against an unstripped build before goreleaser publishes (see `vulncheck.yml` and `release.yml`). Don't scan goreleaser's stripped binaries: without a symbol table, govulncheck reports every vulnerable symbol in a linked module, whether or not plat uses it.

## Demo GIF maintenance

`README.md`'s demo GIF is recorded from `docs/demo.tape` via `vhs docs/demo.tape` (requires `vhs`, plus its `ffmpeg`/`ttyd` runtime deps). Regenerate it whenever a change touches what the commands in that script print — flags, output formatting, or the sample domains' field values — so the GIF never goes stale relative to the tool it's demonstrating.

The tape covers a domain, an IP, and an ASN (all Google, deliberately, so it reads as one operator seen three ways), then a multi-name lookup piped into `jq` and a `--diff` against a snapshot taken seconds earlier.

**Two traps when re-recording.** First, check `which -a plat`: a Homebrew-installed plat shadows a freshly built one on a default macOS `$PATH`, and the v0.4.0 Homebrew build rendered human output with no colour at all, so recording against it publishes a monochrome GIF of a bug. Build to a temp dir and put it first: `go build -o /tmp/platdemo/plat ./cmd/plat && PATH=/tmp/platdemo:$PATH vhs docs/demo.tape`. Second, vhs's `Type` cannot contain a double quote, escaped or not — a `jq` filter written with string literals will not parse, which is why the tape's filter uses bare object keys.

## Public API

Two packages are public and permanent. Un-exporting or renaming anything in
either breaks consumers.

- **`github.com/patramsey/plat`** — `Client`, `Options`, `Result`, the error
  sentinels, and type aliases re-exporting `model`'s types.
- **`github.com/patramsey/plat/model`** — the record types and everything
  needed to walk them.

Each has a golden listing every exported identifier: `testdata/api-surface.txt`
and `model/testdata/api-surface.txt`. `TestPublicAPISurface` is table-driven
over both and **fails on an addition as loudly as on a removal**, so growth is
deliberate: update the matching golden in the same commit and the diff shows a
reviewer exactly what was committed to. Each golden tracks its own surface;
they are not coupled.

Three hazards, each learned the hard way:

- **The aliases make `model`'s shapes part of `plat`'s API.** An alias is the
  same type, not a copy, so renaming or removing an exported field on
  `model.Record` is a breaking change for every consumer — and
  `TestPublicAPISurface` cannot see it, because it parses only each package's
  own declarations. `alias.go`'s comment block says this at the point of the
  declarations; read it before touching those types.
- **The scanner only guards what it can parse.** It handled pointer and plain
  identifier receivers but not `Field[T]`, which parses as `*ast.IndexExpr` —
  so `model.Field[T].Present` was silently unpinned and adding an exported
  method on a generic type passed CI. Fixed in v0.8.0; the lesson is that a
  green golden proves only that the scanner saw no change.
- **`internal/source` exists to keep the merge's inputs out of the API.**
  `SourceRecord` and friends have the shape they do because of how the merge
  is staged today; publishing them would freeze that. If something needs to
  move between `model/` and `internal/source`, the question is whether a
  consumer receives it or feeds it.

## Non-goals

**IP and ASN lookups were once listed here and have since shipped** (v0.2.0 and v0.3.0) — don't re-add them.

Still out of scope: availability monitoring, watch mode, historical WHOIS archiving, acting as a WHOIS/RDAP server. Design internals to not preclude these, but don't build them.

Deferred rather than rejected: interactive Bubble Tea mode (#35), the only
one of these still open.

Shipped since this section was last written, so don't re-add them as ideas:
`--diff` between runs (#33, v0.4.0), bulk mode (#34), extracting `internal/`
as a public library (#36, v0.4.0), and #50's consolidation of the three
object-type implementations — the parser vocabulary half landed; the fetch
trio, `presentSorted`×3, `status`×3, and the two adapters were deliberately
left alone, since none had ever caused a bug.

The `.pl` nameserver gap once noted here is closed: `.pl` recovered only
the first of its nameservers, which made every `.pl` lookup report a
conflict against registry RDAP. The fix is scoped to `.pl` through its
`templates.yaml` entry (`continuationLines`), leaving the generic `kv`
tokenizer that `.com`, `.org`, `.nl` and `.fr` share untouched. Prefer
that pattern -- a per-template option over a change to a shared
tokenizer -- for the next registry quirk too.
