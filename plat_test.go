package plat

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patramsey/plat/internal/testnet"
	"github.com/patramsey/plat/internal/whois"
	"github.com/patramsey/plat/model"
)

// selfReferringWHOIS starts fake WHOIS servers in the shape of a real
// example.com lookup: the IANA host refers the query to a registry host,
// and the registry names the IANA host again as the registrar WHOIS
// server (example.com's registry really does name whois.iana.org). So
// one host, IANA's, is queried twice -- the only shape that can tell
// paced from un-paced apart, since a limiter never delays the first
// query to a given server. It returns the IANA host's name: its answers
// refer by name, since plat refuses a referral by port or to loopback,
// and the caller passes fakeWHOIS.Dial to reach them.
//
// The registry and IANA are separate listeners because a registry that
// names itself as the registrar server is not followed at all.
// fakeWHOIS maps the names selfReferringWHOIS hands out onto its
// listeners; see internal/testnet.
var fakeWHOIS testnet.Registry

func selfReferringWHOIS(t *testing.T) string {
	t.Helper()
	listen := func() net.Listener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		return ln
	}
	serve := func(ln net.Listener, reply func() string) {
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer func() { _ = conn.Close() }()
					buf := make([]byte, 4096)
					_, _ = conn.Read(buf)
					_, _ = conn.Write([]byte(reply()))
				}()
			}
		}()
	}
	iana, registry := listen(), listen()
	ianaName, registryName := fakeWHOIS.Add(iana.Addr().String()), fakeWHOIS.Add(registry.Addr().String())

	var mu sync.Mutex
	var ianaQueries int
	serve(iana, func() string {
		mu.Lock()
		defer mu.Unlock()
		ianaQueries++
		if ianaQueries == 1 { // IANA hop: the TLD's registry is the other host
			return "refer: " + registryName + "\n"
		}
		// registrar hop, back on the IANA host: terminal
		return "Domain Name: EXAMPLE.COM\nRegistrar: Example Registrar, Inc.\n"
	})
	serve(registry, func() string {
		return "Domain Name: EXAMPLE.COM\nRegistrar: Example Registrar, Inc.\n" +
			"Registrar WHOIS Server: " + ianaName + "\n"
	})
	return ianaName
}

func TestNew_DefaultsAreApplied(t *testing.T) {
	c, err := New(context.Background(), Options{
		DisableCache: true,
		Resolver:     NewResolver(ResolverConfig{Domains: map[string]string{}}),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if c.opts.Timeout != defaultTimeout {
		t.Errorf("Timeout = %v, want %v", c.opts.Timeout, defaultTimeout)
	}
	if c.limiter == nil {
		t.Error("limiter is nil; bulk consumers would get no WHOIS pacing")
	}
	if c.ianaCache == nil {
		t.Error("ianaCache is nil")
	}
	if c.resolver == nil {
		t.Error("resolver is nil")
	}
}

// TestNewRejectsUnknownSource is the regression test for the defect
// verified on shipped v0.7.0: a typo'd SourceID was accepted silently,
// then Lookup consulted zero sources and reported a generic "lookup
// failed" -- indistinguishable from an infrastructure problem.
func TestNewRejectsUnknownSource(t *testing.T) {
	_, err := New(context.Background(), Options{
		DisableCache: true,
		Sources:      []SourceID{"registry-rdapp"},
		Resolver:     NewResolver(ResolverConfig{Domains: map[string]string{}}),
	})
	if err == nil {
		t.Fatal("New accepted an unknown SourceID; it silently consults zero sources and reports a generic lookup failure")
	}
	// The message must name the offending value -- the whole problem is
	// that this was previously undiagnosable.
	if !strings.Contains(err.Error(), "registry-rdapp") {
		t.Errorf("error %q does not name the offending value", err)
	}
}

// TestNewAcceptsEveryValidSource guards against over-correcting: every
// source model.Precedence lists, plus nil (meaning "all"), must still be
// accepted.
func TestNewAcceptsEveryValidSource(t *testing.T) {
	for _, s := range model.Precedence {
		t.Run(string(s), func(t *testing.T) {
			if _, err := New(context.Background(), Options{
				DisableCache: true,
				Sources:      []SourceID{s},
				Resolver:     NewResolver(ResolverConfig{Domains: map[string]string{}}),
			}); err != nil {
				t.Errorf("New rejected the valid source %q: %v", s, err)
			}
		})
	}
	if _, err := New(context.Background(), Options{
		DisableCache: true,
		Resolver:     NewResolver(ResolverConfig{Domains: map[string]string{}}),
	}); err != nil {
		t.Errorf("New rejected nil Sources (meaning: all): %v", err)
	}
}

// selfReferringWHOISTwoHops is selfReferringWHOIS's shorter sibling: it
// answers only the IANA hop and the registry hop from one host, with no
// further registrar referral, so a chain against it hits that host
// exactly twice. That is the minimum shape that can observe pacing at
// all (a limiter never delays the first query), which keeps this test's
// added wait to one interval instead of selfReferringWHOIS's two.
func selfReferringWHOISTwoHops(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	name := fakeWHOIS.Add(ln.Addr().String())

	var mu sync.Mutex
	var hop int
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				buf := make([]byte, 4096)
				n, _ := conn.Read(buf)
				_ = strings.TrimRight(string(buf[:n]), "\r\n")
				mu.Lock()
				hop++
				n = hop
				mu.Unlock()
				var reply string
				if n == 1 { // IANA hop: the TLD's registry server is this host
					reply = "refer: " + name + "\n"
				} else { // registry hop: terminal, no registrar referral
					reply = "Domain Name: EXAMPLE.COM\nRegistrar: Example Registrar, Inc.\n"
				}
				_, _ = conn.Write([]byte(reply))
			}()
		}
	}()
	return name
}

// TestNew_DefaultWHOISIntervalPacesQueries proves a default-constructed
// Client (WHOISInterval left zero) actually paces WHOIS queries at
// whois.DefaultWHOISInterval, by observing elapsed time rather than
// reading an internal field -- the same technique
// TestLookup_PacingDelaysRepeatQueriesToOneServer uses for an explicit
// interval. Asserting a stored copy of the interval, as a prior version
// of this test did, cannot catch New passing a different value to
// whois.NewHostLimiter than the one it records; this can.
func TestNew_DefaultWHOISIntervalPacesQueries(t *testing.T) {
	addr := selfReferringWHOISTwoHops(t)

	c, err := New(context.Background(), Options{
		DisableCache:    true,
		Timeout:         5 * time.Second,
		Resolver:        NewResolver(ResolverConfig{Domains: map[string]string{}}), // no RDAP: WHOIS-only
		WHOISIANAServer: addr,
		Dial:            fakeWHOIS.Dial,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	start := time.Now()
	res, err := c.Lookup(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	elapsed := time.Since(start)

	if res.Domain.Registrar.Name.Value == "" {
		t.Fatal("chain produced no registrar; the test never reached the paced hop")
	}
	// Two queries to one host: the first is free, the second waits a
	// full interval -- the package default since WHOISInterval was left
	// zero.
	if elapsed < whois.DefaultWHOISInterval {
		t.Errorf("elapsed = %v, want >= %v -- the default WHOIS interval was not applied", elapsed, whois.DefaultWHOISInterval)
	}
}

// TestKindString locks Kind.String's output to the values documented as
// -o json's objectType, which internal/render/machine hardcodes
// independently ("domain"/"ip"/"asn") rather than calling this method --
// nothing else in the repo enforces that the two stay in sync.
func TestKindString(t *testing.T) {
	cases := []struct {
		k    Kind
		want string
	}{
		{KindDomain, "domain"},
		{KindIP, "ip"},
		{KindASN, "asn"},
	}
	for _, tc := range cases {
		if got := tc.k.String(); got != tc.want {
			t.Errorf("Kind(%d).String() = %q, want %q", tc.k, got, tc.want)
		}
	}
}

func TestLookup_DomainReturnsDomainKind(t *testing.T) {
	fixture, err := os.ReadFile("testdata/rdap/com-example.json")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = w.Write(fixture)
	}))
	defer srv.Close()

	c, err := New(context.Background(), Options{
		DisableCache:    true,
		NoFollow:        true,
		Timeout:         2 * time.Second,
		Sources:         []SourceID{SourceRegistryRDAP},
		Resolver:        NewResolver(ResolverConfig{Domains: map[string]string{"com": srv.URL}}),
		WHOISIANAServer: "127.0.0.1:1",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	res, err := c.Lookup(context.Background(), "EXAMPLE.COM")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if res.Kind != KindDomain {
		t.Fatalf("Kind = %v, want KindDomain", res.Kind)
	}
	if res.Domain == nil {
		t.Fatal("Domain is nil for KindDomain")
	}
	if res.IP != nil || res.ASN != nil {
		t.Error("more than one record pointer is non-nil")
	}
	if res.Input != "EXAMPLE.COM" {
		t.Errorf("Input = %q, want the original input unmodified", res.Input)
	}
	if res.Domain.Domain.Value == "" {
		t.Error("merged record carries no domain name")
	}
}

func TestLookup_InvalidInputIsErrInvalidInput(t *testing.T) {
	c, err := New(context.Background(), Options{DisableCache: true, Resolver: NewResolver(ResolverConfig{Domains: map[string]string{}})})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := c.Lookup(context.Background(), "localhost"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("err = %v, want ErrInvalidInput", err)
	}
}

func TestLookup_AllSourcesFailIsErrLookupFailed(t *testing.T) {
	c, err := New(context.Background(), Options{
		DisableCache:    true,
		NoFollow:        true,
		Timeout:         200 * time.Millisecond,
		Resolver:        NewResolver(ResolverConfig{Domains: map[string]string{"com": "http://127.0.0.1:1/dead"}}),
		WHOISIANAServer: "127.0.0.1:1",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := c.Lookup(context.Background(), "example.com"); !errors.Is(err, ErrLookupFailed) {
		t.Fatalf("err = %v, want ErrLookupFailed", err)
	}
}

func TestLookup_PartialSuccessIsNotAnError(t *testing.T) {
	fixture, err := os.ReadFile("testdata/rdap/com-example.json")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = w.Write(fixture)
	}))
	defer srv.Close()

	// RDAP answers; WHOIS is pointed at a dead port and will fail.
	c, err := New(context.Background(), Options{
		DisableCache:    true,
		NoFollow:        true,
		Timeout:         500 * time.Millisecond,
		Resolver:        NewResolver(ResolverConfig{Domains: map[string]string{"com": srv.URL}}),
		WHOISIANAServer: "127.0.0.1:1",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	res, err := c.Lookup(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("a failing source must not fail the lookup: %v", err)
	}
	var sawFailure bool
	for _, s := range res.Domain.Sources {
		if !s.OK && !s.NotFound {
			sawFailure = true
		}
	}
	if !sawFailure {
		t.Fatal("test did not exercise a failing source; it proves nothing")
	}
}

// TestLookup_PacingDelaysRepeatQueriesToOneServer is the load-bearing half
// of the pacing pair: a default client must space repeat queries to the
// same WHOIS host by the interval. Deleting the limiter (or storing a nil
// one) makes this test fail on elapsed time -- verified by running it
// against a client built with DisableWHOISPacing, which finishes in
// milliseconds.
func TestLookup_PacingDelaysRepeatQueriesToOneServer(t *testing.T) {
	const interval = 300 * time.Millisecond
	addr := selfReferringWHOIS(t)

	c, err := New(context.Background(), Options{
		DisableCache:    true,
		Timeout:         5 * time.Second,
		WHOISInterval:   interval,
		Resolver:        NewResolver(ResolverConfig{Domains: map[string]string{}}), // no RDAP: WHOIS-only
		WHOISIANAServer: addr,
		Dial:            fakeWHOIS.Dial,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	start := time.Now()
	res, err := c.Lookup(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	elapsed := time.Since(start)

	if res.Domain.Registrar.Name.Value == "" {
		t.Fatal("chain produced no registrar; the test never reached the paced hops")
	}
	// Two queries to the IANA host: the first is free, the second waits a
	// full interval.
	if want := interval; elapsed < want {
		t.Errorf("elapsed = %v, want >= %v -- repeat queries to one WHOIS server were not paced", elapsed, want)
	}
}

// TestLookup_DisableWHOISPacingSkipsTheWait covers the option the plat CLI
// sets for a single-name run. Two things must hold, and the first is the
// one a type error cannot catch: a client with no limiter must not panic.
// Storing a nil *whois.HostLimiter rather than a nil whois.Limiter would
// hand collect a non-nil interface wrapping a nil pointer, sail past its
// nil check, and panic inside Acquire -- so this test drives a full
// referral chain, which is where Acquire is actually called.
func TestLookup_DisableWHOISPacingSkipsTheWait(t *testing.T) {
	const interval = 300 * time.Millisecond
	addr := selfReferringWHOIS(t)

	c, err := New(context.Background(), Options{
		DisableCache:       true,
		DisableWHOISPacing: true,
		Timeout:            5 * time.Second,
		WHOISInterval:      interval,
		Resolver:           NewResolver(ResolverConfig{Domains: map[string]string{}}),
		WHOISIANAServer:    addr,
		Dial:               fakeWHOIS.Dial,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if c.limiter != nil {
		t.Fatal("limiter is non-nil with DisableWHOISPacing set -- a nil *HostLimiter stored in the interface would panic in Acquire")
	}

	start := time.Now()
	res, err := c.Lookup(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	elapsed := time.Since(start)

	if res.Domain.Registrar.Name.Value == "" {
		t.Fatal("chain produced no registrar; the test never reached the hops that would have been paced")
	}
	if elapsed >= interval {
		t.Errorf("elapsed = %v, want < %v -- pacing was not actually disabled", elapsed, interval)
	}
}

// countingTransport records how many round trips it served, so a test can
// prove the caller's HTTPClient was the one actually used rather than
// merely that a lookup succeeded. Mirrors internal/collect/collect_test.go's
// helper of the same name/purpose, one layer up at the plat.Client boundary.
type countingTransport struct {
	n int
}

func (t *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	t.n++
	return http.DefaultTransport.RoundTrip(r)
}

// TestLookup_UsesSuppliedHTTPClient proves Options.HTTPClient reaches the
// RDAP request Lookup makes, by asserting the supplied transport actually
// served a round trip -- not merely that the lookup succeeded, which
// would also be true of collect.Collect building its own client. Deleting
// the `HTTPClient: c.opts.HTTPClient,` forwarding line in Lookup's domain
// branch makes this fail with tr.n == 0; see the mutation evidence in the
// task's fix report.
func TestLookup_UsesSuppliedHTTPClient(t *testing.T) {
	fixture, err := os.ReadFile("testdata/rdap/com-example.json")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = w.Write(fixture)
	}))
	defer srv.Close()

	tr := &countingTransport{}
	c, err := New(context.Background(), Options{
		DisableCache:    true,
		NoFollow:        true,
		Timeout:         2 * time.Second,
		Sources:         []SourceID{SourceRegistryRDAP},
		Resolver:        NewResolver(ResolverConfig{Domains: map[string]string{"com": srv.URL}}),
		WHOISIANAServer: "127.0.0.1:1",
		HTTPClient:      &http.Client{Transport: tr},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if _, err := c.Lookup(context.Background(), "example.com"); err != nil {
		t.Fatalf("Lookup: %v", err)
	}

	if tr.n == 0 {
		t.Fatal("supplied HTTPClient was never used; Lookup built its own")
	}
}

// failingTransport counts requests and fails them all, so a test can prove
// a client was consulted without any request leaving the machine.
type failingTransport struct{ n atomic.Int32 }

func (t *failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	t.n.Add(1)
	return nil, errors.New("failingTransport: no network in tests")
}

func TestNew_HTTPClientReachesBootstrapFetch(t *testing.T) {
	tr := &failingTransport{}
	// No Resolver: New must actually run bootstrap.Load, which fetches
	// four registries. The transport fails every request immediately, so
	// Load falls through to the embedded snapshot without touching the
	// network -- but it must have gone through OUR client to do so.
	_, err := New(context.Background(), Options{
		DisableCache: true,
		Timeout:      2 * time.Second,
		HTTPClient:   &http.Client{Transport: tr},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if tr.n.Load() == 0 {
		t.Fatal("supplied HTTPClient was never used for the bootstrap fetch")
	}
}

// bootstrapJSONWith builds a minimal, valid IANA dns.json-shaped bootstrap
// document mapping tld to baseURL -- enough for bootstrap.parseResolver
// (unexported, so exercised only through Load) to accept it.
func bootstrapJSONWith(tld, baseURL string) string {
	return `{"services": [[["` + tld + `"], ["` + baseURL + `"]]]}`
}

// TestNew_CacheOptionsAreForwarded is deliberately built so it cannot
// pass by accident: it plants a real, fresh cache file in a temp
// directory naming a TLD ("faketld") that cannot appear in IANA's real
// bootstrap data (embedded or fetched), then checks whether that planted
// entry shows up in the resulting Resolver.
//
//   - With CacheDir pointed at that directory and DisableCache false,
//     bootstrap.Load must read the planted file (readFreshCache short-
//     circuits before any network attempt), so "faketld" resolves.
//   - With the same CacheDir but DisableCache true, Load must ignore that
//     directory entirely and fall through to the embedded snapshot
//     instead, so "faketld" does NOT resolve.
//
// A test that passed either way -- e.g. just checking New succeeds, or
// only ever exercising DisableCache true -- would not have caught the
// reviewer's mutation (deleting both CacheDir: and DisableCache: from
// New's bootstrap.Options literal); this one does, see the fix report's
// mutation evidence.
//
// Every New call here supplies an HTTPClient built on failingTransport
// (defined above), which fails every request in-process without ever
// dialing out. That covers any fetch attempt New/Load does make (for
// ipv4.json/ipv6.json/asn.json, which are never planted, or for
// bootstrap.json itself when DisableCache is true), because HTTPClient
// now reaches the bootstrap fetch (see TestNew_HTTPClientReachesBootstrapFetch
// above) -- a more direct offline seam than the canceled-context trick this
// test used before that was true. Resolver.Resolver is not exported to
// this package's tests any other offline way: New never takes a Resolver
// here, since that would bypass bootstrap.Load, the exact path under
// test.
func TestNew_CacheOptionsAreForwarded(t *testing.T) {
	dir := t.TempDir()
	planted := bootstrapJSONWith("faketld", "https://example.test/rdap/")
	if err := os.WriteFile(filepath.Join(dir, "bootstrap.json"), []byte(planted), 0o600); err != nil {
		t.Fatalf("planting cache file: %v", err)
	}

	t.Run("CacheDir is read when caching is enabled", func(t *testing.T) {
		c, err := New(context.Background(), Options{
			CacheDir:     dir,
			DisableCache: false,
			HTTPClient:   &http.Client{Transport: &failingTransport{}},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if _, ok := c.resolver.BaseURL("faketld"); !ok {
			t.Error(`BaseURL("faketld") not found -- the planted CacheDir file was not read`)
		}
	})

	t.Run("DisableCache overrides a populated CacheDir", func(t *testing.T) {
		c, err := New(context.Background(), Options{
			CacheDir:     dir,
			DisableCache: true,
			HTTPClient:   &http.Client{Transport: &failingTransport{}},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if _, ok := c.resolver.BaseURL("faketld"); ok {
			t.Error(`BaseURL("faketld") found -- DisableCache did not stop the planted CacheDir file from being read`)
		}
	})
}

func TestResolverConfig_CoversEveryCombination(t *testing.T) {
	v4 := netip.MustParsePrefix("192.0.2.0/24")
	addr := netip.MustParseAddr("192.0.2.7")

	tests := []struct {
		name                       string
		cfg                        ResolverConfig
		wantDomain, wantIP, wantAS bool
	}{
		{
			name:       "domains only",
			cfg:        ResolverConfig{Domains: map[string]string{"com": "https://d/"}},
			wantDomain: true,
		},
		{
			name:   "prefixes only",
			cfg:    ResolverConfig{Prefixes: map[netip.Prefix]string{v4: "https://i/"}},
			wantIP: true,
		},
		{
			name:   "asns only",
			cfg:    ResolverConfig{ASNs: map[[2]uint32]string{{100, 200}: "https://a/"}},
			wantAS: true,
		},
		{
			name: "all three at once",
			cfg: ResolverConfig{
				Domains:  map[string]string{"com": "https://d/"},
				Prefixes: map[netip.Prefix]string{v4: "https://i/"},
				ASNs:     map[[2]uint32]string{{100, 200}: "https://a/"},
			},
			wantDomain: true, wantIP: true, wantAS: true,
		},
		{name: "empty config covers nothing", cfg: ResolverConfig{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewResolver(tt.cfg)

			if _, ok := r.BaseURL("com"); ok != tt.wantDomain {
				t.Errorf("BaseURL coverage = %v, want %v", ok, tt.wantDomain)
			}
			if _, ok := r.IPBaseURL(addr); ok != tt.wantIP {
				t.Errorf("IPBaseURL coverage = %v, want %v", ok, tt.wantIP)
			}
			if _, ok := r.ASNBaseURL(150); ok != tt.wantAS {
				t.Errorf("ASNBaseURL coverage = %v, want %v", ok, tt.wantAS)
			}
		})
	}
}

// A cancelled context is not a lookup failure. A caller retrying on
// ErrLookupFailed must not retry a cancellation, so the context error is
// returned bare rather than wrapped.
func TestLookupReturnsContextErrorOnCancel(t *testing.T) {
	// Resolver is supplied explicitly (as every other test in this file
	// does) so New does not fall through to bootstrap.Load's live IANA
	// fetch -- DisableCache only skips the on-disk cache, not that fetch
	// attempt. Without it this test would reach the real network.
	c, err := New(context.Background(), Options{DisableCache: true, Resolver: NewResolver(ResolverConfig{Domains: map[string]string{}})})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, lookupErr := c.Lookup(ctx, "example.com")
	if !errors.Is(lookupErr, context.Canceled) {
		t.Errorf("err = %v, want it to match context.Canceled", lookupErr)
	}
	if errors.Is(lookupErr, ErrLookupFailed) {
		t.Errorf("err = %v, must NOT match ErrLookupFailed -- a retry loop keyed on it would retry a cancellation", lookupErr)
	}
}

func TestLookupReturnsContextErrorOnDeadline(t *testing.T) {
	// See TestLookupReturnsContextErrorOnCancel: Resolver is supplied so
	// New doesn't reach the live IANA bootstrap over the network.
	c, err := New(context.Background(), Options{DisableCache: true, Resolver: NewResolver(ResolverConfig{Domains: map[string]string{}})})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()

	_, lookupErr := c.Lookup(ctx, "example.com")
	if !errors.Is(lookupErr, context.DeadlineExceeded) {
		t.Errorf("err = %v, want it to match context.DeadlineExceeded", lookupErr)
	}
}
