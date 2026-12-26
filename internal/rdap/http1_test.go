package rdap

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// brokenHTTP2Server answers over HTTP/1.1 and aborts every HTTP/2 request,
// as rdap.registro.br does when a connection carries several at once. If
// alwaysAbort is set it aborts HTTP/1.1 requests too. midBody aborts after
// part of the answer has been sent.
func brokenHTTP2Server(t *testing.T, midBody, alwaysAbort bool) (srv *httptest.Server, http1, http2 *atomic.Int32) {
	t.Helper()
	http1, http2 = new(atomic.Int32), new(atomic.Int32)
	srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := http1
		if r.ProtoMajor == 2 {
			n = http2
		}
		n.Add(1)
		w.Header().Set("Content-Type", "application/rdap+json")
		if r.ProtoMajor == 2 || alwaysAbort {
			if midBody {
				_, _ = w.Write([]byte(`{"objectClassName":`))
				_ = http.NewResponseController(w).Flush()
			}
			panic(http.ErrAbortHandler)
		}
		_, _ = w.Write([]byte(`{"objectClassName":"domain","ldhName":"nic.br"}`))
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, http1, http2
}

func useAsDefault(t *testing.T, c *http.Client) {
	t.Helper()
	orig := defaultHTTP
	defaultHTTP = c
	t.Cleanup(func() { defaultHTTP = orig })
}

func TestClient_RetriesOverHTTP1WhenHTTP2Fails(t *testing.T) {
	for name, midBody := range map[string]bool{"before the answer": false, "part way through it": true} {
		t.Run(name, func(t *testing.T) {
			srv, http1, http2 := brokenHTTP2Server(t, midBody, false)
			useAsDefault(t, srv.Client())
			res, err := (&Client{}).Domain(context.Background(), srv.URL, "nic.br")
			if err != nil {
				t.Fatalf("Domain: %v; want the HTTP/1.1 retry to succeed", err)
			}
			if res.Domain.LDHName != "nic.br" || http1.Load() != 1 || http2.Load() != 1 {
				t.Errorf("name %q after %d HTTP/2 and %d HTTP/1.1 requests, want nic.br after one of each", res.Domain.LDHName, http2.Load(), http1.Load())
			}
		})
	}
}

func TestClient_HTTP1RetryIsLimited(t *testing.T) {
	t.Run("a caller's client is not retried", func(t *testing.T) {
		srv, http1, http2 := brokenHTTP2Server(t, false, false)
		if _, err := (&Client{HTTP: srv.Client()}).Domain(context.Background(), srv.URL, "nic.br"); err == nil {
			t.Error("want an error: the caller's client chose HTTP/2")
		}
		if http1.Load() != 0 || http2.Load() != 1 {
			t.Errorf("%d HTTP/2 and %d HTTP/1.1 requests, want 1 and 0", http2.Load(), http1.Load())
		}
	})
	t.Run("only one retry", func(t *testing.T) {
		srv, http1, http2 := brokenHTTP2Server(t, true, true)
		useAsDefault(t, srv.Client())
		if _, err := (&Client{}).Domain(context.Background(), srv.URL, "nic.br"); err == nil {
			t.Error("want an error when HTTP/1.1 fails too")
		}
		if http1.Load() != 1 || http2.Load() != 1 {
			t.Errorf("%d HTTP/2 and %d HTTP/1.1 requests, want one of each", http2.Load(), http1.Load())
		}
	})
	t.Run("a failure over HTTP/1.1 is not retried", func(t *testing.T) {
		srv, http1, _ := brokenHTTP2Server(t, true, true)
		useAsDefault(t, http1Client(srv.Client()))
		if _, err := (&Client{}).Domain(context.Background(), srv.URL, "nic.br"); err == nil {
			t.Error("want an error")
		}
		if http1.Load() != 1 {
			t.Errorf("%d HTTP/1.1 requests, want 1", http1.Load())
		}
	})
}
