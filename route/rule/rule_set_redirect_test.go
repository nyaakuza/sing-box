package rule

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestRuleSetRedirect(t *testing.T) {
	var plaintext atomic.Bool
	unsafe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plaintext.Store(true)
	}))
	defer unsafe.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/first":
			http.Redirect(w, r, "/second", http.StatusFound)
		case "/second":
			http.Redirect(w, r, unsafe.URL, http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/secure":
			http.Redirect(w, r, "/ok", http.StatusFound)
		}
	}))
	defer server.Close()
	client := server.Client()
	client.CheckRedirect = checkRuleSetRedirect
	for _, path := range []string{"/first", "/loop", "/secure"} {
		res, err := client.Get(server.URL + path)
		if res != nil {
			res.Body.Close()
		}
		if (err == nil) != (path == "/secure") {
			t.Fatalf("unexpected result for %s: %v", path, err)
		}
	}
	if plaintext.Load() {
		t.Fatal("request reached an insecure destination")
	}
}
