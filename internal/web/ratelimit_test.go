package web

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRateLimiter(t *testing.T) {
	rl := NewRateLimiter(2, time.Minute)
	if ok, _ := rl.Allow("1.2.3.4"); !ok {
		t.Fatal("1st request should be allowed")
	}
	if ok, _ := rl.Allow("1.2.3.4"); !ok {
		t.Fatal("2nd request should be allowed")
	}
	if ok, retry := rl.Allow("1.2.3.4"); ok || retry <= 0 {
		t.Fatalf("3rd request should be denied with retryAfter > 0, got ok=%v retry=%v", ok, retry)
	}
	if ok, _ := rl.Allow("5.6.7.8"); !ok {
		t.Fatal("different IP should be allowed")
	}
}

func TestTemplatesAndHealthz(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := NewServer(nil, Config{Version: "test", ShowVersion: true}, logger)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /healthz, got %d", rec.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/about", nil)
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 for /about, got %d", rec2.Code)
	}
}
