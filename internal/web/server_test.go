package web

import (
	"io"
	"log/slog"
	"testing"
)

func TestNewServerParsesTemplates(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := NewServer(nil, Config{Version: "test", ShowVersion: true}, logger)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	if len(srv.templates) != 5 {
		t.Fatalf("expected 5 page templates, got %d", len(srv.templates))
	}
}
