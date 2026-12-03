package toplist

import (
	"strings"
	"testing"
)

func TestParseCSV(t *testing.T) {
	input := `domain
1,google.com
2,cloudflare.com
3,CLOUDFLARE.COM
4,localhost
5,github.com
`
	entries, err := ParseCSV(strings.NewReader(input), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("expected 3 valid unique entries, got %d: %+v", len(entries), entries)
	}
	if entries[0].Host != "google.com" || entries[0].Rank != 1 {
		t.Errorf("unexpected entry 0: %+v", entries[0])
	}
	if entries[2].Host != "github.com" || entries[2].Rank != 5 {
		t.Errorf("unexpected entry 2: %+v", entries[2])
	}
}
