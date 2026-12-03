package domain

import (
	"net"
	"testing"
)

func TestNormalizeAndValidate(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"Cloudflare.COM", "cloudflare.com", false},
		{"https://www.Example.org/path?x=1", "", true}, // reserved example.org
		{"https://api.GitHub.com:443/repos", "api.github.com", false},
		{"sub.domain.co.uk.", "sub.domain.co.uk", false},
		{"127.0.0.1", "", true},
		{"::1", "", true},
		{"localhost", "", true},
		{"foo.local", "", true},
		{"foo.internal", "", true},
		{"foo.onion", "", true},
		{"-bad.com", "", true},
		{"", "", true},
	}
	for _, tc := range tests {
		got, err := NormalizeAndValidate(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("NormalizeAndValidate(%q) = %q, want error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("NormalizeAndValidate(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizeAndValidate(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestApexDomain(t *testing.T) {
	cases := map[string]string{
		"www.github.com":     "github.com",
		"api.v2.github.com":  "github.com",
		"github.com":         "github.com",
		"www.bbc.co.uk":      "bbc.co.uk",
		"news.bbc.co.uk":     "bbc.co.uk",
		"www.gov.au":         "www.gov.au",
		"service.gov.uk":     "service.gov.uk",
		"sub.service.gov.uk": "service.gov.uk",
	}
	for in, want := range cases {
		if got := ApexDomain(in); got != want {
			t.Errorf("ApexDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsPublicIP(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{"1.1.1.1", true},
		{"8.8.8.8", true},
		{"2606:4700:4700::1111", true},
		{"127.0.0.1", false},
		{"10.0.0.1", false},
		{"172.16.0.1", false},
		{"192.168.1.1", false},
		{"100.64.0.1", false},
		{"169.254.169.254", false},
		{"::1", false},
		{"fe80::1", false},
	}
	for _, tc := range tests {
		if got := IsPublicIP(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("IsPublicIP(%q) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}
