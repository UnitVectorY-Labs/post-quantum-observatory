package toplist

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/db"
	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/domain"
)

const (
	DefaultTrancoURL     = "https://tranco-list.eu/top-1m.csv.zip"
	DefaultCloudflareURL = "https://api.cloudflare.com/client/v4/radar/datasets/ranking_top_10000"
)

// FetchTranco downloads the Tranco top-1m ZIP archive and returns up to limit valid domains.
func FetchTranco(ctx context.Context, client *http.Client, url string, limit int) ([]db.ToplistEntry, error) {
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	if url == "" {
		url = DefaultTrancoURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download tranco list: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("tranco returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		// Fallback in case endpoint returned plain CSV
		return ParseCSV(bytes.NewReader(data), limit)
	}
	for _, f := range zr.File {
		if strings.HasSuffix(strings.ToLower(f.Name), ".csv") {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			defer rc.Close()
			return ParseCSV(rc, limit)
		}
	}
	return nil, fmt.Errorf("no CSV file found in tranco zip")
}

// FetchCloudflare downloads Cloudflare Radar top 10,000 domains.
func FetchCloudflare(ctx context.Context, client *http.Client, url, token string, limit int) ([]db.ToplistEntry, error) {
	if token == "" {
		return nil, fmt.Errorf("CLOUDFLARE_API_TOKEN is required for cloudflare source")
	}
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	if url == "" {
		url = DefaultCloudflareURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download cloudflare toplist: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cloudflare returned HTTP %d", resp.StatusCode)
	}
	return ParseCSV(resp.Body, limit)
}

// ReadFile loads domains from a local text/CSV file (either "domain" or "rank,domain" per line).
func ReadFile(path string, limit int) ([]db.ToplistEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseCSV(f, limit)
}

// ParseCSV parses either "rank,domain" or "domain" lines up to limit unique valid entries.
func ParseCSV(r io.Reader, limit int) ([]db.ToplistEntry, error) {
	if limit <= 0 {
		limit = 10000
	}
	sc := bufio.NewScanner(r)
	seen := make(map[string]bool, limit)
	entries := make([]db.ToplistEntry, 0, limit)
	seq := 0

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.EqualFold(line, "domain") {
			continue
		}

		var rawHost string
		var rank int
		if parts := strings.SplitN(line, ",", 2); len(parts) == 2 {
			if n, err := strconv.Atoi(strings.TrimSpace(parts[0])); err == nil && n > 0 {
				rank = n
				rawHost = strings.TrimSpace(parts[1])
			} else {
				rawHost = strings.TrimSpace(parts[0])
			}
		} else {
			rawHost = line
		}

		host, err := domain.NormalizeAndValidate(rawHost)
		if err != nil || seen[host] {
			continue
		}
		seen[host] = true
		seq++
		if rank == 0 {
			rank = seq
		}
		entries = append(entries, db.ToplistEntry{Host: host, Rank: rank})
		if len(entries) >= limit {
			break
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}
