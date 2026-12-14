package web

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/db"
)

func TestStatsCacheTTLAndExpiry(t *testing.T) {
	var calls atomic.Int32
	current := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	c := newStatsCache(2*time.Minute, func(ctx context.Context) (*db.DashboardStats, error) {
		n := int(calls.Add(1))
		return &db.DashboardStats{QueuePending: n}, nil
	})
	c.now = func() time.Time { return current }

	s1, err := c.Get(context.Background())
	if err != nil || s1.QueuePending != 1 {
		t.Fatalf("first Get = (%+v, %v), want QueuePending=1", s1, err)
	}

	current = current.Add(1 * time.Minute)
	s2, err := c.Get(context.Background())
	if err != nil || s2.QueuePending != 1 {
		t.Fatalf("cached Get = (%+v, %v), want QueuePending=1", s2, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 fetch call, got %d", calls.Load())
	}

	current = current.Add(2 * time.Minute)
	s3, err := c.Get(context.Background())
	if err != nil || s3.QueuePending != 2 {
		t.Fatalf("refreshed Get = (%+v, %v), want QueuePending=2", s3, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 fetch calls, got %d", calls.Load())
	}
}

func TestStatsCacheCoalescesConcurrentRequests(t *testing.T) {
	var calls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})

	c := newStatsCache(2*time.Minute, func(ctx context.Context) (*db.DashboardStats, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		return &db.DashboardStats{QueuePending: 42}, nil
	})

	const workers = 5
	var wg sync.WaitGroup
	wg.Add(workers)
	results := make([]int, workers)
	errs := make([]error, workers)

	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			s, err := c.Get(context.Background())
			errs[idx] = err
			if s != nil {
				results[idx] = s.QueuePending
			}
		}(i)
	}

	<-started
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()

	if calls.Load() != 1 {
		t.Fatalf("expected 1 coalesced fetch call, got %d", calls.Load())
	}
	for i := 0; i < workers; i++ {
		if errs[i] != nil || results[i] != 42 {
			t.Errorf("worker %d got (%d, %v), want (42, nil)", i, results[i], errs[i])
		}
	}
}

func TestStatsCacheDisabledWhenZeroTTL(t *testing.T) {
	var calls atomic.Int32
	c := newStatsCache(0, func(ctx context.Context) (*db.DashboardStats, error) {
		n := int(calls.Add(1))
		return &db.DashboardStats{QueuePending: n}, nil
	})

	s1, err := c.Get(context.Background())
	if err != nil || s1.QueuePending != 1 {
		t.Fatalf("first Get = (%+v, %v), want 1", s1, err)
	}
	s2, err := c.Get(context.Background())
	if err != nil || s2.QueuePending != 2 {
		t.Fatalf("second Get = (%+v, %v), want 2", s2, err)
	}
}

func TestStatsCacheDoesNotCacheErrors(t *testing.T) {
	var calls atomic.Int32
	c := newStatsCache(2*time.Minute, func(ctx context.Context) (*db.DashboardStats, error) {
		if calls.Add(1) == 1 {
			return nil, errors.New("db error")
		}
		return &db.DashboardStats{QueuePending: 7}, nil
	})

	if _, err := c.Get(context.Background()); err == nil {
		t.Fatal("expected error on first Get")
	}
	s, err := c.Get(context.Background())
	if err != nil || s.QueuePending != 7 {
		t.Fatalf("second Get = (%+v, %v), want QueuePending=7", s, err)
	}
}
