package web

import (
	"context"
	"sync"
	"time"

	"github.com/UnitVectorY-Labs/post-quantum-observatory/internal/db"
)

type statsCall struct {
	done  chan struct{}
	stats *db.DashboardStats
	err   error
}

// statsCache caches DashboardStats in memory for a configurable TTL and
// coalesces concurrent refreshes so only one database query runs at a time.
type statsCache struct {
	ttl   time.Duration
	fetch func(context.Context) (*db.DashboardStats, error)
	now   func() time.Time

	mu       sync.Mutex
	stats    *db.DashboardStats
	fetched  time.Time
	inflight *statsCall
}

func newStatsCache(ttl time.Duration, fetch func(context.Context) (*db.DashboardStats, error)) *statsCache {
	return &statsCache{
		ttl:   ttl,
		fetch: fetch,
		now:   time.Now,
	}
}

func (c *statsCache) Get(ctx context.Context) (*db.DashboardStats, error) {
	if c.ttl <= 0 {
		return c.fetch(ctx)
	}

	c.mu.Lock()
	if c.stats != nil && c.now().Sub(c.fetched) < c.ttl {
		stats := c.stats
		c.mu.Unlock()
		return stats, nil
	}
	if c.inflight != nil {
		call := c.inflight
		c.mu.Unlock()
		select {
		case <-call.done:
			return call.stats, call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	call := &statsCall{done: make(chan struct{})}
	c.inflight = call
	c.mu.Unlock()

	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	stats, err := c.fetch(fetchCtx)
	cancel()

	c.mu.Lock()
	if err == nil {
		c.stats = stats
		c.fetched = c.now()
	}
	c.inflight = nil
	c.mu.Unlock()

	call.stats = stats
	call.err = err
	close(call.done)

	return stats, err
}
