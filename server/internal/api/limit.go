// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net"
	"net/http"
	"sync"
	"time"
)

// Rate limits for the POST routes: a burst, then one request per refill interval.
const (
	ipBurst   = 30
	ipRefill  = 2 * time.Second
	keyBurst  = 5
	keyRefill = time.Minute
	maxKeys   = 100_000
)

// limiter is a token bucket per key.
// shortcut: in-process, so it holds for the single prod replica only; move it to Postgres or Redis if replicas > 1.
type limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	now     func() time.Time
}

type bucket struct {
	tokens float64
	at     time.Time
}

func newLimiter() *limiter { return &limiter{buckets: map[string]*bucket{}, now: time.Now} }

func (l *limiter) allow(key string, burst int, refill time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.buckets) >= maxKeys {
		// Drop full buckets; they would refill to the burst anyway.
		for k, b := range l.buckets {
			if now.Sub(b.at) > time.Duration(burst)*refill {
				delete(l.buckets, k)
			}
		}
		if len(l.buckets) >= maxKeys {
			return false
		}
	}
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: float64(burst), at: now}
		l.buckets[key] = b
	}
	b.tokens = min(float64(burst), b.tokens+now.Sub(b.at).Seconds()/refill.Seconds())
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (s *server) clientIP(r *http.Request) string {
	if s.opts.TrustCFConnectingIP {
		if ip := net.ParseIP(r.Header.Get("CF-Connecting-IP")); ip != nil {
			return ip.String()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
