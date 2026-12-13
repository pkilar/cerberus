package api

import (
	"log/slog"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/pkilar/cerberus/ssh-cert-api/internal/auth"
)

const (
	defaultRateLimitRPS   = 5.0
	defaultRateLimitBurst = 10
)

// minIdleBeforeEvict floors how long an entry must sit unused before it can be
// evicted, so tiny burst/rps ratios do not make the sweep churn.
const minIdleBeforeEvict = time.Minute

// limiterEntry is one principal's token bucket plus the last time it was
// consulted (granted or denied), which is what idle eviction keys on.
type limiterEntry struct {
	lim      *rate.Limiter
	lastUsed time.Time
}

// principalLimiter enforces per-principal token-bucket rate limits on /sign.
// Limiters are created lazily on first use. The principal string comes from
// the authenticated identity, so the keyspace is only as small as the set of
// identities the authenticators can produce; to keep memory proportional to
// the principals active recently rather than ever seen, an entry is dropped
// once it has sat idle for idleAfter.
//
// idleAfter is at least the time an empty bucket needs to refill completely
// (burst/rps). By then the entry's state is indistinguishable from a freshly
// created limiter, so eviction never changes what is allowed: it cannot hand
// out tokens the principal had not earned. With rps <= 0 a bucket never
// refills, so nothing is ever evicted.
//
// Sweeping is amortized inside allow (at most once per idleAfter, under mu)
// rather than done by a background goroutine, so there is nothing to start,
// stop or leak.
//
// A typed map guarded by a Mutex is intentional over sync.Map: the storage
// contract is visible at the type level, and the sweep needs a consistent
// view of the whole map.
type principalLimiter struct {
	rps       rate.Limit
	burst     int
	idleAfter time.Duration    // evict entries unused for at least this long
	now       func() time.Time // injectable clock; time.Now in production
	mu        sync.Mutex
	m         map[string]*limiterEntry
	nextSweep time.Time // earliest time the next sweep may run
}

func newPrincipalLimiter() *principalLimiter {
	rps := defaultRateLimitRPS
	if v := os.Getenv("RATE_LIMIT_RPS"); v != "" {
		if parsed, err := strconv.ParseFloat(v, 64); err == nil && parsed > 0 {
			rps = parsed
		}
	}
	burst := defaultRateLimitBurst
	if v := os.Getenv("RATE_LIMIT_BURST"); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil && parsed > 0 {
			burst = parsed
		}
	}
	return newPrincipalLimiterWith(rate.Limit(rps), burst, time.Now)
}

// newPrincipalLimiterWith builds a limiter with an explicit rate, burst and
// clock; newPrincipalLimiter is the env-configured production entry point.
func newPrincipalLimiterWith(rps rate.Limit, burst int, now func() time.Time) *principalLimiter {
	return &principalLimiter{
		rps:       rps,
		burst:     burst,
		idleAfter: idleEvictAfter(rps, burst),
		now:       now,
		m:         make(map[string]*limiterEntry),
		nextSweep: now().Add(idleEvictAfter(rps, burst)),
	}
}

// idleEvictAfter returns how long an entry must be idle before it is safe to
// drop: the time to refill an empty bucket (burst/rps), floored at
// minIdleBeforeEvict. A non-refilling bucket (rps <= 0), or one whose refill
// time overflows a Duration, is never evicted.
func idleEvictAfter(rps rate.Limit, burst int) time.Duration {
	if rps <= 0 {
		return math.MaxInt64
	}
	refill := float64(burst) / float64(rps) * float64(time.Second)
	if refill >= float64(math.MaxInt64) {
		return math.MaxInt64
	}
	return max(time.Duration(refill), minIdleBeforeEvict)
}

// allow reports whether one event is currently permitted for principal.
// The bucket key is the lower-cased principal, so spellings that differ only in
// case (a directory that ignores case would accept all of them for one user)
// share one bucket; the caller's own string is untouched. It is safe for
// concurrent use.
func (p *principalLimiter) allow(principal string) bool {
	principal = strings.ToLower(principal)
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	p.sweepLocked(now)
	e, ok := p.m[principal]
	if !ok {
		e = &limiterEntry{lim: rate.NewLimiter(p.rps, p.burst)}
		p.m[principal] = e
	}
	e.lastUsed = now
	return e.lim.AllowN(now, 1)
}

// sweepLocked drops entries that have been idle for at least idleAfter. It
// runs at most once per idleAfter; the caller holds p.mu.
func (p *principalLimiter) sweepLocked(now time.Time) {
	if now.Before(p.nextSweep) {
		return
	}
	for principal, e := range p.m {
		if now.Sub(e.lastUsed) >= p.idleAfter {
			delete(p.m, principal)
		}
	}
	p.nextSweep = now.Add(p.idleAfter)
}

// middleware wraps next and enforces per-principal rate limiting using the
// authenticated user stored in the request context by authMiddleware.
// Unauthenticated requests (e.g. /health) pass through unchanged.
func (p *principalLimiter) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, ok := r.Context().Value(userContextKey).(*auth.AuthenticatedUser)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		principal := user.Username + "@" + user.Realm
		if !p.allow(principal) {
			signRequestsTotal.WithLabelValues(outcomeRatelimited).Inc()
			slog.Warn("ratelimit.denied", "principal", principal)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"Rate limit exceeded"}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}
