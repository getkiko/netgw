package gateway

import (
	"sync"
	"time"
)

// limiter lets a message through once per interval for each key, so that
// a guest that retries (or scans) does not fill the log. It holds at most
// max keys; when full, the ones whose interval is over are forgotten, and a
// key that still finds no room is dropped: a guest that tries more than
// max destinations in one interval has the rest left out of the log.
type limiter struct {
	mu    sync.Mutex
	every time.Duration
	max   int
	last  map[string]time.Time
	now   func() time.Time
}

func newLimiter(every time.Duration, max int) *limiter {
	return &limiter{every: every, max: max, last: map[string]time.Time{}, now: time.Now}
}

// allow reports whether the message key may be said now.
func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if t, ok := l.last[key]; ok && now.Sub(t) < l.every {
		return false
	}
	if _, ok := l.last[key]; !ok && len(l.last) >= l.max {
		for k, t := range l.last {
			if now.Sub(t) >= l.every {
				delete(l.last, k)
			}
		}
		if len(l.last) >= l.max {
			return false
		}
	}
	l.last[key] = now
	return true
}
