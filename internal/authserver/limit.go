package authserver

import (
	"mime"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Rate limits per client address: an IPv4 address, or the /64 of an IPv6 address.
type limit struct {
	name  string
	every time.Duration
	burst int
}

var (
	limitRegister  = limit{"register", 6 * time.Minute, 10} // ten at once, then ten an hour
	limitAuthorize = limit{"authorize", 2 * time.Second, 30}
	limitToken     = limit{"token", time.Second, 30}
)

// maxLimited bounds the addresses the limiter tracks; past it, the idle ones are forgotten
// and, if none is idle, every address shares one bucket per limit.
const maxLimited = 10000

type limiter struct {
	now     func() time.Time
	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	l    *rate.Limiter
	seen time.Time
}

func newLimiter(now func() time.Time) *limiter {
	return &limiter{now: now, buckets: map[string]*bucket{}}
}

func (lm *limiter) allow(addr string, l limit) bool {
	now := lm.now()
	lm.mu.Lock()
	defer lm.mu.Unlock()
	key := l.name + " " + addrKey(addr)
	b := lm.buckets[key]
	if b == nil {
		if len(lm.buckets) >= maxLimited {
			for k, ob := range lm.buckets {
				if now.Sub(ob.seen) > time.Hour {
					delete(lm.buckets, k)
				}
			}
			if len(lm.buckets) >= maxLimited {
				key = l.name + " *"
				b = lm.buckets[key]
			}
		}
		if b == nil {
			b = &bucket{l: rate.NewLimiter(rate.Every(l.every), l.burst)}
			lm.buckets[key] = b
		}
	}
	b.seen = now
	return b.l.AllowN(now, 1)
}

// addrKey is the address a limit counts: the host of host:port, an IPv6 address by its /64.
func addrKey(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		addr = h
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return addr
	}
	ip = ip.Unmap()
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		return p.String()
	}
	return ip.String()
}

// allow applies a rate limit to a request.
func (s *Server) allow(r *http.Request, l limit) bool {
	if s.limits.allow(s.clientIP(r), l) {
		return true
	}
	s.warn("request refused: rate limit", "limit", l.name, "remote", s.clientIP(r))
	return false
}

// warn logs a warning caused by an unauthenticated request, at most about one a second, so that
// requests cannot flood the log.
func (s *Server) warn(msg string, args ...any) {
	if s.logLimit.Allow() {
		s.logger.Warn(msg, args...)
	}
}

// isForm reports whether a Content-Type is a urlencoded form.
func isForm(ct string) bool {
	mt, _, _ := mime.ParseMediaType(ct)
	return mt == "application/x-www-form-urlencoded"
}

// readForm reads a urlencoded form body within maxFormBytes and formReadTimeout, refusing
// repeated parameters.
func readForm(w http.ResponseWriter, r *http.Request) bool {
	if ct := r.Header.Get("Content-Type"); !isForm(ct) {
		return false
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(formReadTimeout))
	defer func() { _ = rc.SetReadDeadline(time.Time{}) }()
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		return false
	}
	for _, v := range r.PostForm {
		if len(v) > 1 {
			return false
		}
	}
	return true
}
