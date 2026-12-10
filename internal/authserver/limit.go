package authserver

import (
	"container/list"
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
	limitToken     = limit{"token", 100 * time.Millisecond, 100} // generous: hosted clients share addresses
)

// maxLimited bounds the addresses each limit tracks; past it the least recently seen one is
// forgotten, so an attacker with many addresses can only reset buckets, never make others
// share one.
const maxLimited = 10000

type limiter struct {
	now    func() time.Time
	mu     sync.Mutex
	tables map[string]*lruTable // by limit name
}

type lruTable struct {
	order *list.List // of *bucket, most recent first
	byKey map[string]*list.Element
}

type bucket struct {
	key string
	l   *rate.Limiter
}

func newLimiter(now func() time.Time) *limiter {
	return &limiter{now: now, tables: map[string]*lruTable{}}
}

func (lm *limiter) allow(addr string, l limit) bool {
	now := lm.now()
	key := addrKey(addr)
	lm.mu.Lock()
	defer lm.mu.Unlock()
	t := lm.tables[l.name]
	if t == nil {
		t = &lruTable{order: list.New(), byKey: map[string]*list.Element{}}
		lm.tables[l.name] = t
	}
	e := t.byKey[key]
	if e == nil {
		if t.order.Len() >= maxLimited {
			old := t.order.Back()
			t.order.Remove(old)
			delete(t.byKey, old.Value.(*bucket).key) //nolint:forcetypeassert // the list holds only buckets
		}
		e = t.order.PushFront(&bucket{key: key, l: rate.NewLimiter(rate.Every(l.every), l.burst)})
		t.byKey[key] = e
	} else {
		t.order.MoveToFront(e)
	}
	return e.Value.(*bucket).l.AllowN(now, 1) //nolint:forcetypeassert // the list holds only buckets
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
