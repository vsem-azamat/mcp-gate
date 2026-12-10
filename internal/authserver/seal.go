package authserver

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"strings"
	"time"
)

// sealer encrypts and authenticates what the server hands to the browser and expects back: the
// consent form's request and the state sent to the provider. Its key lives only in memory, so a
// restart ends sign-ins in progress.
type sealer struct{ aead cipher.AEAD }

func newSealer() *sealer {
	key := make([]byte, 32)
	_, _ = rand.Read(key) // crypto/rand.Read never fails
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	return &sealer{aead: aead}
}

// seal encrypts v for purpose; open accepts it only for the same purpose.
func (sl *sealer) seal(purpose string, v any) string {
	plain, err := json.Marshal(v)
	if err != nil {
		panic("authserver: cannot seal " + purpose + ": " + err.Error()) // v is one of the server's own structs
	}
	nonce := make([]byte, sl.aead.NonceSize())
	_, _ = rand.Read(nonce)
	return base64.RawURLEncoding.EncodeToString(sl.aead.Seal(nonce, nonce, plain, []byte(purpose)))
}

func (sl *sealer) open(purpose, sealed string, v any) error {
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(raw) < sl.aead.NonceSize() {
		return errors.New("malformed")
	}
	n := sl.aead.NonceSize()
	plain, err := sl.aead.Open(nil, raw[:n], raw[n:], []byte(purpose))
	if err != nil {
		return errors.New("not sealed by this server")
	}
	return json.Unmarshal(plain, v)
}

// Purposes of sealed values.
const (
	sealConsent = "consent"
	sealSignin  = "signin"
	sealClient  = "client"
	sealBinding = "binding"
)

// maxSealedBytes bounds a sealed value read from a request.
const maxSealedBytes = 8 << 10

// bindingCookie is the name of the cookie that ties a sign-in to its browser; with https the
// __Host- prefix keeps other hosts and plain http from setting it.
func (s *Server) bindingCookie() (name string, secure bool) {
	if strings.HasPrefix(s.issuer(), "https://") {
		return "__Host-mcp-gate-signin", true
	}
	return "mcp-gate-signin", false
}

// browserBinding returns the browser's binding value, setting a new cookie when it has none.
func (s *Server) browserBinding(w http.ResponseWriter, r *http.Request) string {
	name, secure := s.bindingCookie()
	var mine string
	if c, err := r.Cookie(name); err == nil && len(c.Value) <= 256 && s.seal.open(sealBinding, c.Value, &mine) == nil {
		return c.Value // one this server issued: a planted value is not taken over
	}
	v := s.seal.seal(sealBinding, randomToken())
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure is set whenever remote.url is https; a loopback http URL cannot carry it
		Name: name, Value: v, Path: "/", MaxAge: int(bindingTTL / time.Second),
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode,
	})
	return v
}

// boundTo reports whether the request carries the cookie of binding.
func (s *Server) boundTo(r *http.Request, binding string) bool {
	name, _ := s.bindingCookie()
	c, err := r.Cookie(name)
	return err == nil && binding != "" && subtle.ConstantTimeCompare([]byte(c.Value), []byte(binding)) == 1
}

// consentPage asks the person to confirm a sign-in. Everything a client chose is shown as text.
var consentPage = template.Must(template.New("consent").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in to {{.Host}}</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem;color:#222}
dt{color:#666;font-size:.875rem}dd{margin:0 0 .75rem;font-weight:600;word-break:break-all}
.warn{background:#fff4e5;border-left:4px solid #f0a020;padding:.5rem .75rem}
button{font:inherit;padding:.6rem 1.2rem;border-radius:.4rem;border:0;background:#1f6feb;color:#fff;cursor:pointer}</style>
</head><body>
<h1>Connect to {{.Bundle}}</h1>
<p>An application asks to use <strong>{{.Bundle}}</strong> on {{.Host}} in your name.</p>
<dl>
<dt>Application, as it names itself (not verified)</dt><dd>{{if .Name}}{{.Name}}{{else}}(no name){{end}}</dd>
<dt>Access is sent to</dt><dd>{{.RedirectURI}}</dd>
</dl>
<p class="warn">Continue only if you started connecting this application yourself just now. If someone sent you this link, close this page.</p>
<form method="post" action="{{.Action}}">
<input type="hidden" name="request" value="{{.Request}}">
<button type="submit">Continue and sign in</button>
</form>
</body></html>
`))

type consentData struct {
	Host, Bundle, Name, RedirectURI, Action, Request string
}

// writeConsent serves the consent page; it cannot be framed or run scripts.
func writeConsent(w http.ResponseWriter, d consentData) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("Referrer-Policy", "no-referrer")
	_ = consentPage.Execute(w, d)
}
