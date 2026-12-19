package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"mime"
	"net"
	"net/http"
	"strings"
)

// MinTokenLen is the shortest bearer token the server accepts.
const MinTokenLen = 32

// ErrShortToken is a bearer token shorter than MinTokenLen.
var ErrShortToken = errors.New("api: the token is shorter than 32 characters")

// Loopback reports whether a listen address (host:port) accepts only
// connections from this machine. An empty host listens on every interface.
func Loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	return loopbackHost(host)
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// apiCSP is the content security policy of the API's answers: JSON, never
// rendered.
const apiCSP = "default-src 'none'; frame-ancestors 'none'"

// webCSP is that of the front end: its own scripts, styles and API, no
// inline code, no frames, no forms.
const webCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; " +
	"font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// guard wraps the API with the checks every request goes through:
// security headers, then the bearer token when the server has one, or,
// without a token, a loopback Host (so that a web page cannot reach the
// local server under a name of its own, DNS rebinding), and for writes a
// JSON body from the same origin (crossOrigin, so that a page of another
// site cannot write to it).
//
// The front end's files (static) carry no data: they are served without
// the token, so that a browser can load the page that then asks for it,
// but still to loopback host names only when the server has no token,
// and only to GET and HEAD.
func (s *Server) guard(next http.Handler, static bool) http.Handler {
	var want [32]byte
	if s.Token != "" {
		want = sha256.Sum256([]byte(s.Token))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if static {
			h.Set("Content-Security-Policy", webCSP)
		} else {
			h.Set("Content-Security-Policy", apiCSP)
		}
		switch {
		case s.Token == "":
			if host := hostOnly(r.Host); !loopbackHost(host) {
				writeError(w, http.StatusMisdirectedRequest, "the server answers only to a loopback host name")
				return
			}
		case !static:
			got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			// Compare digests: equal length, constant time.
			sum := sha256.Sum256([]byte(got))
			if !ok || subtle.ConstantTimeCompare(sum[:], want[:]) != 1 {
				h.Set("WWW-Authenticate", `Bearer realm="wbft-analyzer"`)
				writeError(w, http.StatusUnauthorized, "a bearer token is required")
				return
			}
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if static {
				h.Set("Allow", "GET, HEAD")
				writeError(w, http.StatusMethodNotAllowed, "the front end's files are read only")
				return
			}
			if crossOrigin.Check(r) != nil {
				writeError(w, http.StatusForbidden, "cross-origin writes are refused")
				return
			}
			if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
				writeError(w, http.StatusUnsupportedMediaType, "the body must be application/json")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, s.maxBody())
		}
		next.ServeHTTP(w, r)
	})
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return strings.Trim(hostport, "[]")
}

// crossOrigin refuses the writes a browser sends from another origin
// (CSRF). Without a token the server's credential is the loopback address
// a local browser can reach, so a page of any site could otherwise write;
// with a token the browser does not add it by itself, and the check is a
// second line. A browser's Sec-Fetch-Site must say same-origin (or none,
// a request the user made); without it, the host of the Origin must be
// the request's Host. A request with neither header is not a browser's
// (a command-line client) and passes: it carries the token, or comes from
// this machine, itself.
var crossOrigin = http.NewCrossOriginProtection()
