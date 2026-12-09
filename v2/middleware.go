package zerojwt

import (
	"context"
	"net/http"
	"time"
)

type claimsContextKey struct{}

// MiddlewareOptions configures token extraction and error handling for
// ProtectFuncWithOptions and MiddlewareWithOptions.
type MiddlewareOptions struct {
	// CustomHeader is an optional alternative header containing the raw JWT token
	// (e.g. "X-Auth-Token") checked when the Authorization Bearer header is absent.
	CustomHeader string

	// CookieName is an optional cookie name to extract the raw JWT token from
	// when the Authorization Bearer header (and CustomHeader, if set) is absent.
	CookieName string

	// WWWAuthenticate is an optional WWW-Authenticate response header value
	// (e.g. `Bearer realm="api"`) sent on 401 Unauthorized when OnError is nil.
	WWWAuthenticate string

	// OnError is an optional callback invoked when token extraction or verification fails.
	// Callers can use errors.Is(err, ErrTokenExpired) etc. to emit custom JSON or RFC 6750 responses.
	// When nil, a plain 401 Unauthorized response is written.
	OnError func(w http.ResponseWriter, r *http.Request, err error)
}

func (v *Verifier) verifyHTTPRequest(r *http.Request, now int64, customHeader, cookieName string, claims *Claims) error {
	if auth := r.Header.Get("Authorization"); len(auth) > len(bearerPrefix) {
		return v.VerifyBearerString(auth, now, claims)
	}
	if customHeader != "" {
		if tok := r.Header.Get(customHeader); tok != "" {
			return v.VerifyString(tok, now, claims)
		}
	}
	if cookieName != "" {
		if cookie, err := r.Cookie(cookieName); err == nil && len(cookie.Value) > 0 {
			return v.VerifyString(cookie.Value, now, claims)
		}
	}
	return ErrMissingBearer
}

func writeMiddlewareError(w http.ResponseWriter, r *http.Request, err error, wwwAuth string, onError func(http.ResponseWriter, *http.Request, error)) {
	if onError != nil {
		onError(w, r, err)
		return
	}
	if wwwAuth != "" {
		w.Header().Set("WWW-Authenticate", wwwAuth)
	}
	http.Error(w, "Unauthorized", http.StatusUnauthorized)
}

// ProtectFunc wraps a handler that receives stack-allocated *Claims directly,
// achieving 0 B/op and 0 allocs/op per authenticated HTTP request.
func (v *Verifier) ProtectFunc(next func(w http.ResponseWriter, r *http.Request, claims *Claims)) http.HandlerFunc {
	return v.ProtectFuncWithOptions(MiddlewareOptions{}, next)
}

// ProtectFuncWithOptions wraps a handler that receives stack-allocated *Claims directly
// with configurable token extraction (Bearer, custom header, cookie) and error handling,
// achieving 0 B/op and 0 allocs/op on authenticated requests.
func (v *Verifier) ProtectFuncWithOptions(opts MiddlewareOptions, next func(w http.ResponseWriter, r *http.Request, claims *Claims)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var claims Claims
		if err := v.verifyHTTPRequest(r, time.Now().Unix(), opts.CustomHeader, opts.CookieName, &claims); err != nil {
			writeMiddlewareError(w, r, err, opts.WWWAuthenticate, opts.OnError)
			return
		}
		next(w, r, &claims)
	}
}

// Middleware provides a standard net/http compatible middleware that validates
// the Authorization: Bearer <token> header and attaches *Claims to the request's context.Context.
func (v *Verifier) Middleware(next http.Handler) http.Handler {
	return v.MiddlewareWithOptions(MiddlewareOptions{}, next)
}

// MiddlewareWithOptions provides a standard net/http compatible middleware with configurable
// token extraction (Bearer, custom header, cookie) and error handling.
func (v *Verifier) MiddlewareWithOptions(opts MiddlewareOptions, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var claims Claims
		if err := v.verifyHTTPRequest(r, time.Now().Unix(), opts.CustomHeader, opts.CookieName, &claims); err != nil {
			writeMiddlewareError(w, r, err, opts.WWWAuthenticate, opts.OnError)
			return
		}
		ctx := context.WithValue(r.Context(), claimsContextKey{}, &claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// ClaimsFromContext retrieves the verified *Claims from a request context populated by Verifier.Middleware.
func ClaimsFromContext(ctx context.Context) (*Claims, bool) {
	c, ok := ctx.Value(claimsContextKey{}).(*Claims)
	return c, ok
}

// FromContext retrieves the verified *Claims from a request context, returning nil if not present.
func FromContext(ctx context.Context) *Claims {
	c, _ := ctx.Value(claimsContextKey{}).(*Claims)
	return c
}

// ForwardAuthOptions configures the ForwardAuth HTTP handler for reverse proxies
// such as Nginx (ngx_http_auth_request_module) and Traefik ForwardAuth.
type ForwardAuthOptions struct {
	// CookieName is the optional cookie name to extract the JWT token from if the
	// Authorization header is missing (e.g. "access_token" or "jwt").
	CookieName string

	// CustomHeader is an optional alternative header containing the token directly (e.g. "X-Auth-Token").
	CustomHeader string

	// UserHeader specifies the response header name for the username/subject on 200 OK.
	// Defaults to "X-Auth-User" if empty. Set to "-" to suppress.
	UserHeader string

	// SubHeader specifies the response header name for the "sub" claim on 200 OK.
	// Defaults to "X-Auth-Sub" if empty. Set to "-" to suppress.
	SubHeader string

	// PopulateHeaders is an optional callback to populate additional response headers
	// from custom claims or standard claims before returning 200 OK.
	PopulateHeaders func(w http.ResponseWriter, r *http.Request, claims *Claims)

	// OnError is an optional callback invoked when token extraction, verification,
	// or header control-byte validation fails. When nil, a 401 Unauthorized response
	// with `WWW-Authenticate: Bearer error="unauthorized"` is written.
	OnError func(w http.ResponseWriter, r *http.Request, err error)
}

// ForwardAuthHandler returns an http.HandlerFunc designed for edge reverse proxies
// like Nginx (ngx_http_auth_request_module) and Traefik ForwardAuth.
//
// On successful verification, it responds with HTTP 200 OK and sets downstream
// authentication headers (such as X-Auth-User and X-Auth-Sub) for upstream injection.
// If verification fails or the token is missing/expired, it responds with HTTP 401 Unauthorized.
func (v *Verifier) ForwardAuthHandler(opts ...ForwardAuthOptions) http.HandlerFunc {
	var opt ForwardAuthOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	userHdr := opt.UserHeader
	if userHdr == "" {
		userHdr = "X-Auth-User"
	}
	subHdr := opt.SubHeader
	if subHdr == "" {
		subHdr = "X-Auth-Sub"
	}

	return func(w http.ResponseWriter, r *http.Request) {
		var claims Claims
		if err := v.verifyHTTPRequest(r, time.Now().Unix(), opt.CustomHeader, opt.CookieName, &claims); err != nil {
			writeMiddlewareError(w, r, err, `Bearer error="unauthorized"`, opt.OnError)
			return
		}

		if (claims.HasUsername && hasHTTPHeaderControlByte(claims.Username())) ||
			(claims.HasSub && hasHTTPHeaderControlByte(claims.Subject())) {
			writeMiddlewareError(w, r, ErrInvalidPayload, `Bearer error="unauthorized"`, opt.OnError)
			return
		}

		if userHdr != "-" {
			if claims.HasUsername {
				w.Header().Set(userHdr, string(claims.Username()))
			} else if claims.HasSub {
				w.Header().Set(userHdr, string(claims.Subject()))
			}
		}
		if subHdr != "-" && claims.HasSub {
			w.Header().Set(subHdr, string(claims.Subject()))
		}

		if opt.PopulateHeaders != nil {
			opt.PopulateHeaders(w, r, &claims)
		}

		w.WriteHeader(http.StatusOK)
	}
}

func hasHTTPHeaderControlByte(b []byte) bool {
	for i := 0; i < len(b); i++ {
		if b[i] < 0x20 || b[i] == 0x7f {
			return true
		}
	}
	return false
}
