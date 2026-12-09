package zerojwt_test

import (
	"bytes"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	zerojwt "github.com/KaikeGM/zerojwt/v2"
)

type noopResponseWriter struct {
	hdr http.Header
}

func (n *noopResponseWriter) Header() http.Header         { return n.hdr }
func (n *noopResponseWriter) Write(b []byte) (int, error) { return len(b), nil }
func (n *noopResponseWriter) WriteHeader(int)             {}

func TestMiddlewareOptions(t *testing.T) {
	secret := bytes.Repeat([]byte("k"), 32)
	v, err := zerojwt.New(secret)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().Unix()
	tok, err := v.SignClaims(nil, zerojwt.StandardClaims{
		Subject:   "user-mw",
		Username:  "alice",
		ExpiresAt: now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. ProtectFuncWithOptions: Bearer, CustomHeader, CookieName
	handler := v.ProtectFuncWithOptions(zerojwt.MiddlewareOptions{
		CustomHeader:    "X-Auth-Token",
		CookieName:      "jwt_cookie",
		WWWAuthenticate: `Bearer realm="api"`,
	}, func(w http.ResponseWriter, r *http.Request, claims *zerojwt.Claims) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(claims.Subject())
	})

	// Bearer
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+string(tok))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "user-mw" {
		t.Fatalf("Bearer failed: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// CustomHeader
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Auth-Token", string(tok))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "user-mw" {
		t.Fatalf("CustomHeader failed: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// CookieName
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "jwt_cookie", Value: string(tok)})
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "user-mw" {
		t.Fatalf("Cookie failed: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// Missing auth -> 401 + WWW-Authenticate
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	if rec.Header().Get("WWW-Authenticate") != `Bearer realm="api"` {
		t.Fatalf("expected WWW-Authenticate header, got %q", rec.Header().Get("WWW-Authenticate"))
	}

	// 2. Custom OnError callback receiving exact sentinel error
	var gotErr error
	onErrHandler := v.MiddlewareWithOptions(zerojwt.MiddlewareOptions{
		OnError: func(w http.ResponseWriter, r *http.Request, err error) {
			gotErr = err
			w.WriteHeader(http.StatusForbidden)
		},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, ok := zerojwt.ClaimsFromContext(r.Context())
		if !ok || string(c.Subject()) != "user-mw" {
			t.Fatalf("unexpected claims from context: %v %v", c, ok)
		}
		w.WriteHeader(http.StatusOK)
	}))

	// Valid request through MiddlewareWithOptions
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+string(tok))
	rec = httptest.NewRecorder()
	onErrHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	// Expired token -> OnError receives ErrTokenExpired
	expTok, err := v.SignClaims(nil, zerojwt.StandardClaims{
		Subject:   "user-mw",
		ExpiresAt: now - 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+string(expTok))
	rec = httptest.NewRecorder()
	onErrHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !errors.Is(gotErr, zerojwt.ErrTokenExpired) {
		t.Fatalf("expected 403 + ErrTokenExpired, got code=%d err=%v", rec.Code, gotErr)
	}

	// 3. ForwardAuthOptions.OnError
	var fwdErr error
	fwdHandler := v.ForwardAuthHandler(zerojwt.ForwardAuthOptions{
		OnError: func(w http.ResponseWriter, r *http.Request, err error) {
			fwdErr = err
			w.WriteHeader(http.StatusUnauthorized)
		},
	})
	req = httptest.NewRequest(http.MethodGet, "/auth", nil)
	rec = httptest.NewRecorder()
	fwdHandler.ServeHTTP(rec, req)
	if !errors.Is(fwdErr, zerojwt.ErrMissingBearer) {
		t.Fatalf("expected ErrMissingBearer in ForwardAuth OnError, got %v", fwdErr)
	}
}

func TestIterErgonomicHelpers(t *testing.T) {
	secret := bytes.Repeat([]byte("i"), 32)
	v, err := zerojwt.New(secret)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().Unix()
	b := v.NewSigner(nil)
	tok, err := b.SetSubject("iter-user").
		SetClaimString("tenant", "acme").
		SetExpiresAt(now + 3600).
		Sign()
	if err != nil {
		t.Fatal(err)
	}
	tokStr := string(tok)

	// 1. IterNow
	seen := make(map[string]string)
	for prop, err := range v.IterNow(tok) {
		if err != nil {
			t.Fatalf("IterNow error: %v", err)
		}
		seen[string(prop.Key)] = string(prop.Val)
	}
	if seen["sub"] != "iter-user" || seen["tenant"] != "acme" {
		t.Fatalf("IterNow mismatch: %v", seen)
	}

	// 2. IterString
	seen = make(map[string]string)
	for prop, err := range v.IterString(tokStr, now) {
		if err != nil {
			t.Fatalf("IterString error: %v", err)
		}
		seen[string(prop.Key)] = string(prop.Val)
	}
	if seen["sub"] != "iter-user" || seen["tenant"] != "acme" {
		t.Fatalf("IterString mismatch: %v", seen)
	}

	// 3. IterStringNow
	seen = make(map[string]string)
	for prop, err := range v.IterStringNow(tokStr) {
		if err != nil {
			t.Fatalf("IterStringNow error: %v", err)
		}
		seen[string(prop.Key)] = string(prop.Val)
	}
	if seen["sub"] != "iter-user" || seen["tenant"] != "acme" {
		t.Fatalf("IterStringNow mismatch: %v", seen)
	}

	// 4. IterBearerStringNow (case-insensitive "bearer ")
	seen = make(map[string]string)
	for prop, err := range v.IterBearerStringNow("bearer " + tokStr) {
		if err != nil {
			t.Fatalf("IterBearerStringNow error: %v", err)
		}
		seen[string(prop.Key)] = string(prop.Val)
	}
	if seen["sub"] != "iter-user" || seen["tenant"] != "acme" {
		t.Fatalf("IterBearerStringNow mismatch: %v", seen)
	}

	// 5. IterBearerStringNow missing / invalid prefix -> ErrMissingBearer
	for _, bad := range []string{"", "Bear", "Basic " + tokStr, "BearerX" + tokStr} {
		var gotErr error
		yields := 0
		for _, err := range v.IterBearerStringNow(bad) {
			gotErr = err
			yields++
		}
		if yields != 1 || !errors.Is(gotErr, zerojwt.ErrMissingBearer) {
			t.Fatalf("IterBearerStringNow(%q): expected 1 yield with ErrMissingBearer, got yields=%d err=%v", bad, yields, gotErr)
		}
	}
}

func TestSignBuilderExtensionsAndCapacityGuards(t *testing.T) {
	secret := bytes.Repeat([]byte("b"), 32)
	v, err := zerojwt.New(secret, zerojwt.Options{
		ExpectedAudience: "api.zerojwt.io",
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().Unix()

	// 1. SetClaimFloat, SetClaimStrings, SetAudiences
	b := v.NewSigner(nil)
	tok, err := b.SetSubject("builder-user").
		SetAudiences("web.zerojwt.io", "api.zerojwt.io").
		SetClaimStrings("roles", []string{"admin", "editor"}).
		SetClaimFloat("score", 98.5).
		SetClaimBool("active", true).
		SetClaimBool("suspended", false).
		SetClaimRawJSON("meta", []byte(`{"tier":1}`)).
		SetExpiresAt(now + 3600).
		Sign()
	if err != nil {
		t.Fatalf("SignBuilder extended Sign failed: %v", err)
	}

	var claims zerojwt.Claims
	if err := v.Verify(tok, now, &claims); err != nil {
		t.Fatalf("Verify failed on multi-audience token: %v", err)
	}
	if string(claims.Audience()) != "api.zerojwt.io" {
		t.Fatalf("expected matched audience api.zerojwt.io, got %q", claims.Audience())
	}

	found := make(map[string]string)
	for prop, err := range v.Iter(tok, now) {
		if err != nil {
			t.Fatalf("Iter failed: %v", err)
		}
		found[string(prop.Key)] = string(prop.Val)
	}
	if found["score"] != "98.5" || found["roles"] != `["admin","editor"]` || found["aud"] != `["web.zerojwt.io","api.zerojwt.io"]` {
		t.Fatalf("unexpected extended claims: %v", found)
	}

	// 2. SignBuilder.SignToIOV happy path + error path
	var dst [512]byte
	var iov [2][]byte
	bIOV := v.NewSigner(dst[:0])
	bIOV.SetSubject("iov-user").
		SetAudiences("api.zerojwt.io").
		SetExpiresAt(now + 3600)
	if err := bIOV.SignToIOV(&iov); err != nil {
		t.Fatalf("SignToIOV failed: %v", err)
	}
	if err := v.VerifySplit(iov[0], iov[1], now, &claims); err != nil {
		t.Fatalf("VerifySplit on builder IOV failed: %v", err)
	}

	// SignToIOV error path (missing exp)
	bIOVErr := v.NewSigner(dst[:0])
	bIOVErr.SetSubject("no-exp")
	if err := bIOVErr.SignToIOV(&iov); !errors.Is(err, zerojwt.ErrMissingExp) {
		t.Fatalf("expected ErrMissingExp from SignToIOV, got %v", err)
	}

	// 3. SetClaimFloat rejects NaN, +Inf, -Inf
	for _, badFloat := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		bf := v.NewSigner(nil)
		bf.SetSubject("float-bad").SetClaimFloat("bad", badFloat).SetExpiresAt(now + 3600)
		if _, err := bf.Sign(); !errors.Is(err, zerojwt.ErrInvalidPayload) {
			t.Fatalf("expected ErrInvalidPayload for float %v, got %v", badFloat, err)
		}
	}

	// 4. Capacity guard: exact boundary with escapes (" and \x01) + overflow on all SetClaim* types
	vSmall, err := zerojwt.New(secret, zerojwt.Options{
		MaxPayloadSize:  48,
		AllowMissingExp: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Fits via exact escapedJSONLen path (6*len > rem, but exact len <= rem)
	// Payload: {"a":"1234567890\"","b":"\u0001"} -> 33 bytes <= 48
	bFit := vSmall.NewSigner(nil)
	bFit.SetClaimString("a", `1234567890"`).SetClaimString("b", "\x01")
	if _, err := bFit.Sign(); err != nil {
		t.Fatalf("expected exact-fit escaped payload to succeed, got %v", err)
	}

	// Overflows via exact escapedJSONLen path (raw len fits, escaped len exceeds 48)
	bEscOver := vSmall.NewSigner(nil)
	bEscOver.SetClaimString("a", strings.Repeat("\x01", 10)) // raw=10, escaped=62 > 48
	if _, err := bEscOver.Sign(); !errors.Is(err, zerojwt.ErrPayloadTooLarge) {
		t.Fatalf("expected ErrPayloadTooLarge for escaped value overflow, got %v", err)
	}

	// Key escapedJSONLen boundary fit + overflow on checkKeySpace
	bKeyFit := vSmall.NewSigner(nil)
	bKeyFit.SetClaimInt("k1234567890", 1) // 6*len(key)+2=68 > rem, exact=13 <= rem
	if _, err := bKeyFit.Sign(); err != nil {
		t.Fatalf("expected key boundary fit to succeed, got %v", err)
	}
	bKeyOver := vSmall.NewSigner(nil)
	bKeyOver.SetClaimInt(strings.Repeat("\x01", 10), 1) // raw key=10 fits, escaped=62 > 48
	if _, err := bKeyOver.Sign(); !errors.Is(err, zerojwt.ErrPayloadTooLarge) {
		t.Fatalf("expected ErrPayloadTooLarge for escaped key overflow, got %v", err)
	}

	// Overflow on every SetClaim* method (including subsequent calls after overflow)
	for _, fn := range []func(*zerojwt.SignBuilder){
		func(b *zerojwt.SignBuilder) { b.SetClaimString("k", strings.Repeat("x", 60)) },
		func(b *zerojwt.SignBuilder) { b.SetClaimBytes("k", bytes.Repeat([]byte("x"), 60)) },
		func(b *zerojwt.SignBuilder) {
			b.SetClaimString("pad", strings.Repeat("a", 35)).SetClaimInt("k", 1234567890)
		},
		func(b *zerojwt.SignBuilder) {
			b.SetClaimString("pad", strings.Repeat("a", 35)).SetClaimFloat("k", 123456.789)
		},
		func(b *zerojwt.SignBuilder) {
			b.SetClaimString("pad", strings.Repeat("a", 38)).SetClaimBool("k", true)
		},
		func(b *zerojwt.SignBuilder) {
			b.SetClaimStrings("k", []string{strings.Repeat("x", 30), strings.Repeat("y", 30)})
		},
		func(b *zerojwt.SignBuilder) {
			b.SetClaimRawJSON("k", bytes.Repeat([]byte("1"), 60))
		},
		func(b *zerojwt.SignBuilder) {
			// Overflow then call another setter to cover early-exit on b.overflow
			b.SetClaimString("k", strings.Repeat("x", 60)).
				SetClaimInt("after_int", 1).
				SetClaimString("after_str", "ok")
		},
	} {
		bs := vSmall.NewSigner(nil)
		fn(&bs)
		if _, err := bs.Sign(); !errors.Is(err, zerojwt.ErrPayloadTooLarge) {
			t.Fatalf("expected ErrPayloadTooLarge, got %v", err)
		}
	}
}

func TestV240ZeroAllocations(t *testing.T) {
	if zerojwt.RaceDetectorEnabled {
		t.Skip("skipping zero-allocations verification under race detector")
	}

	secret := bytes.Repeat([]byte("z"), 32)
	v, err := zerojwt.New(secret)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().Unix()
	var dst [512]byte
	var iov [2][]byte
	roles := []string{"admin", "editor"}

	// 1. SignBuilder with SetClaimFloat, SetClaimStrings, SetAudiences, SignToIOV: 0 allocs
	sbAllocs := testing.AllocsPerRun(100, func() {
		b := v.NewSigner(dst[:0])
		b.SetSubject("user-1").
			SetAudiences("web", "api").
			SetClaimStrings("roles", roles).
			SetClaimFloat("score", 42.25).
			SetExpiresAt(now + 3600)
		if err := b.SignToIOV(&iov); err != nil {
			t.Fatal(err)
		}
	})
	if sbAllocs != 0 {
		t.Fatalf("expected 0 allocs in SignBuilder extended SignToIOV, got %v", sbAllocs)
	}

	// 2. SignBuilder oversized payload error path: 0 allocs (no transient heap growth)
	huge := strings.Repeat("a", 2048)
	overAllocs := testing.AllocsPerRun(100, func() {
		b := v.NewSigner(dst[:0])
		b.SetSubject("user-1").SetClaimString("huge", huge).SetExpiresAt(now + 3600)
		if _, err := b.Sign(); !errors.Is(err, zerojwt.ErrPayloadTooLarge) {
			t.Fatalf("expected ErrPayloadTooLarge, got %v", err)
		}
	})
	if overAllocs != 0 {
		t.Fatalf("expected 0 allocs on SignBuilder oversized payload rejection, got %v", overAllocs)
	}

	// 3. IterNow, IterString, IterStringNow, IterBearerStringNow: 0 allocs (Go 1.24+)
	tok, err := v.SignClaims(nil, zerojwt.StandardClaims{
		Subject:   "user-iter",
		ExpiresAt: now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	tokStr := string(tok)
	bearerStr := "Bearer " + tokStr

	for name, fn := range map[string]func(){
		"IterNow": func() {
			for _, err := range v.IterNow(tok) {
				if err != nil {
					t.Fatal(err)
				}
			}
		},
		"IterString": func() {
			for _, err := range v.IterString(tokStr, now) {
				if err != nil {
					t.Fatal(err)
				}
			}
		},
		"IterStringNow": func() {
			for _, err := range v.IterStringNow(tokStr) {
				if err != nil {
					t.Fatal(err)
				}
			}
		},
		"IterBearerStringNow": func() {
			for _, err := range v.IterBearerStringNow(bearerStr) {
				if err != nil {
					t.Fatal(err)
				}
			}
		},
	} {
		allocs := testing.AllocsPerRun(100, fn)
		if allocs != 0 {
			t.Fatalf("expected 0 allocs in %s, got %v", name, allocs)
		}
	}

	// 4. ProtectFuncWithOptions: 0 allocs on authenticated request
	var subLen int
	protected := v.ProtectFuncWithOptions(zerojwt.MiddlewareOptions{
		CustomHeader:    "X-Auth-Token",
		WWWAuthenticate: `Bearer realm="api"`,
	}, func(w http.ResponseWriter, r *http.Request, claims *zerojwt.Claims) {
		subLen = len(claims.Subject())
	})
	req := httptest.NewRequest(http.MethodGet, "/api", nil)
	req.Header.Set("Authorization", bearerStr)
	rw := &noopResponseWriter{hdr: make(http.Header)}

	mwAllocs := testing.AllocsPerRun(100, func() {
		protected.ServeHTTP(rw, req)
	})
	if subLen == 0 {
		t.Fatal("handler was not invoked")
	}
	if mwAllocs != 0 {
		t.Fatalf("expected 0 allocs in ProtectFuncWithOptions, got %v", mwAllocs)
	}
}
