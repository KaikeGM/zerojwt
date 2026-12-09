package zerojwt_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/KaikeGM/zerojwt/v2"
)

func ExampleNew() {
	secret := []byte("0123456789abcdef0123456789abcdef")
	v, err := zerojwt.New(secret)
	if err != nil {
		panic(err)
	}

	now := time.Now().Unix()
	tok, err := v.SignClaims(nil, zerojwt.StandardClaims{
		Subject:   "user-42",
		Username:  "alice",
		IssuedAt:  now,
		ExpiresAt: now + 3600,
	})
	if err != nil {
		panic(err)
	}

	var claims zerojwt.Claims
	if err := v.Verify(tok, now, &claims); err != nil {
		panic(err)
	}
	fmt.Printf("sub=%s user=%s\n", claims.Subject(), claims.Username())
	// Output:
	// sub=user-42 user=alice
}

func ExampleVerifier_VerifyNow() {
	secret := []byte("0123456789abcdef0123456789abcdef")
	v, err := zerojwt.New(secret)
	if err != nil {
		panic(err)
	}

	tok, err := v.SignClaims(nil, zerojwt.StandardClaims{
		Subject:   "user-100",
		ExpiresAt: time.Now().Unix() + 300,
	})
	if err != nil {
		panic(err)
	}

	var claims zerojwt.Claims
	if err := v.VerifyNow(tok, &claims); err != nil {
		panic(err)
	}
	fmt.Println(string(claims.Subject()))
	// Output:
	// user-100
}

func ExampleVerifier_VerifyStringNow() {
	secret := []byte("0123456789abcdef0123456789abcdef")
	v, err := zerojwt.New(secret)
	if err != nil {
		panic(err)
	}

	tok, err := v.SignClaims(nil, zerojwt.StandardClaims{
		Subject:   "user-str",
		ExpiresAt: time.Now().Unix() + 300,
	})
	if err != nil {
		panic(err)
	}

	var claims zerojwt.Claims
	if err := v.VerifyStringNow(string(tok), &claims); err != nil {
		panic(err)
	}
	fmt.Println(string(claims.Subject()))
	// Output:
	// user-str
}

func ExampleVerifier_VerifyBearerStringNow() {
	secret := []byte("0123456789abcdef0123456789abcdef")
	v, err := zerojwt.New(secret)
	if err != nil {
		panic(err)
	}

	tok, err := v.SignClaims(nil, zerojwt.StandardClaims{
		Subject:   "user-bearer",
		ExpiresAt: time.Now().Unix() + 300,
	})
	if err != nil {
		panic(err)
	}

	var claims zerojwt.Claims
	if err := v.VerifyBearerStringNow("Bearer "+string(tok), &claims); err != nil {
		panic(err)
	}
	fmt.Println(string(claims.Subject()))
	// Output:
	// user-bearer
}

func ExampleParseJWKS() {
	jwksJSON := []byte(`{"keys":[{"kty":"oct","kid":"key-v1","k":"MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"}]}`)

	keys, err := zerojwt.ParseJWKS(jwksJSON)
	if err != nil {
		panic(err)
	}

	v, err := zerojwt.New(nil, zerojwt.Options{Keys: keys})
	if err != nil {
		panic(err)
	}

	// Atomically hot-reload keys from a refreshed JWKS payload without downtime.
	if err := v.UpdateKeysFromJWKS(jwksJSON); err != nil {
		panic(err)
	}
	fmt.Printf("loaded %d key(s): %s\n", len(keys), keys[0].ID)
	// Output:
	// loaded 1 key(s): key-v1
}

func ExampleVerifier_IterWithScratch() {
	secret := []byte("0123456789abcdef0123456789abcdef")
	v, err := zerojwt.New(secret)
	if err != nil {
		panic(err)
	}

	now := time.Now().Unix()
	b := v.NewSigner(nil)
	tok, err := b.SetSubject("user-9").
		SetClaimString("role", "admin").
		SetExpiresAt(now + 3600).
		Sign()
	if err != nil {
		panic(err)
	}

	st := v.NewScratch()
	for prop, err := range v.IterWithScratch(tok, now, st) {
		if err != nil {
			panic(err)
		}
		if string(prop.Key) == "role" {
			fmt.Println(string(prop.Val))
		}
	}
	// Output:
	// admin
}

func ExampleVerifier_ForwardAuthHandler() {
	secret := []byte("0123456789abcdef0123456789abcdef")
	v, err := zerojwt.New(secret)
	if err != nil {
		panic(err)
	}

	tok, err := v.SignClaims(nil, zerojwt.StandardClaims{
		Subject:   "sub-77",
		Username:  "octocat",
		ExpiresAt: time.Now().Unix() + 300,
	})
	if err != nil {
		panic(err)
	}

	handler := v.ForwardAuthHandler(zerojwt.ForwardAuthOptions{
		CookieName: "access_token",
	})
	req := httptest.NewRequest(http.MethodGet, "/auth", nil)
	req.Header.Set("Authorization", "Bearer "+string(tok))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	fmt.Printf("%d %s %s\n", rec.Code, rec.Header().Get("X-Auth-User"), rec.Header().Get("X-Auth-Sub"))
	// Output:
	// 200 octocat sub-77
}

func ExampleVerifier_ProtectFuncWithOptions() {
	secret := []byte("0123456789abcdef0123456789abcdef")
	v, err := zerojwt.New(secret)
	if err != nil {
		panic(err)
	}

	tok, err := v.SignClaims(nil, zerojwt.StandardClaims{
		Subject:   "user-55",
		ExpiresAt: time.Now().Unix() + 300,
	})
	if err != nil {
		panic(err)
	}

	handler := v.ProtectFuncWithOptions(zerojwt.MiddlewareOptions{
		CustomHeader:    "X-Auth-Token",
		WWWAuthenticate: `Bearer realm="api"`,
	}, func(w http.ResponseWriter, r *http.Request, claims *zerojwt.Claims) {
		fmt.Fprintf(w, "hello %s", claims.Subject())
	})

	req := httptest.NewRequest(http.MethodGet, "/profile", nil)
	req.Header.Set("X-Auth-Token", string(tok))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	fmt.Printf("%d %s\n", rec.Code, rec.Body.String())
	// Output:
	// 200 hello user-55
}
