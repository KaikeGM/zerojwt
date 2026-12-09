package benchmarks

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	zerojwt "github.com/KaikeGM/zerojwt/v2"
	cristaljwt "github.com/cristalhq/jwt/v5"
	jose "github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	golangjwt "github.com/golang-jwt/jwt/v5"
	katarasjwt "github.com/kataras/jwt"
	"github.com/lestrrat-go/jwx/v2/jwa"
	jwxjwt "github.com/lestrrat-go/jwx/v2/jwt"
	pascaljwt "github.com/pascaldekloe/jwt"
)

var benchmarkSecret = []byte("twelve-dollar-challenge-benchmark-secret-32b")

type standardClaims struct {
	Username string `json:"username"`
	golangjwt.RegisteredClaims
}

type katarasClaims struct {
	Sub      string `json:"sub"`
	Username string `json:"username"`
	Iat      int64  `json:"iat"`
	Exp      int64  `json:"exp"`
}

type cristalClaims struct {
	Username string `json:"username"`
	cristaljwt.RegisteredClaims
}

type joseClaims struct {
	Username string `json:"username"`
	josejwt.Claims
}

// ---------------------------------------------------------------------------
// 1. Single-Threaded Verification (Verify)
// ---------------------------------------------------------------------------

func BenchmarkVerify_ZeroJWT_SingleThread(b *testing.B) {
	v, err := zerojwt.New(benchmarkSecret)
	if err != nil {
		b.Fatal(err)
	}
	st := v.NewScratch()
	now := time.Now().Unix()
	tok, err := v.SignClaims(nil, zerojwt.StandardClaims{
		Subject:   "12345",
		Username:  "golden_ember_1",
		IssuedAt:  now,
		ExpiresAt: now + 3600,
	})
	if err != nil {
		b.Fatal(err)
	}
	var claims zerojwt.Claims

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := v.VerifyWithScratch(tok, now, &claims, st); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify_ZeroJWT_Pool(b *testing.B) {
	v, err := zerojwt.New(benchmarkSecret)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	tok, err := v.SignClaims(nil, zerojwt.StandardClaims{
		Subject:   "12345",
		Username:  "golden_ember_1",
		IssuedAt:  now,
		ExpiresAt: now + 3600,
	})
	if err != nil {
		b.Fatal(err)
	}
	var claims zerojwt.Claims

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := v.Verify(tok, now, &claims); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify_Kataras(b *testing.B) {
	now := time.Now().Unix()
	claimsIn := katarasClaims{
		Sub:      "12345",
		Username: "golden_ember_1",
		Iat:      now,
		Exp:      now + 3600,
	}
	tok, err := katarasjwt.Sign(katarasjwt.HS256, benchmarkSecret, claimsIn)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		verifiedToken, err := katarasjwt.Verify(katarasjwt.HS256, benchmarkSecret, tok)
		if err != nil {
			b.Fatal(err)
		}
		var claims katarasClaims
		if err := verifiedToken.Claims(&claims); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify_GolangJWT(b *testing.B) {
	now := time.Now().Unix()
	claimsIn := standardClaims{
		Username: "golden_ember_1",
		RegisteredClaims: golangjwt.RegisteredClaims{
			Subject:   "12345",
			IssuedAt:  golangjwt.NewNumericDate(time.Unix(now, 0)),
			ExpiresAt: golangjwt.NewNumericDate(time.Unix(now+3600, 0)),
		},
	}
	tokObj := golangjwt.NewWithClaims(golangjwt.SigningMethodHS256, claimsIn)
	tokStr, err := tokObj.SignedString(benchmarkSecret)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var claims standardClaims
		t, err := golangjwt.ParseWithClaims(tokStr, &claims, func(token *golangjwt.Token) (interface{}, error) {
			return benchmarkSecret, nil
		})
		if err != nil || !t.Valid {
			b.Fatalf("validation failed: %v", err)
		}
	}
}

func BenchmarkVerify_JWX(b *testing.B) {
	now := time.Now().Unix()
	tokObj, err := jwxjwt.NewBuilder().
		Subject("12345").
		Claim("username", "golden_ember_1").
		IssuedAt(time.Unix(now, 0)).
		Expiration(time.Unix(now+3600, 0)).
		Build()
	if err != nil {
		b.Fatal(err)
	}
	signedTok, err := jwxjwt.Sign(tokObj, jwxjwt.WithKey(jwa.HS256, benchmarkSecret))
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		parsed, err := jwxjwt.Parse(signedTok, jwxjwt.WithKey(jwa.HS256, benchmarkSecret), jwxjwt.WithValidate(true))
		if err != nil || parsed == nil {
			b.Fatalf("validation failed: %v", err)
		}
	}
}

func BenchmarkVerify_CristalHQ(b *testing.B) {
	signer, err := cristaljwt.NewSignerHS(cristaljwt.HS256, benchmarkSecret)
	if err != nil {
		b.Fatal(err)
	}
	verifier, err := cristaljwt.NewVerifierHS(cristaljwt.HS256, benchmarkSecret)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	nowTime := time.Unix(now, 0)
	checkTime := time.Unix(now+1, 0)
	tok, err := cristaljwt.NewBuilder(signer).Build(cristalClaims{
		Username: "golden_ember_1",
		RegisteredClaims: cristaljwt.RegisteredClaims{
			Subject:   "12345",
			IssuedAt:  cristaljwt.NewNumericDate(nowTime),
			ExpiresAt: cristaljwt.NewNumericDate(time.Unix(now+3600, 0)),
		},
	})
	if err != nil {
		b.Fatal(err)
	}
	raw := tok.Bytes()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var claims cristalClaims
		if err := cristaljwt.ParseClaims(raw, verifier, &claims); err != nil {
			b.Fatal(err)
		}
		if !claims.IsValidAt(checkTime) {
			b.Fatal("token invalid")
		}
	}
}

func BenchmarkVerify_Pascaldekloe(b *testing.B) {
	hm, err := pascaljwt.NewHMAC(pascaljwt.HS256, benchmarkSecret)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	nowTime := time.Unix(now, 0)
	c := pascaljwt.Claims{
		Registered: pascaljwt.Registered{
			Subject: "12345",
			Issued:  pascaljwt.NewNumericTime(nowTime),
			Expires: pascaljwt.NewNumericTime(time.Unix(now+3600, 0)),
		},
		Set: map[string]interface{}{"username": "golden_ember_1"},
	}
	raw, err := hm.Sign(&c)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		claims, err := hm.Check(raw)
		if err != nil {
			b.Fatal(err)
		}
		if !claims.Valid(nowTime) {
			b.Fatal("token invalid")
		}
	}
}

func BenchmarkVerify_GoJose(b *testing.B) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: benchmarkSecret}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	nowTime := time.Unix(now, 0)
	tokStr, err := josejwt.Signed(signer).Claims(joseClaims{
		Username: "golden_ember_1",
		Claims: josejwt.Claims{
			Subject:  "12345",
			IssuedAt: josejwt.NewNumericDate(nowTime),
			Expiry:   josejwt.NewNumericDate(time.Unix(now+3600, 0)),
		},
	}).Serialize()
	if err != nil {
		b.Fatal(err)
	}
	algs := []jose.SignatureAlgorithm{jose.HS256}
	expected := josejwt.Expected{Time: nowTime}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		parsed, err := josejwt.ParseSigned(tokStr, algs)
		if err != nil {
			b.Fatal(err)
		}
		var claims joseClaims
		if err := parsed.Claims(benchmarkSecret, &claims); err != nil {
			b.Fatal(err)
		}
		if err := claims.Validate(expected); err != nil {
			b.Fatal(err)
		}
	}
}

// ---------------------------------------------------------------------------
// 2. Parallel Multi-Core Verification (RunParallel)
// ---------------------------------------------------------------------------

func BenchmarkVerifyParallel_ZeroJWT(b *testing.B) {
	v, err := zerojwt.New(benchmarkSecret)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	tok, err := v.SignClaims(nil, zerojwt.StandardClaims{
		Subject:   "12345",
		Username:  "golden_ember_1",
		IssuedAt:  now,
		ExpiresAt: now + 3600,
	})
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		var claims zerojwt.Claims
		for pb.Next() {
			if err := v.Verify(tok, now, &claims); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkVerifyParallel_Kataras(b *testing.B) {
	now := time.Now().Unix()
	claimsIn := katarasClaims{
		Sub:      "12345",
		Username: "golden_ember_1",
		Iat:      now,
		Exp:      now + 3600,
	}
	tok, err := katarasjwt.Sign(katarasjwt.HS256, benchmarkSecret, claimsIn)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			verifiedToken, err := katarasjwt.Verify(katarasjwt.HS256, benchmarkSecret, tok)
			if err != nil {
				b.Fatal(err)
			}
			var claims katarasClaims
			if err := verifiedToken.Claims(&claims); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkVerifyParallel_GolangJWT(b *testing.B) {
	now := time.Now().Unix()
	claimsIn := standardClaims{
		Username: "golden_ember_1",
		RegisteredClaims: golangjwt.RegisteredClaims{
			Subject:   "12345",
			IssuedAt:  golangjwt.NewNumericDate(time.Unix(now, 0)),
			ExpiresAt: golangjwt.NewNumericDate(time.Unix(now+3600, 0)),
		},
	}
	tokObj := golangjwt.NewWithClaims(golangjwt.SigningMethodHS256, claimsIn)
	tokStr, err := tokObj.SignedString(benchmarkSecret)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			var claims standardClaims
			t, err := golangjwt.ParseWithClaims(tokStr, &claims, func(token *golangjwt.Token) (interface{}, error) {
				return benchmarkSecret, nil
			})
			if err != nil || !t.Valid {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkVerifyParallel_JWX(b *testing.B) {
	now := time.Now().Unix()
	tokObj, err := jwxjwt.NewBuilder().
		Subject("12345").
		Claim("username", "golden_ember_1").
		IssuedAt(time.Unix(now, 0)).
		Expiration(time.Unix(now+3600, 0)).
		Build()
	if err != nil {
		b.Fatal(err)
	}
	signedTok, err := jwxjwt.Sign(tokObj, jwxjwt.WithKey(jwa.HS256, benchmarkSecret))
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			parsed, err := jwxjwt.Parse(signedTok, jwxjwt.WithKey(jwa.HS256, benchmarkSecret), jwxjwt.WithValidate(true))
			if err != nil || parsed == nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkVerifyParallel_CristalHQ(b *testing.B) {
	signer, err := cristaljwt.NewSignerHS(cristaljwt.HS256, benchmarkSecret)
	if err != nil {
		b.Fatal(err)
	}
	verifier, err := cristaljwt.NewVerifierHS(cristaljwt.HS256, benchmarkSecret)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	nowTime := time.Unix(now, 0)
	checkTime := time.Unix(now+1, 0)
	tok, err := cristaljwt.NewBuilder(signer).Build(cristalClaims{
		Username: "golden_ember_1",
		RegisteredClaims: cristaljwt.RegisteredClaims{
			Subject:   "12345",
			IssuedAt:  cristaljwt.NewNumericDate(nowTime),
			ExpiresAt: cristaljwt.NewNumericDate(time.Unix(now+3600, 0)),
		},
	})
	if err != nil {
		b.Fatal(err)
	}
	raw := tok.Bytes()

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			var claims cristalClaims
			if err := cristaljwt.ParseClaims(raw, verifier, &claims); err != nil {
				b.Fatal(err)
			}
			if !claims.IsValidAt(checkTime) {
				b.Fatal("token invalid")
			}
		}
	})
}

func BenchmarkVerifyParallel_Pascaldekloe(b *testing.B) {
	hm, err := pascaljwt.NewHMAC(pascaljwt.HS256, benchmarkSecret)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	nowTime := time.Unix(now, 0)
	c := pascaljwt.Claims{
		Registered: pascaljwt.Registered{
			Subject: "12345",
			Issued:  pascaljwt.NewNumericTime(nowTime),
			Expires: pascaljwt.NewNumericTime(time.Unix(now+3600, 0)),
		},
		Set: map[string]interface{}{"username": "golden_ember_1"},
	}
	raw, err := hm.Sign(&c)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			claims, err := hm.Check(raw)
			if err != nil {
				b.Fatal(err)
			}
			if !claims.Valid(nowTime) {
				b.Fatal("token invalid")
			}
		}
	})
}

func BenchmarkVerifyParallel_GoJose(b *testing.B) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: benchmarkSecret}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	nowTime := time.Unix(now, 0)
	tokStr, err := josejwt.Signed(signer).Claims(joseClaims{
		Username: "golden_ember_1",
		Claims: josejwt.Claims{
			Subject:  "12345",
			IssuedAt: josejwt.NewNumericDate(nowTime),
			Expiry:   josejwt.NewNumericDate(time.Unix(now+3600, 0)),
		},
	}).Serialize()
	if err != nil {
		b.Fatal(err)
	}
	algs := []jose.SignatureAlgorithm{jose.HS256}
	expected := josejwt.Expected{Time: nowTime}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			parsed, err := josejwt.ParseSigned(tokStr, algs)
			if err != nil {
				b.Fatal(err)
			}
			var claims joseClaims
			if err := parsed.Claims(benchmarkSecret, &claims); err != nil {
				b.Fatal(err)
			}
			if err := claims.Validate(expected); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// ---------------------------------------------------------------------------
// 3. Token Signing (Sign)
// ---------------------------------------------------------------------------

func BenchmarkSign_ZeroJWT_SignClaims(b *testing.B) {
	v, err := zerojwt.New(benchmarkSecret)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	claims := zerojwt.StandardClaims{
		Subject:   "12345",
		Username:  "golden_ember_1",
		IssuedAt:  now,
		ExpiresAt: now + 3600,
	}
	var dst [512]byte

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := v.SignClaims(dst[:0], claims); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSign_ZeroJWT_SignBuilder(b *testing.B) {
	v, err := zerojwt.New(benchmarkSecret)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	var dst [512]byte

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sb := v.NewSigner(dst[:0])
		sb.SetSubject("12345").
			SetUsername("golden_ember_1").
			SetIssuedAt(now).
			SetExpiresAt(now + 3600)
		if _, err := sb.Sign(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSign_Kataras(b *testing.B) {
	now := time.Now().Unix()
	claims := katarasClaims{
		Sub:      "12345",
		Username: "golden_ember_1",
		Iat:      now,
		Exp:      now + 3600,
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := katarasjwt.Sign(katarasjwt.HS256, benchmarkSecret, claims)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSign_GolangJWT(b *testing.B) {
	now := time.Now().Unix()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		claims := standardClaims{
			Username: "golden_ember_1",
			RegisteredClaims: golangjwt.RegisteredClaims{
				Subject:   "12345",
				IssuedAt:  golangjwt.NewNumericDate(time.Unix(now, 0)),
				ExpiresAt: golangjwt.NewNumericDate(time.Unix(now+3600, 0)),
			},
		}
		tokObj := golangjwt.NewWithClaims(golangjwt.SigningMethodHS256, claims)
		_, err := tokObj.SignedString(benchmarkSecret)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSign_JWX(b *testing.B) {
	now := time.Now().Unix()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tokObj, err := jwxjwt.NewBuilder().
			Subject("12345").
			Claim("username", "golden_ember_1").
			IssuedAt(time.Unix(now, 0)).
			Expiration(time.Unix(now+3600, 0)).
			Build()
		if err != nil {
			b.Fatal(err)
		}
		_, err = jwxjwt.Sign(tokObj, jwxjwt.WithKey(jwa.HS256, benchmarkSecret))
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSign_CristalHQ(b *testing.B) {
	signer, err := cristaljwt.NewSignerHS(cristaljwt.HS256, benchmarkSecret)
	if err != nil {
		b.Fatal(err)
	}
	builder := cristaljwt.NewBuilder(signer)
	now := time.Now().Unix()
	claims := cristalClaims{
		Username: "golden_ember_1",
		RegisteredClaims: cristaljwt.RegisteredClaims{
			Subject:   "12345",
			IssuedAt:  cristaljwt.NewNumericDate(time.Unix(now, 0)),
			ExpiresAt: cristaljwt.NewNumericDate(time.Unix(now+3600, 0)),
		},
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := builder.Build(claims); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSign_Pascaldekloe(b *testing.B) {
	hm, err := pascaljwt.NewHMAC(pascaljwt.HS256, benchmarkSecret)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	claims := pascaljwt.Claims{
		Registered: pascaljwt.Registered{
			Subject: "12345",
			Issued:  pascaljwt.NewNumericTime(time.Unix(now, 0)),
			Expires: pascaljwt.NewNumericTime(time.Unix(now+3600, 0)),
		},
		Set: map[string]interface{}{"username": "golden_ember_1"},
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := hm.Sign(&claims); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSign_GoJose(b *testing.B) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: benchmarkSecret}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	claims := joseClaims{
		Username: "golden_ember_1",
		Claims: josejwt.Claims{
			Subject:  "12345",
			IssuedAt: josejwt.NewNumericDate(time.Unix(now, 0)),
			Expiry:   josejwt.NewNumericDate(time.Unix(now+3600, 0)),
		},
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := josejwt.Signed(signer).Claims(claims).Serialize(); err != nil {
			b.Fatal(err)
		}
	}
}

func TestCompetitorsCompatibility(t *testing.T) {
	now := time.Now().Unix()
	v, err := zerojwt.New(benchmarkSecret)
	if err != nil {
		t.Fatalf("zerojwt.New failed: %v", err)
	}
	tokZero, err := v.SignClaims(nil, zerojwt.StandardClaims{
		Subject:   "12345",
		Username:  "golden_ember_1",
		IssuedAt:  now,
		ExpiresAt: now + 3600,
	})
	if err != nil {
		t.Fatalf("zerojwt SignClaims failed: %v", err)
	}

	// Verify zerojwt/v2 token with zerojwt/v2
	var claimsZero zerojwt.Claims
	if err := v.Verify(tokZero, now, &claimsZero); err != nil {
		t.Fatalf("zerojwt verify failed: %v", err)
	}
	if string(claimsZero.Subject()) != "12345" || string(claimsZero.Username()) != "golden_ember_1" {
		t.Fatalf("unexpected claims from zerojwt: sub=%s user=%s", claimsZero.Subject(), claimsZero.Username())
	}

	// Verify zerojwt token with golang-jwt
	tokenParsed, err := golangjwt.ParseWithClaims(string(tokZero), &standardClaims{}, func(t *golangjwt.Token) (interface{}, error) {
		return benchmarkSecret, nil
	})
	if err != nil || !tokenParsed.Valid {
		t.Fatalf("golang-jwt failed to parse zerojwt token: %v", err)
	}

	// Verify zerojwt token with kataras
	verifiedKataras, err := katarasjwt.Verify(katarasjwt.HS256, benchmarkSecret, tokZero)
	if err != nil {
		t.Fatalf("kataras failed to verify zerojwt token: %v", err)
	}
	var kc katarasClaims
	if err := verifiedKataras.Claims(&kc); err != nil || kc.Sub != "12345" {
		t.Fatalf("kataras claims mismatch: %v, sub=%s", err, kc.Sub)
	}

	// Verify zerojwt token with jwx
	tokJwx, err := jwxjwt.Parse(tokZero, jwxjwt.WithKey(jwa.HS256, benchmarkSecret), jwxjwt.WithValidate(true))
	if err != nil {
		t.Fatalf("jwx failed to parse zerojwt token: %v", err)
	}
	if tokJwx.Subject() != "12345" {
		t.Fatalf("jwx claims mismatch: sub=%s", tokJwx.Subject())
	}

	nowTime := time.Unix(now, 0)

	// Verify zerojwt token with cristalhq/jwt/v5 and vice versa
	cristalVerifier, err := cristaljwt.NewVerifierHS(cristaljwt.HS256, benchmarkSecret)
	if err != nil {
		t.Fatalf("cristalhq NewVerifierHS failed: %v", err)
	}
	var cc cristalClaims
	if err := cristaljwt.ParseClaims(tokZero, cristalVerifier, &cc); err != nil {
		t.Fatalf("cristalhq failed to parse zerojwt token: %v", err)
	}
	if cc.Subject != "12345" || cc.Username != "golden_ember_1" || !cc.IsValidAt(time.Unix(now+1, 0)) {
		t.Fatalf("cristalhq claims mismatch: sub=%s user=%s", cc.Subject, cc.Username)
	}
	cristalSigner, err := cristaljwt.NewSignerHS(cristaljwt.HS256, benchmarkSecret)
	if err != nil {
		t.Fatalf("cristalhq NewSignerHS failed: %v", err)
	}
	tokCristal, err := cristaljwt.NewBuilder(cristalSigner).Build(cristalClaims{
		Username: "golden_ember_1",
		RegisteredClaims: cristaljwt.RegisteredClaims{
			Subject:   "12345",
			IssuedAt:  cristaljwt.NewNumericDate(nowTime),
			ExpiresAt: cristaljwt.NewNumericDate(time.Unix(now+3600, 0)),
		},
	})
	if err != nil {
		t.Fatalf("cristalhq Build failed: %v", err)
	}
	var claimsFromCristal zerojwt.Claims
	if err := v.Verify(tokCristal.Bytes(), now, &claimsFromCristal); err != nil {
		t.Fatalf("zerojwt failed to verify cristalhq token: %v", err)
	}
	if string(claimsFromCristal.Subject()) != "12345" || string(claimsFromCristal.Username()) != "golden_ember_1" {
		t.Fatalf("zerojwt claims mismatch on cristalhq token: sub=%s user=%s", claimsFromCristal.Subject(), claimsFromCristal.Username())
	}

	// Verify zerojwt token with pascaldekloe/jwt and vice versa
	pascalHM, err := pascaljwt.NewHMAC(pascaljwt.HS256, benchmarkSecret)
	if err != nil {
		t.Fatalf("pascaldekloe NewHMAC failed: %v", err)
	}
	pc, err := pascalHM.Check(tokZero)
	if err != nil {
		t.Fatalf("pascaldekloe failed to verify zerojwt token: %v", err)
	}
	pUser, _ := pc.String("username")
	if pc.Subject != "12345" || pUser != "golden_ember_1" || !pc.Valid(nowTime) {
		t.Fatalf("pascaldekloe claims mismatch: sub=%s user=%s", pc.Subject, pUser)
	}
	tokPascal, err := pascalHM.Sign(&pascaljwt.Claims{
		Registered: pascaljwt.Registered{
			Subject: "12345",
			Issued:  pascaljwt.NewNumericTime(nowTime),
			Expires: pascaljwt.NewNumericTime(time.Unix(now+3600, 0)),
		},
		Set: map[string]interface{}{"username": "golden_ember_1"},
	})
	if err != nil {
		t.Fatalf("pascaldekloe Sign failed: %v", err)
	}
	var claimsFromPascal zerojwt.Claims
	if err := v.Verify(tokPascal, now, &claimsFromPascal); err != nil {
		t.Fatalf("zerojwt failed to verify pascaldekloe token: %v", err)
	}
	if string(claimsFromPascal.Subject()) != "12345" || string(claimsFromPascal.Username()) != "golden_ember_1" {
		t.Fatalf("zerojwt claims mismatch on pascaldekloe token: sub=%s user=%s", claimsFromPascal.Subject(), claimsFromPascal.Username())
	}

	// Verify zerojwt token with go-jose/v4/jwt and vice versa
	parsedJose, err := josejwt.ParseSigned(string(tokZero), []jose.SignatureAlgorithm{jose.HS256})
	if err != nil {
		t.Fatalf("go-jose failed to parse zerojwt token: %v", err)
	}
	var jc joseClaims
	if err := parsedJose.Claims(benchmarkSecret, &jc); err != nil {
		t.Fatalf("go-jose failed to verify zerojwt token: %v", err)
	}
	if err := jc.Validate(josejwt.Expected{Time: nowTime}); err != nil {
		t.Fatalf("go-jose validate failed on zerojwt token: %v", err)
	}
	if jc.Subject != "12345" || jc.Username != "golden_ember_1" {
		t.Fatalf("go-jose claims mismatch: sub=%s user=%s", jc.Subject, jc.Username)
	}
	joseSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: benchmarkSecret}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatalf("go-jose NewSigner failed: %v", err)
	}
	tokJose, err := josejwt.Signed(joseSigner).Claims(joseClaims{
		Username: "golden_ember_1",
		Claims: josejwt.Claims{
			Subject:  "12345",
			IssuedAt: josejwt.NewNumericDate(nowTime),
			Expiry:   josejwt.NewNumericDate(time.Unix(now+3600, 0)),
		},
	}).Serialize()
	if err != nil {
		t.Fatalf("go-jose Serialize failed: %v", err)
	}
	var claimsFromJose zerojwt.Claims
	if err := v.Verify([]byte(tokJose), now, &claimsFromJose); err != nil {
		t.Fatalf("zerojwt failed to verify go-jose token: %v", err)
	}
	if string(claimsFromJose.Subject()) != "12345" || string(claimsFromJose.Username()) != "golden_ember_1" {
		t.Fatalf("zerojwt claims mismatch on go-jose token: sub=%s user=%s", claimsFromJose.Subject(), claimsFromJose.Username())
	}
}

// ---------------------------------------------------------------------------
// 4. zerojwt/v2 High-Performance Ergonomics (VerifyNow, VerifyStringNow)
// ---------------------------------------------------------------------------

func BenchmarkVerify_ZeroJWT_V2_SingleThread(b *testing.B) {
	v, err := zerojwt.New(benchmarkSecret)
	if err != nil {
		b.Fatal(err)
	}
	st := v.NewScratch()
	now := time.Now().Unix()
	tok, err := v.SignClaims(nil, zerojwt.StandardClaims{
		Subject:   "12345",
		Username:  "golden_ember_1",
		IssuedAt:  now,
		ExpiresAt: now + 3600,
	})
	if err != nil {
		b.Fatal(err)
	}
	var claims zerojwt.Claims

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := v.VerifyWithScratch(tok, now, &claims, st); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify_ZeroJWT_V2_VerifyNow(b *testing.B) {
	v, err := zerojwt.New(benchmarkSecret)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	tok, err := v.SignClaims(nil, zerojwt.StandardClaims{
		Subject:   "12345",
		Username:  "golden_ember_1",
		IssuedAt:  now,
		ExpiresAt: now + 3600,
	})
	if err != nil {
		b.Fatal(err)
	}
	var claims zerojwt.Claims

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := v.VerifyNow(tok, &claims); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify_ZeroJWT_V2_VerifyStringNow(b *testing.B) {
	v, err := zerojwt.New(benchmarkSecret)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	tokBytes, err := v.SignClaims(nil, zerojwt.StandardClaims{
		Subject:   "12345",
		Username:  "golden_ember_1",
		IssuedAt:  now,
		ExpiresAt: now + 3600,
	})
	if err != nil {
		b.Fatal(err)
	}
	tokStr := string(tokBytes)
	var claims zerojwt.Claims

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := v.VerifyStringNow(tokStr, &claims); err != nil {
			b.Fatal(err)
		}
	}
}

// ---------------------------------------------------------------------------
// 5. RS256 Benchmarks (zerojwt/v2 vs competitors)
// ---------------------------------------------------------------------------

var (
	rsaPrivKey, _          = rsa.GenerateKey(rand.Reader, 2048)
	rsaPubKey              = &rsaPrivKey.PublicKey
	edPubKey, edPrivKey, _ = ed25519.GenerateKey(rand.Reader)
	ecPrivKey, _           = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecPubKey               = &ecPrivKey.PublicKey
)

func BenchmarkRS256_ZeroJWT_V2(b *testing.B) {
	v, err := zerojwt.NewRS256Verifier(rsaPubKey, rsaPrivKey)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	tok, err := v.SignClaims(nil, zerojwt.StandardClaims{
		Subject:   "12345",
		Username:  "golden_ember_1",
		IssuedAt:  now,
		ExpiresAt: now + 3600,
	})
	if err != nil {
		b.Fatal(err)
	}
	var claims zerojwt.Claims
	st := v.NewScratch()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := v.VerifyWithScratch(tok, now, &claims, st); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRS256_GolangJWT(b *testing.B) {
	token := golangjwt.NewWithClaims(golangjwt.SigningMethodRS256, standardClaims{
		Username: "golden_ember_1",
		RegisteredClaims: golangjwt.RegisteredClaims{
			Subject:   "12345",
			ExpiresAt: golangjwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	})
	tokenString, err := token.SignedString(rsaPrivKey)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		parsed, err := golangjwt.ParseWithClaims(tokenString, &standardClaims{}, func(t *golangjwt.Token) (interface{}, error) {
			return rsaPubKey, nil
		})
		if err != nil || !parsed.Valid {
			b.Fatal(err)
		}
	}
}

func BenchmarkRS256_JWX(b *testing.B) {
	tokObj, err := jwxjwt.NewBuilder().
		Subject("12345").
		Claim("username", "golden_ember_1").
		Expiration(time.Now().Add(time.Hour)).
		Build()
	if err != nil {
		b.Fatal(err)
	}
	signed, err := jwxjwt.Sign(tokObj, jwxjwt.WithKey(jwa.RS256, rsaPrivKey))
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tokParsed, err := jwxjwt.Parse(signed, jwxjwt.WithKey(jwa.RS256, rsaPubKey), jwxjwt.WithValidate(true))
		if err != nil || tokParsed == nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRS256_Kataras(b *testing.B) {
	now := time.Now().Unix()
	tok, err := katarasjwt.Sign(katarasjwt.RS256, rsaPrivKey, katarasClaims{
		Sub:      "12345",
		Username: "golden_ember_1",
		Iat:      now,
		Exp:      now + 3600,
	})
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		verifiedToken, err := katarasjwt.Verify(katarasjwt.RS256, rsaPubKey, tok)
		if err != nil {
			b.Fatal(err)
		}
		var claims katarasClaims
		if err := verifiedToken.Claims(&claims); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRS256_CristalHQ(b *testing.B) {
	signer, err := cristaljwt.NewSignerRS(cristaljwt.RS256, rsaPrivKey)
	if err != nil {
		b.Fatal(err)
	}
	verifier, err := cristaljwt.NewVerifierRS(cristaljwt.RS256, rsaPubKey)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	nowTime := time.Unix(now, 0)
	checkTime := time.Unix(now+1, 0)
	tok, err := cristaljwt.NewBuilder(signer).Build(cristalClaims{
		Username: "golden_ember_1",
		RegisteredClaims: cristaljwt.RegisteredClaims{
			Subject:   "12345",
			IssuedAt:  cristaljwt.NewNumericDate(nowTime),
			ExpiresAt: cristaljwt.NewNumericDate(time.Unix(now+3600, 0)),
		},
	})
	if err != nil {
		b.Fatal(err)
	}
	raw := tok.Bytes()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var claims cristalClaims
		if err := cristaljwt.ParseClaims(raw, verifier, &claims); err != nil {
			b.Fatal(err)
		}
		if !claims.IsValidAt(checkTime) {
			b.Fatal("token invalid")
		}
	}
}

func BenchmarkRS256_Pascaldekloe(b *testing.B) {
	now := time.Now().Unix()
	nowTime := time.Unix(now, 0)
	c := pascaljwt.Claims{
		Registered: pascaljwt.Registered{
			Subject: "12345",
			Issued:  pascaljwt.NewNumericTime(nowTime),
			Expires: pascaljwt.NewNumericTime(time.Unix(now+3600, 0)),
		},
		Set: map[string]interface{}{"username": "golden_ember_1"},
	}
	raw, err := c.RSASign(pascaljwt.RS256, rsaPrivKey)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		claims, err := pascaljwt.RSACheck(raw, rsaPubKey)
		if err != nil {
			b.Fatal(err)
		}
		if !claims.Valid(nowTime) {
			b.Fatal("token invalid")
		}
	}
}

func BenchmarkRS256_GoJose(b *testing.B) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: rsaPrivKey}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	nowTime := time.Unix(now, 0)
	tokStr, err := josejwt.Signed(signer).Claims(joseClaims{
		Username: "golden_ember_1",
		Claims: josejwt.Claims{
			Subject:  "12345",
			IssuedAt: josejwt.NewNumericDate(nowTime),
			Expiry:   josejwt.NewNumericDate(time.Unix(now+3600, 0)),
		},
	}).Serialize()
	if err != nil {
		b.Fatal(err)
	}
	algs := []jose.SignatureAlgorithm{jose.RS256}
	expected := josejwt.Expected{Time: nowTime}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		parsed, err := josejwt.ParseSigned(tokStr, algs)
		if err != nil {
			b.Fatal(err)
		}
		var claims joseClaims
		if err := parsed.Claims(rsaPubKey, &claims); err != nil {
			b.Fatal(err)
		}
		if err := claims.Validate(expected); err != nil {
			b.Fatal(err)
		}
	}
}

// ---------------------------------------------------------------------------
// 6. EdDSA (Ed25519) Benchmarks (zerojwt/v2 vs competitors)
// ---------------------------------------------------------------------------

func BenchmarkEdDSA_ZeroJWT_V2(b *testing.B) {
	v, err := zerojwt.NewEd25519Verifier(edPubKey, edPrivKey)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	tok, err := v.SignClaims(nil, zerojwt.StandardClaims{
		Subject:   "12345",
		Username:  "golden_ember_1",
		IssuedAt:  now,
		ExpiresAt: now + 3600,
	})
	if err != nil {
		b.Fatal(err)
	}
	var claims zerojwt.Claims
	st := v.NewScratch()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := v.VerifyWithScratch(tok, now, &claims, st); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEdDSA_Kataras(b *testing.B) {
	now := time.Now().Unix()
	tok, err := katarasjwt.Sign(katarasjwt.EdDSA, edPrivKey, katarasClaims{
		Sub:      "12345",
		Username: "golden_ember_1",
		Iat:      now,
		Exp:      now + 3600,
	})
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		verifiedToken, err := katarasjwt.Verify(katarasjwt.EdDSA, edPubKey, tok)
		if err != nil {
			b.Fatal(err)
		}
		var claims katarasClaims
		if err := verifiedToken.Claims(&claims); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEdDSA_GolangJWT(b *testing.B) {
	now := time.Now().Unix()
	token := golangjwt.NewWithClaims(golangjwt.SigningMethodEdDSA, standardClaims{
		Username: "golden_ember_1",
		RegisteredClaims: golangjwt.RegisteredClaims{
			Subject:   "12345",
			IssuedAt:  golangjwt.NewNumericDate(time.Unix(now, 0)),
			ExpiresAt: golangjwt.NewNumericDate(time.Unix(now+3600, 0)),
		},
	})
	tokenString, err := token.SignedString(edPrivKey)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		parsed, err := golangjwt.ParseWithClaims(tokenString, &standardClaims{}, func(t *golangjwt.Token) (interface{}, error) {
			return edPubKey, nil
		})
		if err != nil || !parsed.Valid {
			b.Fatal(err)
		}
	}
}

func BenchmarkEdDSA_JWX(b *testing.B) {
	now := time.Now().Unix()
	tokObj, err := jwxjwt.NewBuilder().
		Subject("12345").
		Claim("username", "golden_ember_1").
		IssuedAt(time.Unix(now, 0)).
		Expiration(time.Unix(now+3600, 0)).
		Build()
	if err != nil {
		b.Fatal(err)
	}
	signed, err := jwxjwt.Sign(tokObj, jwxjwt.WithKey(jwa.EdDSA, edPrivKey))
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tokParsed, err := jwxjwt.Parse(signed, jwxjwt.WithKey(jwa.EdDSA, edPubKey), jwxjwt.WithValidate(true))
		if err != nil || tokParsed == nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEdDSA_CristalHQ(b *testing.B) {
	signer, err := cristaljwt.NewSignerEdDSA(edPrivKey)
	if err != nil {
		b.Fatal(err)
	}
	verifier, err := cristaljwt.NewVerifierEdDSA(edPubKey)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	nowTime := time.Unix(now, 0)
	checkTime := time.Unix(now+1, 0)
	tok, err := cristaljwt.NewBuilder(signer).Build(cristalClaims{
		Username: "golden_ember_1",
		RegisteredClaims: cristaljwt.RegisteredClaims{
			Subject:   "12345",
			IssuedAt:  cristaljwt.NewNumericDate(nowTime),
			ExpiresAt: cristaljwt.NewNumericDate(time.Unix(now+3600, 0)),
		},
	})
	if err != nil {
		b.Fatal(err)
	}
	raw := tok.Bytes()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var claims cristalClaims
		if err := cristaljwt.ParseClaims(raw, verifier, &claims); err != nil {
			b.Fatal(err)
		}
		if !claims.IsValidAt(checkTime) {
			b.Fatal("token invalid")
		}
	}
}

func BenchmarkEdDSA_Pascaldekloe(b *testing.B) {
	now := time.Now().Unix()
	nowTime := time.Unix(now, 0)
	c := pascaljwt.Claims{
		Registered: pascaljwt.Registered{
			Subject: "12345",
			Issued:  pascaljwt.NewNumericTime(nowTime),
			Expires: pascaljwt.NewNumericTime(time.Unix(now+3600, 0)),
		},
		Set: map[string]interface{}{"username": "golden_ember_1"},
	}
	raw, err := c.EdDSASign(edPrivKey)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		claims, err := pascaljwt.EdDSACheck(raw, edPubKey)
		if err != nil {
			b.Fatal(err)
		}
		if !claims.Valid(nowTime) {
			b.Fatal("token invalid")
		}
	}
}

func BenchmarkEdDSA_GoJose(b *testing.B) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: edPrivKey}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	nowTime := time.Unix(now, 0)
	tokStr, err := josejwt.Signed(signer).Claims(joseClaims{
		Username: "golden_ember_1",
		Claims: josejwt.Claims{
			Subject:  "12345",
			IssuedAt: josejwt.NewNumericDate(nowTime),
			Expiry:   josejwt.NewNumericDate(time.Unix(now+3600, 0)),
		},
	}).Serialize()
	if err != nil {
		b.Fatal(err)
	}
	algs := []jose.SignatureAlgorithm{jose.EdDSA}
	expected := josejwt.Expected{Time: nowTime}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		parsed, err := josejwt.ParseSigned(tokStr, algs)
		if err != nil {
			b.Fatal(err)
		}
		var claims joseClaims
		if err := parsed.Claims(edPubKey, &claims); err != nil {
			b.Fatal(err)
		}
		if err := claims.Validate(expected); err != nil {
			b.Fatal(err)
		}
	}
}

// ---------------------------------------------------------------------------
// 7. ES256 (ECDSA P-256) Benchmarks (zerojwt/v2 vs competitors)
// ---------------------------------------------------------------------------

func BenchmarkES256_ZeroJWT_V2(b *testing.B) {
	v, err := zerojwt.NewES256Verifier(ecPubKey, ecPrivKey)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	tok, err := v.SignClaims(nil, zerojwt.StandardClaims{
		Subject:   "12345",
		Username:  "golden_ember_1",
		IssuedAt:  now,
		ExpiresAt: now + 3600,
	})
	if err != nil {
		b.Fatal(err)
	}
	var claims zerojwt.Claims
	st := v.NewScratch()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := v.VerifyWithScratch(tok, now, &claims, st); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkES256_Kataras(b *testing.B) {
	now := time.Now().Unix()
	tok, err := katarasjwt.Sign(katarasjwt.ES256, ecPrivKey, katarasClaims{
		Sub:      "12345",
		Username: "golden_ember_1",
		Iat:      now,
		Exp:      now + 3600,
	})
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		verifiedToken, err := katarasjwt.Verify(katarasjwt.ES256, ecPubKey, tok)
		if err != nil {
			b.Fatal(err)
		}
		var claims katarasClaims
		if err := verifiedToken.Claims(&claims); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkES256_GolangJWT(b *testing.B) {
	now := time.Now().Unix()
	token := golangjwt.NewWithClaims(golangjwt.SigningMethodES256, standardClaims{
		Username: "golden_ember_1",
		RegisteredClaims: golangjwt.RegisteredClaims{
			Subject:   "12345",
			IssuedAt:  golangjwt.NewNumericDate(time.Unix(now, 0)),
			ExpiresAt: golangjwt.NewNumericDate(time.Unix(now+3600, 0)),
		},
	})
	tokenString, err := token.SignedString(ecPrivKey)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		parsed, err := golangjwt.ParseWithClaims(tokenString, &standardClaims{}, func(t *golangjwt.Token) (interface{}, error) {
			return ecPubKey, nil
		})
		if err != nil || !parsed.Valid {
			b.Fatal(err)
		}
	}
}

func BenchmarkES256_JWX(b *testing.B) {
	now := time.Now().Unix()
	tokObj, err := jwxjwt.NewBuilder().
		Subject("12345").
		Claim("username", "golden_ember_1").
		IssuedAt(time.Unix(now, 0)).
		Expiration(time.Unix(now+3600, 0)).
		Build()
	if err != nil {
		b.Fatal(err)
	}
	signed, err := jwxjwt.Sign(tokObj, jwxjwt.WithKey(jwa.ES256, ecPrivKey))
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tokParsed, err := jwxjwt.Parse(signed, jwxjwt.WithKey(jwa.ES256, ecPubKey), jwxjwt.WithValidate(true))
		if err != nil || tokParsed == nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkES256_CristalHQ(b *testing.B) {
	signer, err := cristaljwt.NewSignerES(cristaljwt.ES256, ecPrivKey)
	if err != nil {
		b.Fatal(err)
	}
	verifier, err := cristaljwt.NewVerifierES(cristaljwt.ES256, ecPubKey)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	nowTime := time.Unix(now, 0)
	checkTime := time.Unix(now+1, 0)
	tok, err := cristaljwt.NewBuilder(signer).Build(cristalClaims{
		Username: "golden_ember_1",
		RegisteredClaims: cristaljwt.RegisteredClaims{
			Subject:   "12345",
			IssuedAt:  cristaljwt.NewNumericDate(nowTime),
			ExpiresAt: cristaljwt.NewNumericDate(time.Unix(now+3600, 0)),
		},
	})
	if err != nil {
		b.Fatal(err)
	}
	raw := tok.Bytes()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var claims cristalClaims
		if err := cristaljwt.ParseClaims(raw, verifier, &claims); err != nil {
			b.Fatal(err)
		}
		if !claims.IsValidAt(checkTime) {
			b.Fatal("token invalid")
		}
	}
}

func BenchmarkES256_Pascaldekloe(b *testing.B) {
	now := time.Now().Unix()
	nowTime := time.Unix(now, 0)
	c := pascaljwt.Claims{
		Registered: pascaljwt.Registered{
			Subject: "12345",
			Issued:  pascaljwt.NewNumericTime(nowTime),
			Expires: pascaljwt.NewNumericTime(time.Unix(now+3600, 0)),
		},
		Set: map[string]interface{}{"username": "golden_ember_1"},
	}
	raw, err := c.ECDSASign(pascaljwt.ES256, ecPrivKey)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		claims, err := pascaljwt.ECDSACheck(raw, ecPubKey)
		if err != nil {
			b.Fatal(err)
		}
		if !claims.Valid(nowTime) {
			b.Fatal("token invalid")
		}
	}
}

func BenchmarkES256_GoJose(b *testing.B) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: ecPrivKey}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	nowTime := time.Unix(now, 0)
	tokStr, err := josejwt.Signed(signer).Claims(joseClaims{
		Username: "golden_ember_1",
		Claims: josejwt.Claims{
			Subject:  "12345",
			IssuedAt: josejwt.NewNumericDate(nowTime),
			Expiry:   josejwt.NewNumericDate(time.Unix(now+3600, 0)),
		},
	}).Serialize()
	if err != nil {
		b.Fatal(err)
	}
	algs := []jose.SignatureAlgorithm{jose.ES256}
	expected := josejwt.Expected{Time: nowTime}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		parsed, err := josejwt.ParseSigned(tokStr, algs)
		if err != nil {
			b.Fatal(err)
		}
		var claims joseClaims
		if err := parsed.Claims(ecPubKey, &claims); err != nil {
			b.Fatal(err)
		}
		if err := claims.Validate(expected); err != nil {
			b.Fatal(err)
		}
	}
}
