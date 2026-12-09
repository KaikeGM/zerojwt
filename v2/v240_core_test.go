package zerojwt

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
	"unsafe"
)

func signRawHS256(secret, hdrJSON, payloadJSON []byte) []byte {
	enc := base64.RawURLEncoding
	v, _ := New(secret, Options{AllowMissingExp: true})
	st := v.NewScratch()
	h := enc.EncodeToString(hdrJSON)
	p := enc.EncodeToString(payloadJSON)
	signingInput := []byte(h + "." + p)
	st.mac.Reset()
	_, _ = st.mac.Write(signingInput)
	sig := enc.EncodeToString(st.mac.Sum(nil))
	return []byte(h + "." + p + "." + sig)
}

func TestV240_EscapedKeyBypassAndStrictGrammar(t *testing.T) {
	secret := bytes.Repeat([]byte("k"), 32)
	now := int64(1700000000)

	v, err := New(secret, Options{
		ExpectedIssuer:   "issuer-a",
		ExpectedAudience: "aud-a",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Escaped header keys must NOT bypass crit, alg, typ, or kid checks
	hdrCases := []struct {
		name string
		hdr  string
		want error
	}{
		{"escaped crit", `{"alg":"HS256","\u0063rit":["exp"]}`, ErrInvalidHeader},
		{"escaped duplicate alg", `{"alg":"HS256","\u0061lg":"none"}`, ErrInvalidHeader},
		{"escaped bad typ", `{"alg":"HS256","\u0074yp":"evil"}`, ErrInvalidHeader},
		{"escaped kid", `{"alg":"HS256","\u006bid":"unknown"}`, ErrUnknownKeyID},
	}
	validPayload := []byte(`{"sub":"alice","iss":"issuer-a","aud":"aud-a","exp":1700003600}`)
	for _, tc := range hdrCases {
		tok := signRawHS256(secret, []byte(tc.hdr), validPayload)
		var c Claims
		if err := v.Verify(tok, now, &c); !errors.Is(err, tc.want) {
			t.Fatalf("%s: expected %v, got %v", tc.name, tc.want, err)
		}
	}

	// 2. Escaped payload keys must NOT bypass nbf, exp, iat, iss, aud, or duplicate checks
	payloadCases := []struct {
		name    string
		payload string
		want    error
	}{
		{"escaped nbf future", `{"sub":"alice","iss":"issuer-a","aud":"aud-a","exp":1700003600,"\u006ebf":1700001000}`, ErrTokenNotValidYet},
		{"escaped duplicate exp", `{"sub":"alice","iss":"issuer-a","aud":"aud-a","exp":1700003600,"\u0065xp":1700003600}`, ErrInvalidPayload},
		{"escaped bad iat", `{"sub":"alice","iss":"issuer-a","aud":"aud-a","exp":1700003600,"\u0069at":"bad"}`, ErrInvalidPayload},
		{"escaped wrong iss", `{"sub":"alice","\u0069ss":"wrong","aud":"aud-a","exp":1700003600}`, ErrInvalidIssuer},
		{"escaped wrong aud", `{"sub":"alice","iss":"issuer-a","\u0061ud":"wrong","exp":1700003600}`, ErrInvalidAudience},
		{"missing comma payload", `{"sub":"alice" "iss":"issuer-a","aud":"aud-a","exp":1700003600}`, ErrInvalidPayload},
		{"double comma payload", `{"sub":"alice",,"iss":"issuer-a","aud":"aud-a","exp":1700003600}`, ErrInvalidPayload},
		{"leading comma payload", `{,"sub":"alice","iss":"issuer-a","aud":"aud-a","exp":1700003600}`, ErrInvalidPayload},
		{"trailing comma payload", `{"sub":"alice","iss":"issuer-a","aud":"aud-a","exp":1700003600,}`, ErrInvalidPayload},
		{"aud array missing comma", `{"sub":"alice","iss":"issuer-a","aud":["aud-a" "aud-b"],"exp":1700003600}`, ErrInvalidPayload},
		{"aud array leading comma", `{"sub":"alice","iss":"issuer-a","aud":[,"aud-a"],"exp":1700003600}`, ErrInvalidPayload},
		{"aud array double comma", `{"sub":"alice","iss":"issuer-a","aud":["aud-a",,"aud-b"],"exp":1700003600}`, ErrInvalidPayload},
		{"aud array trailing comma", `{"sub":"alice","iss":"issuer-a","aud":["aud-a",],"exp":1700003600}`, ErrInvalidPayload},
	}
	validHdr := []byte(`{"alg":"HS256","typ":"JWT"}`)
	for _, tc := range payloadCases {
		tok := signRawHS256(secret, validHdr, []byte(tc.payload))
		var c Claims
		if err := v.Verify(tok, now, &c); !errors.Is(err, tc.want) {
			t.Fatalf("Verify %s: expected %v, got %v", tc.name, tc.want, err)
		}
		if err := v.VerifyAndIterate(tok, now, func(_, _ []byte, _ bool) bool { return true }); !errors.Is(err, tc.want) {
			t.Fatalf("VerifyAndIterate %s: expected %v, got %v", tc.name, tc.want, err)
		}
	}

	// 3. VerifyAndIterate aligned checks for iat/sub/jti (type, duplicate, empty)
	vSimple, _ := New(secret)
	iterBadPayloads := []string{
		`{"sub":"alice","exp":1700003600,"iat":"str"}`,
		`{"sub":"alice","exp":1700003600,"iat":1e309}`,
		`{"sub":"alice","exp":1700003600,"iat":1,"iat":2}`,
		`{"sub":123,"exp":1700003600}`,
		`{"sub":"","exp":1700003600}`,
		`{"sub":"a","sub":"b","exp":1700003600}`,
		`{"sub":"a","jti":123,"exp":1700003600}`,
		`{"sub":"a","jti":"1","jti":"2","exp":1700003600}`,
	}
	for _, pl := range iterBadPayloads {
		tok := signRawHS256(secret, validHdr, []byte(pl))
		if err := vSimple.VerifyAndIterate(tok, now, func(_, _ []byte, _ bool) bool { return true }); !errors.Is(err, ErrInvalidPayload) {
			t.Fatalf("VerifyAndIterate(%s): expected ErrInvalidPayload, got %v", pl, err)
		}
	}
	// Valid iat/sub/jti in VerifyAndIterate
	okTok := signRawHS256(secret, validHdr, []byte(`{"sub":"alice","jti":"id-1","iat":1700000000,"exp":1700003600}`))
	if err := vSimple.VerifyAndIterate(okTok, now, func(_, _ []byte, _ bool) bool { return true }); err != nil {
		t.Fatalf("VerifyAndIterate valid failed: %v", err)
	}
}

func TestV240_EqualJSONStringEscapedLargeAndAllEscapes(t *testing.T) {
	// Test all JSON escapes + surrogate pair + >1024B escaped string (no truncation)
	raw := []byte(`\"\\\/\b\f\n\r\t\u0041\uD83D\uDE00` + strings.Repeat("x", 1100))
	expected := []byte("\"\\/\b\f\n\r\tA😀" + strings.Repeat("x", 1100))
	if !equalJSONStringEscaped(raw, expected) {
		t.Fatal("expected equalJSONStringEscaped to match all escapes and >1024B payload")
	}
	// Mismatch cases for full branch coverage
	if equalJSONStringEscaped([]byte(`\"`), []byte(`x`)) {
		t.Fatal("expected mismatch on escaped single char")
	}
	if equalJSONStringEscaped([]byte(`\u0041`), []byte(`B`)) {
		t.Fatal("expected mismatch on unicode escape")
	}
	if equalJSONStringEscaped([]byte(`abc`), []byte(`ab`)) {
		t.Fatal("expected mismatch on shorter expected")
	}
	if equalJSONStringEscaped([]byte(`ab`), []byte(`abc`)) {
		t.Fatal("expected mismatch on longer expected")
	}
}

func TestV240_ParseJSONNumberAndNumericDateHardening(t *testing.T) {
	// Leading zeros rejected
	for _, bad := range []string{"01", "-01", "1e309", "1e99999999999999999999", "10e308", "1e", "1e+", "1.", "abc"} {
		if _, ok := ParseNumeric([]byte(bad)); ok {
			t.Fatalf("expected ParseNumeric(%q) to fail", bad)
		}
	}
	// Valid numbers including >18-digit integer, long fraction, underflow exponent, 0 with huge exp
	validCases := []struct {
		in   string
		want float64
	}{
		{"0", 0},
		{"-0", 0},
		{"1700000000.5", 1700000000.5},
		{"1.12345678901234567890123", 1.1234567890123456},
		{"100000000000000000000", 1e20},
		{"1e-400", 0},
		{"0e9999", 0},
		{"1.5e2", 150},
		{"1.5e-2", 0.015},
	}
	for _, tc := range validCases {
		got, ok := ParseNumeric([]byte(tc.in))
		if !ok {
			t.Fatalf("expected ParseNumeric(%q) to succeed", tc.in)
		}
		if tc.want == 0 && got != 0 {
			t.Fatalf("ParseNumeric(%q) = %v, want 0", tc.in, got)
		}
	}

	// Out-of-range NumericDate rejected by parseNumericDate
	if _, _, _, ok := parseNumericDate([]byte("1e20")); ok {
		t.Fatal("expected 1e20 to fail parseNumericDate int64 range check")
	}
	if _, _, _, ok := parseNumericDate([]byte("-1e20")); ok {
		t.Fatal("expected -1e20 to fail parseNumericDate int64 range check")
	}

	// Fractional exp & nbf in Verify and VerifyAndIterate
	secret := bytes.Repeat([]byte("n"), 32)
	v, _ := New(secret)
	hdr := []byte(`{"alg":"HS256","typ":"JWT"}`)
	tokFracOK := signRawHS256(secret, hdr, []byte(`{"sub":"u","nbf":1700000000.0,"exp":1700000000.5}`))
	var c Claims
	if err := v.Verify(tokFracOK, 1700000000, &c); err != nil {
		t.Fatalf("fractional valid token failed: %v", err)
	}
	if err := v.Verify(tokFracOK, 1700000001, &c); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired for fractional exp, got %v", err)
	}
	tokFracNbf := signRawHS256(secret, hdr, []byte(`{"sub":"u","nbf":1700000000.5,"exp":1700003600}`))
	if err := v.Verify(tokFracNbf, 1700000000, &c); !errors.Is(err, ErrTokenNotValidYet) {
		t.Fatalf("expected ErrTokenNotValidYet for fractional nbf, got %v", err)
	}
	if err := v.VerifyAndIterate(tokFracNbf, 1700000000, func(_, _ []byte, _ bool) bool { return true }); !errors.Is(err, ErrTokenNotValidYet) {
		t.Fatalf("expected ErrTokenNotValidYet in VerifyAndIterate for fractional nbf, got %v", err)
	}

	// Negative Leeway rejected
	if _, err := New(secret, Options{Leeway: -5 * time.Second}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for negative Leeway, got %v", err)
	}
}

func TestV240_RSAExtendedAndPSS(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub := &priv.PublicKey
	now := int64(1700000000)
	sc := StandardClaims{Subject: "rsa-user", IssuedAt: now, ExpiresAt: now + 3600}

	constructors := []struct {
		alg Algorithm
		fn  func(*rsa.PublicKey, *rsa.PrivateKey, ...Options) (*Verifier, error)
	}{
		{AlgRS384, NewRS384Verifier},
		{AlgRS512, NewRS512Verifier},
		{AlgPS256, NewPS256Verifier},
		{AlgPS384, NewPS384Verifier},
		{AlgPS512, NewPS512Verifier},
	}

	var verifiers []*Verifier
	var tokens [][]byte
	for _, tc := range constructors {
		v, err := tc.fn(pub, priv)
		if err != nil {
			t.Fatalf("%s New failed: %v", tc.alg, err)
		}
		if !v.CanSign() {
			t.Fatalf("%s expected CanSign() == true", tc.alg)
		}
		tok, err := v.SignClaims(nil, sc)
		if err != nil {
			t.Fatalf("%s SignClaims failed: %v", tc.alg, err)
		}
		var c Claims
		if err := v.Verify(tok, now, &c); err != nil {
			t.Fatalf("%s Verify failed: %v", tc.alg, err)
		}
		if string(c.Subject()) != "rsa-user" {
			t.Fatalf("%s unexpected subject %q", tc.alg, c.Subject())
		}
		// VerifySplit
		cut := len(tok) / 2
		if err := v.VerifySplit(tok[:cut], tok[cut:], now, &c); err != nil {
			t.Fatalf("%s VerifySplit failed: %v", tc.alg, err)
		}
		// SignToIOV
		var iov [2][]byte
		if err := v.SignClaimsToIOV(make([]byte, 0, 1024), sc, &iov); err != nil {
			t.Fatalf("%s SignClaimsToIOV failed: %v", tc.alg, err)
		}
		joined := append(append([]byte(nil), iov[0]...), iov[1]...)
		if err := v.Verify(joined, now, &c); err != nil {
			t.Fatalf("%s Verify(IOV) failed: %v", tc.alg, err)
		}
		// Tampered signature rejected
		badTok := append([]byte(nil), tok...)
		badTok[len(badTok)-2] ^= 0xFF
		if err := v.Verify(badTok, now, &c); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("%s expected ErrInvalidSignature, got %v", tc.alg, err)
		}
		if err := v.VerifySplit(badTok[:cut], badTok[cut:], now, &c); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("%s VerifySplit expected ErrInvalidSignature, got %v", tc.alg, err)
		}

		verifiers = append(verifiers, v)
		tokens = append(tokens, tok)
	}

	// Cross-algorithm rejection: RS384 token must fail PS256 verifier
	var c Claims
	if err := verifiers[2].Verify(tokens[0], now, &c); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("expected ErrInvalidHeader on cross-alg verify, got %v", err)
	}
}

func TestV240_ExpectedTypeRFC9068(t *testing.T) {
	secret := bytes.Repeat([]byte("t"), 32)
	now := int64(1700000000)

	// Invalid ExpectedType ("application/" alone)
	if _, err := New(secret, Options{ExpectedType: "application/"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for empty normalized ExpectedType, got %v", err)
	}

	vAT, err := New(secret, Options{ExpectedType: "application/AT+JWT"})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := vAT.SignClaims(nil, StandardClaims{Subject: "u1", ExpiresAt: now + 3600})
	if err != nil {
		t.Fatal(err)
	}
	var c Claims
	if err := vAT.Verify(tok, now, &c); err != nil {
		t.Fatalf("Verify at+jwt failed: %v", err)
	}

	// Verify case-insensitive & with/without application/ prefix
	payload := []byte(`{"sub":"u1","exp":1700003600}`)
	for _, hdr := range []string{
		`{"alg":"HS256","typ":"at+jwt"}`,
		`{"alg":"HS256","typ":"AT+JWT"}`,
		`{"alg":"HS256","typ":"application/at+jwt"}`,
		`{"alg":"HS256","typ":"APPLICATION/AT+JWT"}`,
	} {
		rawTok := signRawHS256(secret, []byte(hdr), payload)
		if err := vAT.Verify(rawTok, now, &c); err != nil {
			t.Fatalf("ExpectedType should accept %s, got %v", hdr, err)
		}
	}

	// Missing typ, wrong typ, wrong application/ prefix rejected
	for _, hdr := range []string{
		`{"alg":"HS256"}`,
		`{"alg":"HS256","typ":"JWT"}`,
		`{"alg":"HS256","typ":"application/jwt"}`,
		`{"alg":"HS256","typ":"logout+jwt"}`,
		`{"alg":"HS256","typ":"custom-media+jwt"}`,
		`{"alg":"HS256","typ":"application/at+jwx"}`,
	} {
		rawTok := signRawHS256(secret, []byte(hdr), payload)
		if err := vAT.Verify(rawTok, now, &c); !errors.Is(err, ErrInvalidHeader) {
			t.Fatalf("ExpectedType should reject %s with ErrInvalidHeader, got %v", hdr, err)
		}
	}

	// Default verifier (ExpectedType == "") accepts application/jwt and rejects at+jwt
	vDef, _ := New(secret)
	appJwtTok := signRawHS256(secret, []byte(`{"alg":"HS256","typ":"application/jwt"}`), payload)
	if err := vDef.Verify(appJwtTok, now, &c); err != nil {
		t.Fatalf("default verifier should accept application/jwt, got %v", err)
	}
	atTok := signRawHS256(secret, []byte(`{"alg":"HS256","typ":"at+jwt"}`), payload)
	if err := vDef.Verify(atTok, now, &c); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("default verifier should reject at+jwt, got %v", err)
	}

	// Combined ExpectedType + ActiveKeyID
	vKidAT, err := New(secret, Options{
		ExpectedType: "at+jwt",
		ActiveKeyID:  "k1",
		Keys:         []Key{{ID: "k1", Secret: secret}},
	})
	if err != nil {
		t.Fatal(err)
	}
	kidTok, err := vKidAT.SignClaims(nil, StandardClaims{Subject: "u1", ExpiresAt: now + 3600})
	if err != nil {
		t.Fatal(err)
	}
	if err := vKidAT.Verify(kidTok, now, &c); err != nil {
		t.Fatalf("Verify ExpectedType+ActiveKeyID failed: %v", err)
	}
}

func TestV240_JWKSAlgBindingAndMixedFiltering(t *testing.T) {
	sec256 := bytes.Repeat([]byte("a"), 32)
	sec512 := bytes.Repeat([]byte("b"), 64)

	// 1. validateKeysList rejects mismatched Key.Algorithm
	if _, err := New(nil, Options{
		Algorithm: AlgHS256,
		Keys:      []Key{{ID: "k1", Algorithm: AlgHS512, Secret: sec512}},
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for mismatched Key.Algorithm, got %v", err)
	}

	// 2. Build a mixed-algorithm JWKS with oct(HS256), oct(HS512), OKP(EdDSA), EC(P-256/P-384/P-521), RSA(PS256)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	ec256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ec384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ec521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)

	b64 := base64.RawURLEncoding.EncodeToString
	mixedJWKS := []byte(fmt.Sprintf(`{
		"keys": [
			{"kty":"oct","kid":"hs256","alg":"HS256","k":"%s"},
			{"kty":"oct","kid":"hs512","alg":"HS512","k":"%s"},
			{"kty":"OKP","crv":"Ed25519","kid":"ed1","alg":"EdDSA","x":"%s"},
			{"kty":"EC","crv":"P-256","kid":"ec256","alg":"ES256","x":"%s","y":"%s"},
			{"kty":"EC","crv":"P-384","kid":"ec384","alg":"ES384","x":"%s","y":"%s"},
			{"kty":"EC","crv":"P-521","kid":"ec521","alg":"ES512","x":"%s","y":"%s"},
			{"kty":"RSA","kid":"ps256","alg":"PS256","n":"%s","e":"%s"}
		]
	}`,
		b64(sec256), b64(sec512), b64(edPub),
		b64(ec256.X.FillBytes(make([]byte, 32))), b64(ec256.Y.FillBytes(make([]byte, 32))),
		b64(ec384.X.FillBytes(make([]byte, 48))), b64(ec384.Y.FillBytes(make([]byte, 48))),
		b64(ec521.X.FillBytes(make([]byte, 66))), b64(ec521.Y.FillBytes(make([]byte, 66))),
		b64(rsaPriv.N.Bytes()), b64(big.NewInt(int64(rsaPriv.E)).Bytes()),
	))

	// UpdateKeysFromJWKS filters cleanly for every verifier type!
	vHS256, _ := New(sec256)
	if err := vHS256.UpdateKeysFromJWKS(mixedJWKS); err != nil {
		t.Fatalf("HS256 UpdateKeysFromJWKS failed: %v", err)
	}
	vEd, _ := NewEd25519Verifier(edPub, nil)
	if err := vEd.UpdateKeysFromJWKS(mixedJWKS); err != nil {
		t.Fatalf("EdDSA UpdateKeysFromJWKS failed: %v", err)
	}
	vES256, _ := NewES256Verifier(&ec256.PublicKey, nil)
	if err := vES256.UpdateKeysFromJWKS(mixedJWKS); err != nil {
		t.Fatalf("ES256 UpdateKeysFromJWKS failed: %v", err)
	}
	vES384, _ := NewES384Verifier(&ec384.PublicKey, nil)
	if err := vES384.UpdateKeysFromJWKS(mixedJWKS); err != nil {
		t.Fatalf("ES384 UpdateKeysFromJWKS failed: %v", err)
	}
	vES512, _ := NewES512Verifier(&ec521.PublicKey, nil)
	if err := vES512.UpdateKeysFromJWKS(mixedJWKS); err != nil {
		t.Fatalf("ES512 UpdateKeysFromJWKS failed: %v", err)
	}
	vPS256, _ := NewPS256Verifier(&rsaPriv.PublicKey, nil)
	if err := vPS256.UpdateKeysFromJWKS(mixedJWKS); err != nil {
		t.Fatalf("PS256 UpdateKeysFromJWKS failed: %v", err)
	}

	// Fail closed when zero compatible keys match (e.g., RS256 verifier against JWKS that only has PS256 RSA key)
	vRS256, _ := NewRS256Verifier(&rsaPriv.PublicKey, nil)
	if err := vRS256.UpdateKeysFromJWKS(mixedJWKS); !errors.Is(err, ErrInvalidJWKS) {
		t.Fatalf("expected ErrInvalidJWKS when 0 compatible keys match, got %v", err)
	}

	// 3. ParseJWKS strict JSON & escaped key checks
	badJWKS := []string{
		`{"keys":[{"kty":"oct","kid":"k1","k":"` + b64(sec256) + `", GARBAGE}]}`,
		`{"keys":[{"kty":"oct","kid":"k1","k":"` + b64(sec256) + `"} {"kty":"oct","kid":"k2","k":"` + b64(sec256) + `"}]}`,
		`{"keys":[{"kty":"oct","kid":"k1","k":"` + b64(sec256) + `",}]}`,
		`{"keys":[{"kty":"oct","kid":"k1","k":"` + b64(sec256) + `","\u0075se":"enc"}]}`,
		`{"keys":[{"kty":"oct","kid":"k1","k":"` + b64(sec256) + `","key_ops":["verify" "sign"]}]}`,
	}
	for _, j := range badJWKS {
		if _, err := ParseJWKS([]byte(j)); !errors.Is(err, ErrInvalidJWKS) {
			t.Fatalf("expected ErrInvalidJWKS for %s, got %v", j, err)
		}
	}
}

func TestV240_WorkerScratchGroupPaddingAndInPlaceInit(t *testing.T) {
	if sz := unsafe.Sizeof(PaddedScratch{}); sz%64 != 0 {
		t.Fatalf("PaddedScratch size %d is not a multiple of 64 bytes", sz)
	}
	secret := bytes.Repeat([]byte("w"), 32)
	v, _ := New(secret)
	g := NewWorkerScratchGroup(v, 4)
	for i := 0; i < 4; i++ {
		st := g.For(i)
		if &st.hdrBuf[0] != &st.hdrArr[0] {
			t.Fatalf("worker %d hdrBuf does not point to inline hdrArr (double allocation bug)", i)
		}
		if &st.payloadBuf[0] != &st.payloadArr[0] {
			t.Fatalf("worker %d payloadBuf does not point to inline payloadArr (double allocation bug)", i)
		}
	}

	// Direct defense-in-depth unit checks for nextArrayElementStrict
	if _, _, _, ok := nextArrayElementStrict([]byte(`"b"`), false); ok {
		t.Fatal("expected missing comma rejection")
	}
	if _, _, _, ok := nextArrayElementStrict([]byte(`,`), false); ok {
		t.Fatal("expected trailing comma rejection")
	}
	if _, _, _, ok := nextArrayElementStrict([]byte(`,"a"`), true); ok {
		t.Fatal("expected leading comma rejection")
	}
}
