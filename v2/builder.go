package zerojwt

import (
	"math"
	"strconv"
)

// SignBuilder is a stack-allocated, zero-allocation fluent builder for constructing
// and signing JWT tokens with arbitrary custom claims.
type SignBuilder struct {
	v        *Verifier
	st       *Scratch
	dst      []byte
	buf      []byte
	start    int
	hasExp   bool
	owned    bool
	overflow bool
	invalid  bool
}

// NewSigner creates a fluent SignBuilder backed by the Verifier's Scratch pool.
// Calling Sign() automatically releases the internal Scratch back to the pool.
func (v *Verifier) NewSigner(dst []byte) SignBuilder {
	st := v.pool.Get().(*Scratch)
	b := st.payloadBuf[:0]
	b = append(b, '{')
	return SignBuilder{
		v:     v,
		st:    st,
		dst:   dst,
		buf:   b,
		start: len(dst),
		owned: true,
	}
}

// NewSignerWithScratch creates a fluent SignBuilder using a caller-supplied Scratch
// (ideal for single-threaded event loops like gnet).
func (v *Verifier) NewSignerWithScratch(dst []byte, st *Scratch) SignBuilder {
	b := st.payloadBuf[:0]
	b = append(b, '{')
	return SignBuilder{
		v:     v,
		st:    st,
		dst:   dst,
		buf:   b,
		start: len(dst),
		owned: false,
	}
}

func escapedJSONLen[S StringLike](s S) int {
	n := 2 + len(s)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escapeLut[c] {
			if c == '"' || c == '\\' || c == '\n' || c == '\r' || c == '\t' {
				n++
			} else {
				n += 5
			}
		}
	}
	return n
}

func (b *SignBuilder) checkKeySpace(key string, valLen int) bool {
	if b.overflow || b.st == nil {
		b.overflow = true
		return false
	}
	comma := 0
	if len(b.buf) > 1 {
		comma = 1
	}
	rem := len(b.st.payloadBuf) - 1 - len(b.buf) - comma - 1 - valLen
	if len(key)+2 > rem {
		b.overflow = true
		return false
	}
	if 6*len(key)+2 <= rem {
		return true
	}
	if escapedJSONLen(key) > rem {
		b.overflow = true
		return false
	}
	return true
}

func checkKeyValSpace[S StringLike](b *SignBuilder, key string, val S) bool {
	if b.overflow || b.st == nil {
		b.overflow = true
		return false
	}
	comma := 0
	if len(b.buf) > 1 {
		comma = 1
	}
	rem := len(b.st.payloadBuf) - 1 - len(b.buf) - comma - 1
	if len(key)+2+len(val)+2 > rem {
		b.overflow = true
		return false
	}
	if 6*len(key)+2+6*len(val)+2 <= rem {
		return true
	}
	if escapedJSONLen(key)+escapedJSONLen(val) > rem {
		b.overflow = true
		return false
	}
	return true
}

func (b *SignBuilder) appendKey(key string) {
	if len(b.buf) > 1 {
		b.buf = append(b.buf, ',')
	}
	b.buf = AppendEscapedJSON(b.buf, key)
	b.buf = append(b.buf, ':')
}

// SetSubject appends the standard "sub" claim from a string with 0 allocs.
func (b *SignBuilder) SetSubject(sub string) *SignBuilder {
	return b.SetClaimString("sub", sub)
}

// SetSubjectBytes appends the standard "sub" claim from a byte slice with 0 allocs.
func (b *SignBuilder) SetSubjectBytes(sub []byte) *SignBuilder {
	return b.SetClaimBytes("sub", sub)
}

// SetUsername appends the "username" claim from a string.
func (b *SignBuilder) SetUsername(username string) *SignBuilder {
	return b.SetClaimString("username", username)
}

// SetUsernameBytes appends the "username" claim from a byte slice.
func (b *SignBuilder) SetUsernameBytes(username []byte) *SignBuilder {
	return b.SetClaimBytes("username", username)
}

// SetIssuer appends the standard "iss" claim from a string.
func (b *SignBuilder) SetIssuer(iss string) *SignBuilder {
	return b.SetClaimString("iss", iss)
}

// SetIssuerBytes appends the standard "iss" claim from a byte slice.
func (b *SignBuilder) SetIssuerBytes(iss []byte) *SignBuilder {
	return b.SetClaimBytes("iss", iss)
}

// SetAudience appends the standard "aud" claim from a string.
func (b *SignBuilder) SetAudience(aud string) *SignBuilder {
	return b.SetClaimString("aud", aud)
}

// SetAudienceBytes appends the standard "aud" claim from a byte slice.
func (b *SignBuilder) SetAudienceBytes(aud []byte) *SignBuilder {
	return b.SetClaimBytes("aud", aud)
}

// SetAudiences appends the standard "aud" claim as a JSON string array per RFC 7519 §4.1.3.
func (b *SignBuilder) SetAudiences(auds ...string) *SignBuilder {
	return b.SetClaimStrings("aud", auds)
}

// SetJTI appends the standard "jti" (JWT ID) claim from a string.
func (b *SignBuilder) SetJTI(jti string) *SignBuilder {
	return b.SetClaimString("jti", jti)
}

// SetJTIBytes appends the standard "jti" (JWT ID) claim from a byte slice.
func (b *SignBuilder) SetJTIBytes(jti []byte) *SignBuilder {
	return b.SetClaimBytes("jti", jti)
}

// SetIssuedAt appends the standard "iat" claim (Unix seconds).
func (b *SignBuilder) SetIssuedAt(iat int64) *SignBuilder {
	return b.SetClaimInt("iat", iat)
}

// SetExpiresAt appends the standard "exp" claim (Unix seconds).
func (b *SignBuilder) SetExpiresAt(exp int64) *SignBuilder {
	b.hasExp = true
	return b.SetClaimInt("exp", exp)
}

// SetNotBefore appends the standard "nbf" claim (Unix seconds).
func (b *SignBuilder) SetNotBefore(nbf int64) *SignBuilder {
	return b.SetClaimInt("nbf", nbf)
}

// SetClaimBytes appends a custom string claim from a byte slice with zero allocations.
func (b *SignBuilder) SetClaimBytes(key string, val []byte) *SignBuilder {
	if !checkKeyValSpace(b, key, val) {
		return b
	}
	b.appendKey(key)
	b.buf = AppendEscapedJSON(b.buf, val)
	return b
}

// SetClaimString appends a custom string claim with zero allocations even for strings > 32 bytes (UUIDs).
func (b *SignBuilder) SetClaimString(key, val string) *SignBuilder {
	if !checkKeyValSpace(b, key, val) {
		return b
	}
	b.appendKey(key)
	b.buf = AppendEscapedJSON(b.buf, val)
	return b
}

// SetClaimInt appends a custom 64-bit integer claim.
func (b *SignBuilder) SetClaimInt(key string, val int64) *SignBuilder {
	var numBuf [20]byte
	num := strconv.AppendInt(numBuf[:0], val, 10)
	if !b.checkKeySpace(key, len(num)) {
		return b
	}
	b.appendKey(key)
	b.buf = append(b.buf, num...)
	return b
}

// SetClaimFloat appends a custom 64-bit floating-point claim.
// Per RFC 8259, NaN and Inf values are rejected and cause Sign/SignToIOV to return ErrInvalidPayload.
func (b *SignBuilder) SetClaimFloat(key string, val float64) *SignBuilder {
	if math.IsNaN(val) || math.IsInf(val, 0) {
		b.invalid = true
		return b
	}
	var numBuf [64]byte
	num := strconv.AppendFloat(numBuf[:0], val, 'g', -1, 64)
	if !b.checkKeySpace(key, len(num)) {
		return b
	}
	b.appendKey(key)
	b.buf = append(b.buf, num...)
	return b
}

// SetClaimBool appends a custom boolean claim.
func (b *SignBuilder) SetClaimBool(key string, val bool) *SignBuilder {
	valLen := 5
	if val {
		valLen = 4
	}
	if !b.checkKeySpace(key, valLen) {
		return b
	}
	b.appendKey(key)
	if val {
		b.buf = append(b.buf, "true"...)
	} else {
		b.buf = append(b.buf, "false"...)
	}
	return b
}

// SetClaimStrings appends a custom JSON array of strings (e.g. roles, scopes, or audiences) with zero allocations.
func (b *SignBuilder) SetClaimStrings(key string, vals []string) *SignBuilder {
	arrLen := 2 // '[' and ']'
	for i, s := range vals {
		if i > 0 {
			arrLen++
		}
		arrLen += escapedJSONLen(s)
	}
	if !b.checkKeySpace(key, arrLen) {
		return b
	}
	b.appendKey(key)
	b.buf = append(b.buf, '[')
	for i, s := range vals {
		if i > 0 {
			b.buf = append(b.buf, ',')
		}
		b.buf = AppendEscapedJSON(b.buf, s)
	}
	b.buf = append(b.buf, ']')
	return b
}

// SetClaimRawJSON appends a pre-formatted JSON value (such as an array `["admin","editor"]` or object).
// The value is copied verbatim and NOT validated or escaped: never pass untrusted input.
func (b *SignBuilder) SetClaimRawJSON(key string, rawJSON []byte) *SignBuilder {
	if !b.checkKeySpace(key, len(rawJSON)) {
		return b
	}
	b.appendKey(key)
	b.buf = append(b.buf, rawJSON...)
	return b
}

// Discard releases internal Scratch buffer back to pool if owned, invalidating the builder.
// It is safe to call Discard multiple times or after Sign.
func (b *SignBuilder) Discard() {
	if b.owned && b.st != nil && b.v != nil {
		b.v.releaseScratch(b.st)
		b.st = nil
	}
}

func (b *SignBuilder) finalize() error {
	if b.st == nil {
		return ErrInvalidPayload
	}
	if b.overflow || len(b.buf)+1 > len(b.st.payloadBuf) {
		b.Discard()
		return ErrPayloadTooLarge
	}
	if b.invalid {
		b.Discard()
		return ErrInvalidPayload
	}
	if b.v.requireExp && !b.hasExp {
		b.Discard()
		return ErrMissingExp
	}
	b.buf = append(b.buf, '}')
	return nil
}

// Sign finalizes the JSON payload, signs the token into dst, and returns the resulting slice.
// If the SignBuilder was created via NewSigner, internal Scratch is returned to the pool.
// On error, dst is rolled back to its original length, preserving caller's buffer capacity.
func (b *SignBuilder) Sign() ([]byte, error) {
	if err := b.finalize(); err != nil {
		return b.dst[:b.start], err
	}
	res, err := b.v.SignWithScratch(b.dst, b.buf, b.st)
	b.Discard()
	return res, err
}

// SignToIOV finalizes the JSON payload and emits a 2-element scatter/gather I/O vector (iov)
// ready for unix.Writev or gnet.Conn.Writev with 0 heap allocations.
// If the SignBuilder was created via NewSigner, internal Scratch is returned to the pool.
func (b *SignBuilder) SignToIOV(iov *[2][]byte) error {
	if err := b.finalize(); err != nil {
		return err
	}
	err := b.v.SignToIOVWithScratch(b.dst, b.buf, iov, b.st)
	b.Discard()
	return err
}
