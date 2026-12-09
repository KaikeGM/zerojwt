package zerojwt

import (
	"bytes"
	"encoding/binary"
	"math"
)

var (
	hexLut     [256]uint8
	escapeLut  [256]bool
	wsLut      [256]bool
	wsCommaLut [256]bool
	numEndLut  [256]bool
)

func init() {
	for i := 0; i < 256; i++ {
		hexLut[i] = 0xFF
		if i < 0x20 || i == '"' || i == '\\' {
			escapeLut[i] = true
		}
	}
	for c := byte('0'); c <= '9'; c++ {
		hexLut[c] = c - '0'
	}
	for c := byte('a'); c <= 'f'; c++ {
		hexLut[c] = c - 'a' + 10
	}
	for c := byte('A'); c <= 'F'; c++ {
		hexLut[c] = c - 'A' + 10
	}
	for _, c := range []byte{' ', '\t', '\r', '\n'} {
		wsLut[c] = true
		wsCommaLut[c] = true
		numEndLut[c] = true
	}
	wsCommaLut[','] = true
	numEndLut[','] = true
	numEndLut['}'] = true
	numEndLut[']'] = true
}

// StringLike represents a type that is either string or []byte.
type StringLike interface {
	~string | ~[]byte
}

// JSONProp represents a key-value property scanned in-place from a JSON object.
type JSONProp struct {
	Key   []byte
	Val   []byte
	IsStr bool
}

// Value returns the raw byte slice of the JSON property value (ergonomic alias for Val).
func (p JSONProp) Value() []byte { return p.Val }

// IsString returns true if the JSON property value is a quoted string (ergonomic alias for IsStr).
func (p JSONProp) IsString() bool { return p.IsStr }

// NextJSONProp extracts the next top-level "key": value pair from a JSON object body (inside '{' and '}').
// It operates strictly in-place on b with zero heap allocations (0 B/op, 0 allocs/op).
func NextJSONProp(b []byte) (key, val []byte, isStr bool, rest []byte, ok bool) {
	i := 0
	n := len(b)
	for i < n && wsCommaLut[b[i]] {
		i++
	}
	if i >= n {
		return nil, nil, false, nil, false
	}

	// Key must be a quoted string
	if b[i] != '"' {
		return nil, nil, false, nil, false
	}
	next, _, primOk := scanJSONPrimitive(b, i)
	if !primOk {
		return nil, nil, false, nil, false
	}
	key = b[i+1 : next-1]
	i = next

	// Expect ':'
	for i < n && wsLut[b[i]] {
		i++
	}
	if i >= n || b[i] != ':' {
		return nil, nil, false, nil, false
	}
	i++ // skip ':'

	// Skip whitespace before value
	for i < n && wsLut[b[i]] {
		i++
	}
	if i >= n {
		return nil, nil, false, nil, false
	}

	val, isStr, nextIdx, ok := scanJSONValue(b, i)
	if !ok {
		return nil, nil, false, nil, false
	}
	return key, val, isStr, b[nextIdx:], true
}

// NextArrayElement extracts the next element from a JSON array body (inside '[' and ']').
func NextArrayElement(b []byte) (val []byte, isStr bool, rest []byte, ok bool) {
	i := 0
	n := len(b)
	for i < n && wsCommaLut[b[i]] {
		i++
	}
	if i >= n {
		return nil, false, nil, false
	}
	val, isStr, nextIdx, ok := scanJSONValue(b, i)
	if !ok {
		return nil, false, nil, false
	}
	return val, isStr, trimJSONWS(b[nextIdx:]), true
}

// nextJSONPropStrict enforces strict RFC 8259 comma and key-start grammar between
// object members: no leading comma, no missing comma, no duplicate comma, no trailing comma.
func nextJSONPropStrict(body []byte, first bool) (key, val []byte, isStr bool, rest []byte, ok bool) {
	if !first {
		if body[0] != ',' {
			return nil, nil, false, nil, false
		}
		body = trimJSONWS(body[1:])
		if len(body) == 0 {
			return nil, nil, false, nil, false
		}
	}
	if body[0] != '"' {
		return nil, nil, false, nil, false
	}
	key, val, isStr, rest, ok = NextJSONProp(body)
	if !ok {
		return nil, nil, false, nil, false
	}
	return key, val, isStr, trimJSONWS(rest), true
}

// nextArrayElementStrict enforces strict RFC 8259 comma grammar between JSON array elements.
func nextArrayElementStrict(body []byte, first bool) (val []byte, isStr bool, rest []byte, ok bool) {
	if !first {
		if body[0] != ',' {
			return nil, false, nil, false
		}
		body = trimJSONWS(body[1:])
		if len(body) == 0 {
			return nil, false, nil, false
		}
	}
	if body[0] == ',' {
		return nil, false, nil, false
	}
	return NextArrayElement(body)
}

// unescapeShort unescapes a short JSON string (e.g. object key or media type) into a
// caller-provided stack buffer without mutating the source slice or allocating on the heap.
func unescapeShort(raw []byte, buf *[64]byte) []byte {
	if bytes.IndexByte(raw, '\\') < 0 || len(raw) > len(buf) {
		return raw
	}
	n := copy(buf[:], raw)
	return UnescapeJSONInPlace(buf[:n])
}

func scanJSONPrimitive(b []byte, i int) (nextIdx int, isStr bool, ok bool) {
	n := len(b)
	if i >= n {
		return 0, false, false
	}
	if b[i] == '"' {
		isStr = true
		i++
		// Unrolled 4-byte fast scan with BCE via slice windowing
		for rem := b[i:]; len(rem) >= 4; rem = rem[4:] {
			if escapeLut[rem[0]] || escapeLut[rem[1]] || escapeLut[rem[2]] || escapeLut[rem[3]] {
				break
			}
			i += 4
		}
		for i < n {
			c := b[i]
			if c == '"' {
				return i + 1, true, true
			}
			if c < 0x20 {
				return 0, false, false // RFC 8259 §7: unescaped control characters forbidden
			}
			if c == '\\' {
				if i+1 >= n {
					return 0, false, false
				}
				switch b[i+1] {
				case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
					i += 2
				case 'u':
					if i+5 >= n || hexLut[b[i+2]] == 0xFF || hexLut[b[i+3]] == 0xFF || hexLut[b[i+4]] == 0xFF || hexLut[b[i+5]] == 0xFF {
						return 0, false, false
					}
					i += 6
				default:
					return 0, false, false // RFC 8259 §7: invalid escape sequence
				}
				// Resume unrolled 4-byte fast scan for remaining plain ASCII chunk
				for rem := b[i:]; len(rem) >= 4; rem = rem[4:] {
					if escapeLut[rem[0]] || escapeLut[rem[1]] || escapeLut[rem[2]] || escapeLut[rem[3]] {
						break
					}
					i += 4
				}
				continue
			}
			i++
		}
		return 0, false, false
	} else if b[i] == 't' {
		if rem := b[i:]; len(rem) >= 4 && binary.LittleEndian.Uint32(rem) == 0x65757274 && (len(rem) == 4 || numEndLut[rem[4]]) {
			return i + 4, false, true
		}
		return 0, false, false
	} else if b[i] == 'f' {
		if rem := b[i:]; len(rem) >= 5 && binary.LittleEndian.Uint32(rem) == 0x736c6166 && rem[4] == 'e' && (len(rem) == 5 || numEndLut[rem[5]]) {
			return i + 5, false, true
		}
		return 0, false, false
	} else if b[i] == 'n' {
		if rem := b[i:]; len(rem) >= 4 && binary.LittleEndian.Uint32(rem) == 0x6c6c756e && (len(rem) == 4 || numEndLut[rem[4]]) {
			return i + 4, false, true
		}
		return 0, false, false
	} else if b[i] == '-' || (b[i] >= '0' && b[i] <= '9') {
		if b[i] == '-' {
			i++
			if i >= n || b[i] < '0' || b[i] > '9' {
				return 0, false, false
			}
		}
		if b[i] == '0' {
			i++
			if i < n && b[i] >= '0' && b[i] <= '9' {
				return 0, false, false // leading zero forbidden
			}
		} else {
			for i < n && b[i] >= '0' && b[i] <= '9' {
				i++
			}
		}
		if i < n && b[i] == '.' {
			i++
			if i >= n || b[i] < '0' || b[i] > '9' {
				return 0, false, false
			}
			for i < n && b[i] >= '0' && b[i] <= '9' {
				i++
			}
		}
		if i < n && (b[i] == 'e' || b[i] == 'E') {
			i++
			if i < n && (b[i] == '+' || b[i] == '-') {
				i++
			}
			if i >= n || b[i] < '0' || b[i] > '9' {
				return 0, false, false
			}
			for i < n && b[i] >= '0' && b[i] <= '9' {
				i++
			}
		}
		if i < n && !numEndLut[b[i]] {
			return 0, false, false
		}
		return i, false, true
	}
	return 0, false, false
}

func scanJSONValue(b []byte, i int) (val []byte, isStr bool, nextIdx int, ok bool) {
	n := len(b)
	if i >= n {
		return nil, false, 0, false
	}

	if b[i] != '{' && b[i] != '[' {
		next, strFlag, primOk := scanJSONPrimitive(b, i)
		if !primOk {
			return nil, false, 0, false
		}
		if strFlag {
			return b[i+1 : next-1], true, next, true
		}
		return b[i:next], false, next, true
	}

	// Finite State Machine (FSM) for validating nested JSON objects and arrays
	// strictly per RFC 8259 without heap allocations (0 B/op, 0 allocs/op).
	const (
		fsmValue        uint8 = 0
		fsmCommaOrClose uint8 = 1
		fsmKey          uint8 = 2
		fsmColon        uint8 = 3
		fsmArrayStart   uint8 = 4
		fsmObjectStart  uint8 = 5
	)

	var stack [32]byte
	sp := uint(0)
	var state uint8

	if b[i] == '{' {
		stack[0] = '}'
		state = fsmObjectStart
	} else {
		stack[0] = ']'
		state = fsmArrayStart
	}
	sp = 1
	vStart := i
	i++

	for i < n && sp > 0 {
		for i < n && wsLut[b[i]] {
			i++
		}
		if i >= n {
			return nil, false, 0, false
		}
		c := b[i]

		switch state {
		case fsmArrayStart:
			if c == ']' {
				sp--
				i++
				state = fsmCommaOrClose
			} else {
				state = fsmValue
				continue
			}

		case fsmObjectStart:
			if c == '}' {
				sp--
				i++
				state = fsmCommaOrClose
			} else {
				state = fsmKey
				continue
			}

		case fsmKey:
			if c != '"' {
				return nil, false, 0, false
			}
			next, _, ok := scanJSONPrimitive(b, i)
			if !ok {
				return nil, false, 0, false
			}
			i = next
			state = fsmColon

		case fsmColon:
			if c != ':' {
				return nil, false, 0, false
			}
			i++
			state = fsmValue

		case fsmValue:
			if c == '{' {
				if sp >= uint(len(stack)) {
					return nil, false, 0, false
				}
				stack[sp&31] = '}'
				sp++
				i++
				state = fsmObjectStart
			} else if c == '[' {
				if sp >= uint(len(stack)) {
					return nil, false, 0, false
				}
				stack[sp&31] = ']'
				sp++
				i++
				state = fsmArrayStart
			} else {
				next, _, ok := scanJSONPrimitive(b, i)
				if !ok {
					return nil, false, 0, false
				}
				i = next
				state = fsmCommaOrClose
			}

		case fsmCommaOrClose:
			if c == stack[(sp-1)&31] {
				sp--
				i++
				state = fsmCommaOrClose
			} else if c == ',' {
				i++
				if stack[(sp-1)&31] == ']' {
					state = fsmValue
				} else {
					state = fsmKey
				}
			} else {
				return nil, false, 0, false
			}
		}
	}

	if sp != 0 {
		return nil, false, 0, false
	}
	return b[vStart:i], false, i, true
}

func trimJSONWS(b []byte) []byte {
	for len(b) > 0 && wsLut[b[0]] {
		b = b[1:]
	}
	for len(b) > 0 && wsLut[b[len(b)-1]] {
		b = b[:len(b)-1]
	}
	return b
}

// TrimJSONObject trims outer whitespace and verifies/strips enclosing '{' and '}'.
func TrimJSONObject(b []byte) ([]byte, bool) {
	if len(b) >= 2 && b[0] == '{' && b[len(b)-1] == '}' && !wsLut[b[1]] && !wsLut[b[len(b)-2]] {
		return b[1 : len(b)-1], true
	}
	return trimJSONObjectSlow(b)
}

//go:noinline
func trimJSONObjectSlow(b []byte) ([]byte, bool) {
	b = trimJSONWS(b)
	if len(b) < 2 || b[0] != '{' || b[len(b)-1] != '}' {
		return nil, false
	}
	return trimJSONWS(b[1 : len(b)-1]), true
}

// TrimJSONArray strips surrounding whitespace and outer '[' and ']' brackets from a JSON array.
func TrimJSONArray(b []byte) ([]byte, bool) {
	if len(b) >= 2 && b[0] == '[' && b[len(b)-1] == ']' && !wsLut[b[1]] && !wsLut[b[len(b)-2]] {
		return b[1 : len(b)-1], true
	}
	return trimJSONArraySlow(b)
}

//go:noinline
func trimJSONArraySlow(b []byte) ([]byte, bool) {
	b = trimJSONWS(b)
	if len(b) < 2 || b[0] != '[' || b[len(b)-1] != ']' {
		return nil, false
	}
	return trimJSONWS(b[1 : len(b)-1]), true
}

// ParseNumeric parses a JSON number (integer or floating point, e.g. Unix timestamps) without allocations.
func ParseNumeric(b []byte) (float64, bool) {
	return ParseJSONNumber(b)
}

// ParseJSONNumber converts a JSON numeric byte slice to float64 without allocations.
// It strictly enforces RFC 8259 §6 (no leading zeros) and rejects float64 overflow/Inf.
func ParseJSONNumber(b []byte) (float64, bool) {
	if len(b) == 0 {
		return 0, false
	}
	i := 0
	neg := false
	if b[0] == '-' {
		neg = true
		i++
		if i == len(b) {
			return 0, false
		}
	}
	var intPart uint64
	var res float64
	overflowInt := false
	if b[i] == '0' {
		i++
		if i < len(b) && b[i] >= '0' && b[i] <= '9' {
			return 0, false
		}
	} else if b[i] >= '1' && b[i] <= '9' {
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			d := uint64(b[i] - '0')
			if !overflowInt {
				if intPart >= 1000000000000000000 {
					overflowInt = true
					res = float64(intPart)*10 + float64(d)
				} else {
					intPart = intPart*10 + d
				}
			} else {
				res = res*10 + float64(d)
			}
			i++
		}
	} else {
		return 0, false
	}
	if !overflowInt {
		res = float64(intPart)
	}

	// Fraction
	if i < len(b) && b[i] == '.' {
		i++
		if i == len(b) || b[i] < '0' || b[i] > '9' {
			return 0, false
		}
		frac := 0.0
		div := 1.0
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			if div < 1e18 {
				frac = frac*10 + float64(b[i]-'0')
				div *= 10
			}
			i++
		}
		res += frac / div
	}

	// Exponent
	if i < len(b) && (b[i] == 'e' || b[i] == 'E') {
		i++
		if i == len(b) {
			return 0, false
		}
		expNeg := false
		if b[i] == '+' {
			i++
		} else if b[i] == '-' {
			expNeg = true
			i++
		}
		expStart := i
		expVal := 0
		expOverflow := false
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			if expVal <= 308 {
				expVal = expVal*10 + int(b[i]-'0')
			} else {
				expOverflow = true
			}
			i++
		}
		if i == expStart {
			return 0, false
		}
		if expOverflow || expVal > 308 {
			if expNeg {
				res = 0
			} else if res != 0 {
				return 0, false
			}
		} else if expNeg {
			res /= math.Pow10(expVal)
		} else {
			res *= math.Pow10(expVal)
		}
	}
	if i != len(b) || math.IsInf(res, 0) || math.IsNaN(res) {
		return 0, false
	}
	if neg {
		res = -res
	}
	return res, true
}

// parseNumericDate parses an RFC 7519 NumericDate with an integer-only fast path
// (zero float64 math for standard Unix second timestamps) and a ParseJSONNumber
// fallback for fractional or scientific-notation timestamps.
func parseNumericDate(val []byte) (intVal int64, isFloat bool, floatVal float64, ok bool) {
	n := len(val)
	if n > 0 && n <= 18 && (n == 1 || val[0] != '0') {
		var v int64
		allDigits := true
		for i := 0; i < n; i++ {
			d := val[i] - '0'
			if d > 9 {
				allDigits = false
				break
			}
			v = v*10 + int64(d)
		}
		if allDigits {
			return v, false, 0, true
		}
	}
	f, valid := ParseJSONNumber(val)
	if !valid || f < -9223372036854775808.0 || f >= 9223372036854775808.0 {
		return 0, false, 0, false
	}
	return int64(f), true, f, true
}

// ParsePositiveInt parses a strictly positive 64-bit integer from a byte slice of digits.
func ParsePositiveInt(val []byte) (int64, bool) {
	if len(val) == 0 || len(val) > 19 {
		return 0, false
	}
	var n uint64
	for i := 0; i < len(val); i++ {
		d := uint(val[i] - '0')
		if d > 9 {
			return 0, false
		}
		n = n*10 + uint64(d)
	}
	if n == 0 || n > 9223372036854775807 {
		return 0, false
	}
	return int64(n), true
}

// UnescapeJSONInPlace unescapes JSON string escape sequences in-place without allocating memory.
func UnescapeJSONInPlace(s []byte) []byte {
	w := 0
	for r := 0; r < len(s); r++ {
		if s[r] == '\\' && r+1 < len(s) {
			r++
			switch s[r] {
			case '"':
				s[w] = '"'
				w++
			case '\\':
				s[w] = '\\'
				w++
			case '/':
				s[w] = '/'
				w++
			case 'b':
				s[w] = '\b'
				w++
			case 'f':
				s[w] = '\f'
				w++
			case 'n':
				s[w] = '\n'
				w++
			case 'r':
				s[w] = '\r'
				w++
			case 't':
				s[w] = '\t'
				w++
			case 'u':
				if r+4 < len(s) {
					h0, h1, h2, h3 := hexLut[s[r+1]], hexLut[s[r+2]], hexLut[s[r+3]], hexLut[s[r+4]]
					if (h0 | h1 | h2 | h3) != 0xFF {
						cp := (rune(h0) << 12) | (rune(h1) << 8) | (rune(h2) << 4) | rune(h3)
						r += 4

						// Surrogate pair decoding (e.g. \uD83D\uDE00 for emoji)
						if cp >= 0xD800 && cp <= 0xDBFF && r+6 < len(s) && s[r+1] == '\\' && s[r+2] == 'u' {
							l0, l1, l2, l3 := hexLut[s[r+3]], hexLut[s[r+4]], hexLut[s[r+5]], hexLut[s[r+6]]
							if (l0 | l1 | l2 | l3) != 0xFF {
								low := (rune(l0) << 12) | (rune(l1) << 8) | (rune(l2) << 4) | rune(l3)
								if low >= 0xDC00 && low <= 0xDFFF {
									cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00)
									r += 6
								}
							}
						}

						w += encodeRuneToUTF8(s[w:], cp)
						continue
					}
				}
				s[w] = '\\'
				w++
				s[w] = 'u'
				w++
			default:
				s[w] = '\\'
				w++
				s[w] = s[r]
				w++
			}
		} else {
			s[w] = s[r]
			w++
		}
	}
	return s[:w]
}

func encodeRuneToUTF8(dst []byte, r rune) int {
	_ = dst[3] // BCE hint: callers always pass dst with len >= 4
	if r <= 0x7F {
		dst[0] = byte(r)
		return 1
	}
	if r <= 0x7FF {
		dst[0] = 0xC0 | byte(r>>6)
		dst[1] = 0x80 | byte(r&0x3F)
		return 2
	}
	if r <= 0xFFFF {
		dst[0] = 0xE0 | byte(r>>12)
		dst[1] = 0x80 | byte((r>>6)&0x3F)
		dst[2] = 0x80 | byte(r&0x3F)
		return 3
	}
	dst[0] = 0xF0 | byte(r>>18)
	dst[1] = 0x80 | byte((r>>12)&0x3F)
	dst[2] = 0x80 | byte((r>>6)&0x3F)
	dst[3] = 0x80 | byte(r&0x3F)
	return 4
}

// AppendEscapedJSON appends a JSON-escaped string (with enclosing quotes) directly to dst
// from either a string or []byte without allocating heap memory, using 8-byte vectorized checks.
func AppendEscapedJSON[S StringLike](dst []byte, s S) []byte {
	dst = append(dst, '"')
	start := 0
	i := 0
	n := len(s)
	for i < n {
		for rem := s[i:]; len(rem) >= 8; rem = rem[8:] {
			if escapeLut[rem[0]] || escapeLut[rem[1]] || escapeLut[rem[2]] || escapeLut[rem[3]] ||
				escapeLut[rem[4]] || escapeLut[rem[5]] || escapeLut[rem[6]] || escapeLut[rem[7]] {
				break
			}
			i += 8
		}
		for i < n && !escapeLut[s[i]] {
			i++
		}
		if i > start {
			dst = append(dst, s[start:i]...)
			start = i
		}
		if i >= n {
			break
		}
		c := s[i]
		switch c {
		case '"':
			dst = append(dst, `\"`...)
		case '\\':
			dst = append(dst, `\\`...)
		case '\n':
			dst = append(dst, `\n`...)
		case '\r':
			dst = append(dst, `\r`...)
		case '\t':
			dst = append(dst, `\t`...)
		default:
			dst = append(dst, `\u00`...)
			const hexDigits = "0123456789abcdef"
			dst = append(dst, hexDigits[c>>4], hexDigits[c&0xF])
		}
		i++
		start = i
	}
	dst = append(dst, '"')
	return dst
}

// AppendEscapedJSONString is a convenience alias for AppendEscapedJSON with []byte.
func AppendEscapedJSONString(dst, s []byte) []byte {
	return AppendEscapedJSON(dst, s)
}
