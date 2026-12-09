// Package zerojwt provides an allocation-free, zero-dependency JWT signing and
// verification library for Go, engineered for high-throughput API gateways,
// microservices, and event-driven servers.
//
// # Core Guarantees
//
//   - Zero third-party dependencies (Go standard library only).
//   - 0 B/op and 0 allocs/op on verification hot paths (HS256/384/512, EdDSA,
//     ES256/384/512, RS256) and pre-allocated signing paths.
//   - Secure by default: enforces RFC 7518 §3.2 minimum HMAC secret lengths,
//     mandatory "exp" claims (opt out via Options.AllowMissingExp), strict
//     RFC 8259 JSON grammar, and constant-time MAC comparisons.
//   - Concurrent-safe: a single Verifier is safe for concurrent use across
//     goroutines via internal sync.Pool workspaces, or via caller-managed
//     Scratch / WorkerScratchGroup instances for single-threaded event loops.
//
// # Quick Start
//
// Create a Verifier once at startup and reuse it across requests:
//
//	v, err := zerojwt.New(secret)
//	if err != nil {
//		log.Fatal(err)
//	}
//	var claims zerojwt.Claims
//	if err := v.VerifyBearerStringNow(r.Header.Get("Authorization"), &claims); err != nil {
//		// handle authentication error
//	}
//
// For custom claims without struct unmarshaling, use [Verifier.Iter],
// [Verifier.IterNow], [Verifier.IterStringNow], [Verifier.IterBearerStringNow],
// or [Verifier.IterWithScratch]. For HTTP services, use
// [Verifier.ProtectFuncWithOptions], [Verifier.MiddlewareWithOptions], or
// [Verifier.ForwardAuthHandler].
package zerojwt
