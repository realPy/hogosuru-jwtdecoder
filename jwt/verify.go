package jwt

// Status is the outcome of a signature check.
type Status int

const (
	Empty       Status = iota // no token
	Malformed                 // the token can't be decoded
	Unsupported               // unknown algorithm
	MissingKey                // no key yet
	BadKey                    // the key itself can't be read
	Invalid                   // the signature doesn't match
	Valid
	Unavailable // the browser can't check signatures on this page
)

// Supported reports whether Verify can check this algorithm.
func Supported(alg string) bool {
	switch alg {
	case "HS256", "HS384", "HS512", "RS256", "RS512":
		return true
	}
	return false
}

// Verifier checks a signature made with a supported algorithm, and gives BadKey,
// Invalid, Valid or Unavailable to done, possibly later.
type Verifier func(alg string, msg, sig, key []byte, done func(Status))

// Verify checks the token's signature with the given secret or PEM public key.
// It calls done once, possibly later.
func (t Token) Verify(key string, verify Verifier, done func(Status)) {
	switch {
	case len(t.Problems) > 0:
		done(Malformed)
	case t.Header == nil:
		done(Empty)
	case !Supported(t.Alg()):
		done(Unsupported)
	case key == "":
		done(MissingKey)
	default:
		verify(t.Alg(), []byte(t.SigningInput), t.Signature, []byte(key), done)
	}
}
