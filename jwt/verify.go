package jwt

import (
	"crypto/rsa"
	"errors"

	"github.com/realPy/hogosuru-jwtdecoder/crypto/hs256"
	"github.com/realPy/hogosuru-jwtdecoder/crypto/hs384"
	"github.com/realPy/hogosuru-jwtdecoder/crypto/hs512"
	"github.com/realPy/hogosuru-jwtdecoder/crypto/rs256"
)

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
)

// Supported reports whether Verify can check this algorithm.
func Supported(alg string) bool {
	switch alg {
	case "HS256", "HS384", "HS512", "RS256":
		return true
	}
	return false
}

// Verify checks the token's signature with the given secret or PEM public key.
func (t Token) Verify(key string) Status {
	switch {
	case len(t.Problems) > 0:
		return Malformed
	case t.Header == nil:
		return Empty
	case !Supported(t.Alg()):
		return Unsupported
	case key == "":
		return MissingKey
	}

	msg := []byte(t.SigningInput)
	var err error
	switch t.Alg() {
	case "HS256":
		err = hs256.CheckHS256(msg, t.Signature, []byte(key))
	case "HS384":
		err = hs384.CheckHS384(msg, t.Signature, []byte(key))
	case "HS512":
		err = hs512.CheckHS512(msg, t.Signature, []byte(key))
	case "RS256":
		err = rs256.CheckRS256(msg, t.Signature, []byte(key))
		if err != nil && !errors.Is(err, rsa.ErrVerification) {
			return BadKey
		}
	}
	if err != nil {
		return Invalid
	}
	return Valid
}
