// Package reference checks and makes signatures with the Go implementations. It
// is only used by the tests, to check what the browser answers.
package reference

import (
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"errors"

	"github.com/realPy/hogosuru-jwtdecoder/crypto/hs256"
	"github.com/realPy/hogosuru-jwtdecoder/crypto/hs384"
	"github.com/realPy/hogosuru-jwtdecoder/crypto/hs512"
	"github.com/realPy/hogosuru-jwtdecoder/crypto/rs256"
	"github.com/realPy/hogosuru-jwtdecoder/crypto/rs512"
	"github.com/realPy/hogosuru-jwtdecoder/jwt"
)

// Verify is a jwt.Verifier.
func Verify(alg string, msg, sig, key []byte, done func(jwt.Status)) {
	var err error
	switch alg {
	case "HS256":
		err = hs256.CheckHS256(msg, sig, key)
	case "HS384":
		err = hs384.CheckHS384(msg, sig, key)
	case "HS512":
		err = hs512.CheckHS512(msg, sig, key)
	case "RS256", "RS512":
		if alg == "RS256" {
			err = rs256.CheckRS256(msg, sig, key)
		} else {
			err = rs512.CheckRS512(msg, sig, key)
		}
		if err != nil && !errors.Is(err, rsa.ErrVerification) {
			done(jwt.BadKey)
			return
		}
	}
	if err != nil {
		done(jwt.Invalid)
		return
	}
	done(jwt.Valid)
}

// SignHS256 is a samples.Signer.
func SignHS256(msg, secret []byte, done func(sig []byte)) {
	mac := hmac.New(sha256.New, secret)
	mac.Write(msg)
	done(mac.Sum(nil))
}
