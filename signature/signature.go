//go:build js && wasm

package signature

import (
	"encoding/pem"

	"github.com/realPy/hogosuru-jwtdecoder/jwt"
	"github.com/realPy/hogosuru/v2/webcrypto"
)

// Verify is a jwt.Verifier.
func Verify(alg string, msg, sig, key []byte, done func(jwt.Status)) {
	go func() { done(verify(alg, msg, sig, key)) }()
}

func verify(alg string, msg, sig, key []byte) jwt.Status {
	if !webcrypto.Available() {
		return jwt.Unavailable
	}
	hash := webcrypto.Hash("SHA-" + alg[2:])
	algorithm, format := webcrypto.HMAC(hash), webcrypto.Raw
	if alg[:2] == "RS" {
		algorithm, format = webcrypto.RSAPKCS1v15(hash), webcrypto.SPKI
		block, _ := pem.Decode(key)
		if block == nil {
			return jwt.BadKey
		}
		key = block.Bytes
	}
	k, err := webcrypto.Import(algorithm, format, key, false, webcrypto.Verify)
	if err != nil {
		return jwt.BadKey
	}
	defer k.Release()
	if valid, err := k.Verify(algorithm, sig, msg); err != nil || !valid {
		return jwt.Invalid
	}
	return jwt.Valid
}

// SignHS256 is a samples.Signer. The signature is empty if it cannot be made.
func SignHS256(msg, secret []byte, done func(sig []byte)) {
	go func() {
		algorithm := webcrypto.HMAC(webcrypto.SHA256)
		k, err := webcrypto.Import(algorithm, webcrypto.Raw, secret, false, webcrypto.Sign)
		if err != nil {
			done(nil)
			return
		}
		defer k.Release()
		sig, _ := k.Sign(algorithm, msg)
		done(sig)
	}()
}
