package rs512

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha512"

	"github.com/realPy/hogosuru-jwtdecoder/crypto/rs256"
)

func CheckRS512(msg []byte, sig []byte, key []byte) error {
	pk, err := rs256.PublicKey(key)
	if err != nil {
		return err
	}
	hs := sha512.Sum512(msg)
	return rsa.VerifyPKCS1v15(pk, crypto.SHA512, hs[:], sig)
}
