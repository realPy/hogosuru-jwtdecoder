//go:build js && wasm

package signature_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/realPy/hogosuru-jwtdecoder/internal/reference"
	"github.com/realPy/hogosuru-jwtdecoder/jwt"
	"github.com/realPy/hogosuru-jwtdecoder/samples"
	"github.com/realPy/hogosuru-jwtdecoder/signature"
)

func result[T any](f func(done func(T))) T {
	ch := make(chan T, 2)
	f(func(v T) { ch <- v })
	return <-ch
}

// The browser must answer as Go does.
func TestVerify(t *testing.T) {
	type pair struct{ token, key string }
	sample := func(name string, sign samples.Signer) pair {
		return result(func(done func(pair)) {
			samples.Get(name, 1800000000, sign, func(token, key string) { done(pair{token, key}) })
		})
	}
	seen := map[jwt.Status]int{}
	check := func(alg string, msg, sig, key []byte) {
		t.Helper()
		got := result(func(done func(jwt.Status)) { signature.Verify(alg, msg, sig, key, done) })
		want := result(func(done func(jwt.Status)) { reference.Verify(alg, msg, sig, key, done) })
		if got != want {
			t.Errorf("%s, key of %d bytes, signature of %d: got %d, want %d", alg, len(key), len(sig), got, want)
		}
		seen[got]++
	}
	flip := func(b []byte, i int) []byte {
		c := append([]byte(nil), b...)
		c[i%len(c)] ^= 1
		return c
	}

	for _, name := range []string{"HS256", "RS256", "Expired"} {
		s := sample(name, signature.SignHS256)
		if s != sample(name, reference.SignHS256) {
			t.Errorf("%s: the signature differs", name)
		}
		d := jwt.Decode(s.token)
		msg, key := []byte(d.SigningInput), []byte(s.key)
		check(d.Alg(), msg, d.Signature, key)
		check(d.Alg(), flip(msg, 5), d.Signature, key)
		check(d.Alg(), msg, flip(d.Signature, 0), key)
		check(d.Alg(), msg, flip(d.Signature, len(d.Signature)-1), key)
		check(d.Alg(), msg, d.Signature[1:], key)
		check(d.Alg(), msg, nil, key)
		check(d.Alg(), msg, append([]byte{0}, d.Signature...), key)
		check(d.Alg(), msg, d.Signature, []byte("not the key"))
		check("HS384", msg, d.Signature, key)
		check("HS512", msg, d.Signature, key)
	}

	// RS512, with a token signed here.
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&private.PublicKey)
	public := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	msg := []byte("header.payload")
	hash := sha512.Sum512(msg)
	sig, err := rsa.SignPKCS1v15(nil, private, crypto.SHA512, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	if got := result(func(done func(jwt.Status)) { signature.Verify("RS512", msg, sig, public, done) }); got != jwt.Valid {
		t.Errorf("RS512: got %d, want valid", got)
	}
	check("RS512", msg, sig, public)
	check("RS512", flip(msg, 5), sig, public)
	check("RS512", msg, flip(sig, 0), public)
	check("RS512", msg, nil, public)
	check("RS512", msg, sig, []byte("not the key"))
	check("RS256", msg, sig, public)

	// Keys that cannot be read, or of another kind.
	rs := sample("RS256", nil)
	d := jwt.Decode(rs.token)
	block, _ := pem.Decode([]byte(rs.key))
	encode := func(kind string, der []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
	}
	small, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := x509.MarshalPKIXPublicKey(&small.PublicKey)
	for _, key := range [][]byte{
		encode("PUBLIC KEY", other),
		encode("PUBLIC KEY", block.Bytes[:100]),
		encode("PUBLIC KEY", append(append([]byte(nil), block.Bytes...), 0)),
		encode("RSA PUBLIC KEY", x509.MarshalPKCS1PublicKey(&small.PublicKey)),
		encode("PUBLIC KEY", nil),
		[]byte("text before\n" + rs.key + "text after"),
		[]byte(rs.key[:200]),
	} {
		check("RS256", []byte(d.SigningInput), d.Signature, key)
	}
	for _, s := range []jwt.Status{jwt.Valid, jwt.Invalid, jwt.BadKey} {
		if seen[s] < 3 {
			t.Errorf("status %d only seen %d times", s, seen[s])
		}
	}
}
