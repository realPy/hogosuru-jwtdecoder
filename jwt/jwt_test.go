package jwt_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/realPy/hogosuru-jwtdecoder/internal/reference"
	"github.com/realPy/hogosuru-jwtdecoder/jwt"
	"github.com/realPy/hogosuru-jwtdecoder/samples"
	"github.com/stretchr/testify/assert"
)

func sample(name string, now int64) (token, key string) {
	samples.Get(name, now, reference.SignHS256, func(t, k string) { token, key = t, k })
	return token, key
}

func verify(t jwt.Token, key string) (status jwt.Status) {
	t.Verify(key, reference.Verify, func(s jwt.Status) { status = s })
	return status
}

func TestSamples(t *testing.T) {
	for name, want := range map[string]jwt.Status{
		"HS256": jwt.Valid, "RS256": jwt.Valid, "Expired": jwt.Invalid, "Broken": jwt.Malformed,
	} {
		token, key := sample(name, 1800000000)
		decoded := jwt.Decode(token)
		assert.Equal(t, want, verify(decoded, key), name)
		assert.Equal(t, "Zoé Martin", decoded.Payload["name"], name)
	}
}

func TestVerify(t *testing.T) {
	hs, _ := sample("HS256", 1800000000)
	rs, key := sample("RS256", 0)
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + ".e30."

	assert.Equal(t, jwt.Empty, verify(jwt.Decode("  "), "x"))
	assert.Equal(t, jwt.MissingKey, verify(jwt.Decode(hs), ""))
	assert.Equal(t, jwt.BadKey, verify(jwt.Decode(rs), "not a pem"))
	assert.Equal(t, jwt.Invalid, verify(jwt.Decode(rs[:len(rs)-8]+"AAAAAAAA"), key))
	assert.Equal(t, jwt.Valid, verify(jwt.Decode(" "+rs[:50]+"\n"+rs[50:]+"\n"), key))
	assert.Equal(t, jwt.Unsupported, verify(jwt.Decode(none), "x"))
}

func TestDecodeProblems(t *testing.T) {
	for _, token := range []string{"abc", "a.b", "!!.e30.x", "bnVsbA.e30.AA", "e30.W10.AA", "e30.e30.!", "e30.e30.AA.AA"} {
		assert.NotEmpty(t, jwt.Decode(token).Problems, token)
	}
	assert.Empty(t, jwt.Decode("e30.e30.AA").Problems)
}

// A payload nested deeper than a browser's stack is refused, not followed.
func TestDecodeDeep(t *testing.T) {
	for _, n := range []int{100, 100000} {
		payload := `{"a":` + strings.Repeat("[", n) + strings.Repeat("]", n) + "}"
		token := "e30." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".AA"
		d := jwt.Decode(token)
		assert.NotEmpty(t, d.Problems, n)
		assert.Nil(t, d.PayloadJSON, n)
	}
}
