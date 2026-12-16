package jwt_test

import (
	"encoding/base64"
	"testing"

	"github.com/realPy/hogosuru-jwtdecoder/jwt"
	"github.com/realPy/hogosuru-jwtdecoder/samples"
	"github.com/stretchr/testify/assert"
)

func TestSamples(t *testing.T) {
	for name, want := range map[string]jwt.Status{
		"HS256": jwt.Valid, "RS256": jwt.Valid, "Expired": jwt.Invalid, "Broken": jwt.Malformed,
	} {
		token, key := samples.Get(name, 1800000000)
		decoded := jwt.Decode(token)
		assert.Equal(t, want, decoded.Verify(key), name)
		assert.Equal(t, "Zoé Martin", decoded.Payload["name"], name)
	}
}

func TestVerify(t *testing.T) {
	hs, _ := samples.Get("HS256", 1800000000)
	rs, key := samples.Get("RS256", 0)
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + ".e30."

	assert.Equal(t, jwt.Empty, jwt.Decode("  ").Verify("x"))
	assert.Equal(t, jwt.MissingKey, jwt.Decode(hs).Verify(""))
	assert.Equal(t, jwt.BadKey, jwt.Decode(rs).Verify("not a pem"))
	assert.Equal(t, jwt.Invalid, jwt.Decode(rs[:len(rs)-8]+"AAAAAAAA").Verify(key))
	assert.Equal(t, jwt.Valid, jwt.Decode(" "+rs[:50]+"\n"+rs[50:]+"\n").Verify(key))
	assert.Equal(t, jwt.Unsupported, jwt.Decode(none).Verify("x"))
}

func TestDecodeProblems(t *testing.T) {
	for _, token := range []string{"abc", "a.b", "!!.e30.x", "bnVsbA.e30.AA", "e30.W10.AA", "e30.e30.!", "e30.e30.AA.AA"} {
		assert.NotEmpty(t, jwt.Decode(token).Problems, token)
	}
	assert.Empty(t, jwt.Decode("e30.e30.AA").Problems)
}
