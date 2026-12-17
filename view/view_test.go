package view

import (
	"html"
	"testing"

	"github.com/stretchr/testify/assert"
)

func fakeDate(float64) string { return "DATE" }

func TestEscaping(t *testing.T) {
	const evil = `<img src=x onerror=alert(1)>`
	assert.NotContains(t, Token(evil+"."+evil+"."+evil+"."+evil), "<img")
	assert.NotContains(t, JSON([]byte(`{"`+evil+`":"`+evil+`","a":["`+evil+`"]}`), fakeDate), "<img")
}

func TestEscapeLikeTheStandardLibrary(t *testing.T) {
	for _, s := range []string{"", "abc", `<a href='x' b="y">&amp;é😀</a>`, "<", "a&", "\x00\xff'"} {
		assert.Equal(t, html.EscapeString(s), escape(s))
	}
}

func TestJSON(t *testing.T) {
	out := JSON([]byte(`{"z":12345678901234567890,"a":"x\": y","exp":10,"l":["b\": c"],"sub":{"exp":10}}`), fakeDate)
	assert.Contains(t, out, "12345678901234567890", "large numbers are kept")
	assert.Regexp(t, `(?s)&#34;z&#34;.*&#34;a&#34;`, out, "key order is kept")
	assert.Contains(t, out, `<span class="v">&#34;b\&#34;: c&#34;</span>`, "an array item is not a key")
	assert.Regexp(t, `^(?s)[^D]*DATE[^D]*$`, out, "only the top level exp is a date")
	assert.Empty(t, JSON(nil, fakeDate))
}

func TestLifetime(t *testing.T) {
	claims := func(iat, nbf, exp float64) map[string]interface{} {
		return map[string]interface{}{"iat": iat, "nbf": nbf, "exp": exp}
	}
	out := Lifetime(claims(0, 0, 7200), 1800, fakeDate)
	assert.Contains(t, out, "Expires in 1 hour")
	assert.Contains(t, out, "width:25.0%")
	assert.Contains(t, Lifetime(claims(0, 0, 60), 180, fakeDate), "Expired 2 minutes ago")
	assert.Contains(t, Lifetime(claims(0, 120, 600), 60, fakeDate), "Not valid for another 1 minute")
	assert.Empty(t, Lifetime(map[string]interface{}{"exp": "soon"}, 0, fakeDate))
	assert.Empty(t, Lifetime(nil, 0, fakeDate))
}
