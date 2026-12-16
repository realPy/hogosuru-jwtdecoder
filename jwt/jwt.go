package jwt

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Token is the result of decoding a JWT. Decoding is lenient: every part that
// can be read is filled, and what went wrong is listed in Problems.
type Token struct {
	SigningInput string // "header.payload", exactly as signed
	HeaderJSON   []byte // nil if the header can't be decoded
	PayloadJSON  []byte // nil if the payload can't be decoded
	Header       map[string]interface{}
	Payload      map[string]interface{}
	Signature    []byte
	Problems     []string
}

// Decode reads a JWT. Spaces and line breaks, common in pasted tokens, are ignored.
func Decode(raw string) Token {
	var t Token
	raw = strings.Join(strings.Fields(raw), "")
	if raw == "" {
		return t
	}

	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		t.Problems = append(t.Problems, fmt.Sprintf("A JWT has 3 parts separated by dots. This one has %d.", len(parts)))
	}

	var err error
	if t.HeaderJSON, t.Header, err = decodeObject(parts[0]); err != nil {
		t.Problems = append(t.Problems, "The header could not be decoded: "+err.Error()+".")
	}
	if len(parts) > 1 {
		if t.PayloadJSON, t.Payload, err = decodeObject(parts[1]); err != nil {
			t.Problems = append(t.Problems, "The payload could not be decoded: "+err.Error()+".")
		}
	}
	if len(parts) == 3 {
		t.SigningInput = parts[0] + "." + parts[1]
		if t.Signature, err = base64.RawURLEncoding.DecodeString(parts[2]); err != nil {
			t.Problems = append(t.Problems, "The signature is not valid base64url.")
		}
	}

	return t
}

// Alg returns the signing algorithm announced by the header.
func (t Token) Alg() string {
	alg, _ := t.Header["alg"].(string)
	return alg
}

func decodeObject(part string) ([]byte, map[string]interface{}, error) {
	raw, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return nil, nil, errors.New("it is not valid base64url")
	}
	var obj map[string]interface{}
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return nil, nil, errors.New("it is not a JSON object")
	}
	return raw, obj, nil
}
