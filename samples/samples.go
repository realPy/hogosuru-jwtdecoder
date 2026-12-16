// Package samples holds the demo tokens offered by the page.
package samples

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
)

const secret = "demo-secret"

// Get returns the token and the key of a sample. HMAC samples are signed on
// the fly so that their dates stay relevant.
func Get(name string, now int64) (token, key string) {
	const hour = 3600
	current := sign(now-hour/4, now+hour)

	switch name {
	case "HS256":
		return current, secret
	case "RS256":
		return rs256Token, rs256Key
	case "Expired":
		return sign(now-9*24*hour, now-2*24*hour), "not-the-right-secret"
	case "Broken":
		return current[:strings.LastIndex(current, ".")], ""
	}
	return "", ""
}

func sign(iat, exp int64) string {
	enc := base64.RawURLEncoding
	payload := fmt.Sprintf(`{"iss":"https://auth.example.com","sub":"user_4821","name":"Zoé Martin","roles":["editor","billing"],"iat":%d,"exp":%d}`, iat, exp)
	input := enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc.EncodeToString([]byte(payload))
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(input))
	return input + "." + enc.EncodeToString(mac.Sum(nil))
}

// The private key of this pair was thrown away after signing. Expires in 2036.
const rs256Token = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImRlbW8ifQ.eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5jb20iLCJzdWIiOiJ1c2VyXzQ4MjEiLCJuYW1lIjoiWm_DqSBNYXJ0aW4iLCJyb2xlcyI6WyJlZGl0b3IiLCJiaWxsaW5nIl0sImlhdCI6MTc5MzYxMTgwMCwiZXhwIjoyMTA5MTQ0NjAwfQ.TIVbD2ijA2lwDfwhKDgl2cq1QoP5TJUCSBFqKoK04W3INwMGubE3V2zy9JksUHVigvXknThOp0L76uuaGnzCFO7JawtjGOCqT8jidFGoJ3c5KqsjkOCzJVlhs8aXOBb-t-Fum4Be5Bxgpep0pWjdsP23nZ_LXEOdHzSm-p8XPhKxwSxErKuX6BDJkQBbpYMxTViUyLGK7qAxlh0MOj1TQYtk-mapDrQ1OJdv0PLa2fY6XI3AT6MFUOuYfzo0oBY2Q3-Bd9FvVyODMFNRdYNrZbnqot3oDUNb60ZhG1CxbL9ZlgR08aqPwUa8Dfv3Bp4HUIx9IVaFd6q6bfkAioxNAA"

const rs256Key = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxa5iHPAYdMFLqNMvpFor
pDnAsDJmeg2BHZx+mvzMkIWHFJgVKIr7yugbw8hLfLFmfEwJhS1ejjKwMq+deZ4f
GdRVSouVcKNKYti3MCQbdiQudTTBN1Pv+QZpT6r/Gn7/c7XAd0+GKiHTp7ae2TrI
lmGGp6Aphk8B6Y4xhcdaqsn7uQXZviFmHTeGUKfIqcnAaczFBZudjG9XYRtLwtHr
h5HMHbqUzV3vzN7eWsg8A/2BXqlZ2okPDFdHRZ5WrCKQHVy8OnlJ8CLz8AdKEXIQ
t7A4UTEBOBjdnPeEvHnyGd0D48w6VUfr3VhTyosw1jg8ILCFVnB8WYCzxUFzQiFY
dQIDAQAB
-----END PUBLIC KEY-----
`
