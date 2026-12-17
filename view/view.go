// Package view turns decoded tokens into HTML. Everything that comes from a
// token is untrusted, so it is always escaped here.
package view

import (
	"strconv"
	"strings"

	"github.com/realPy/hogosuru-jwtdecoder/json"
)

// FormatDate writes a Unix time, in seconds, for the reader.
type FormatDate func(unix float64) string

var segmentClass = []string{"h", "p", "s"}

// escape does the same as html.EscapeString, which is much bigger.
func escape(s string) string {
	var b strings.Builder
	start := 0
	for i := 0; i < len(s); i++ {
		var e string
		switch s[i] {
		case '<':
			e = "&lt;"
		case '>':
			e = "&gt;"
		case '&':
			e = "&amp;"
		case '"':
			e = "&#34;"
		case '\'':
			e = "&#39;"
		default:
			continue
		}
		b.WriteString(s[start:i])
		b.WriteString(e)
		start = i + 1
	}
	b.WriteString(s[start:])
	return b.String()
}

// Token colours each part of an encoded token.
func Token(raw string) string {
	var b strings.Builder
	for i, part := range strings.Split(raw, ".") {
		class := "extra"
		if i < len(segmentClass) {
			class = segmentClass[i]
		}
		if i > 0 {
			b.WriteString(`<span class="dot">.</span>`)
		}
		b.WriteString(`<span class="seg ` + class + `">` + escape(part) + `</span>`)
	}
	return b.String()
}

// JSON indents an object, one row per line, with the date next to each time claim.
// It works on the original bytes, so key order and large numbers are kept.
func JSON(raw []byte, date FormatDate) string {
	if raw == nil {
		return ""
	}
	var b strings.Builder
	for _, line := range strings.Split(json.Indent(raw), "\n") {
		text := strings.TrimLeft(line, " ")
		indent := len(line) - len(text)
		key, value := splitKey(text)

		b.WriteString(`<div class="row"><div style="padding-left:` + strconv.Itoa(indent) + `ch">`)
		if key != "" {
			b.WriteString(`<span class="k">` + escape(key) + `: </span>`)
		}
		b.WriteString(`<span class="v">` + escape(value) + `</span></div>`)
		if indent == 2 && isTimeClaim(key) {
			if unix, err := strconv.ParseFloat(strings.TrimSuffix(value, ","), 64); err == nil && validTime(unix) {
				b.WriteString(`<span class="date">` + escape(date(unix)) + `</span>`)
			}
		}
		b.WriteString(`</div>`)
	}
	return b.String()
}

// splitKey separates `"key": value`. The key keeps its quotes, and is empty for
// lines without one, such as array items.
func splitKey(line string) (key, value string) {
	if !strings.HasPrefix(line, `"`) {
		return "", line
	}
	for i := 1; i < len(line); i++ {
		switch line[i] {
		case '\\':
			i++
		case '"':
			if strings.HasPrefix(line[i+1:], ": ") {
				return line[:i+1], line[i+3:]
			}
			return "", line
		}
	}
	return "", line
}

func isTimeClaim(key string) bool {
	switch key {
	case `"iat"`, `"nbf"`, `"exp"`, `"auth_time"`:
		return true
	}
	return false
}

// validTime tells whether a JavaScript Date can represent this time.
func validTime(unix float64) bool {
	return unix > -8.64e12 && unix < 8.64e12
}

func timeClaim(claims map[string]interface{}, name string) (float64, bool) {
	v, ok := claims[name].(float64)
	return v, ok && validTime(v)
}

// Lifetime says when the token expires, with a progress bar when its issue
// date is known. It is empty for a token without expiry.
func Lifetime(claims map[string]interface{}, now float64, date FormatDate) string {
	exp, ok := timeClaim(claims, "exp")
	if !ok {
		return ""
	}
	nbf, hasNbf := timeClaim(claims, "nbf")
	iat, hasIat := timeClaim(claims, "iat")

	class, title := "ok", ""
	switch {
	case exp <= now:
		class, title = "bad", "Expired "+Duration(now-exp)+" ago"
	case hasNbf && nbf > now:
		class, title = "bad", "Not valid for another "+Duration(nbf-now)
	default:
		title = "Expires in " + Duration(exp-now)
	}

	out := `<div class="life ` + class + `"><p>` + title + `</p>`
	if hasIat && iat < exp {
		percent := min(max((now-iat)/(exp-iat)*100, 0), 100)
		out += `<div class="bar" aria-hidden="true"><div style="width:` + strconv.FormatFloat(percent, 'f', 1, 64) + `%"></div></div>` +
			`<div class="ends"><span>Issued ` + escape(date(iat)) + `</span><span>Expires ` + escape(date(exp)) + `</span></div>`
	}
	return out + `</div>`
}

// Duration writes a number of seconds with its largest unit, such as "5 months".
func Duration(seconds float64) string {
	units := []struct {
		size float64
		name string
	}{{31557600, "year"}, {2629800, "month"}, {86400, "day"}, {3600, "hour"}, {60, "minute"}, {1, "second"}}

	for _, u := range units {
		if seconds >= u.size || u.size == 1 {
			n := int64(seconds / u.size)
			if n == 1 {
				return "1 " + u.name
			}
			return strconv.FormatInt(n, 10) + " " + u.name + "s"
		}
	}
	return ""
}
