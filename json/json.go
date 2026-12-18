// Package json reads the JSON of a token. It accepts exactly what encoding/json
// accepts, which is far bigger: see the tests, comparing both.
package json

import (
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// maxDepth limits the nesting. encoding/json accepts 10000, but each level is
// a call, and the stack overflows long before: built by TinyGo, the page
// stopped at about 250 levels in a goroutine. A token made for it would stop
// the page; real ones have a few levels.
const maxDepth = 100

type parser struct {
	src   []byte
	pos   int
	depth int
}

// Object decodes an object: its values are string, float64, bool, nil,
// []interface{} or map[string]interface{}. It returns false if raw is anything
// else.
func Object(raw []byte) (map[string]interface{}, bool) {
	p := &parser{src: raw}
	v, ok := p.value()
	if p.space(); !ok || p.pos != len(raw) {
		return nil, false
	}
	obj, ok := v.(map[string]interface{})
	return obj, ok
}

func (p *parser) space() {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\r', '\n':
			p.pos++
		default:
			return
		}
	}
}

// next skips spaces and accepts c.
func (p *parser) next(c byte) bool {
	p.space()
	if p.pos < len(p.src) && p.src[p.pos] == c {
		p.pos++
		return true
	}
	return false
}

func (p *parser) value() (interface{}, bool) {
	p.space()
	if p.pos == len(p.src) {
		return nil, false
	}
	switch c := p.src[p.pos]; c {
	case '{', '[':
		p.pos++
		p.depth++
		defer func() { p.depth-- }()
		if p.depth > maxDepth {
			return nil, false
		}
		if c == '{' {
			return p.object()
		}
		return p.array()
	case '"':
		return p.str()
	case 't':
		return true, p.word("true")
	case 'f':
		return false, p.word("false")
	case 'n':
		return nil, p.word("null")
	}
	return p.number()
}

func (p *parser) word(w string) bool {
	if !strings.HasPrefix(string(p.src[p.pos:min(p.pos+len(w), len(p.src))]), w) {
		return false
	}
	p.pos += len(w)
	return true
}

func (p *parser) object() (interface{}, bool) {
	obj := map[string]interface{}{}
	if p.next('}') {
		return obj, true
	}
	for {
		p.space()
		if p.pos == len(p.src) || p.src[p.pos] != '"' {
			return nil, false
		}
		key, ok := p.str()
		if !ok || !p.next(':') {
			return nil, false
		}
		v, ok := p.value()
		if !ok {
			return nil, false
		}
		obj[key] = v
		if p.next('}') {
			return obj, true
		}
		if !p.next(',') {
			return nil, false
		}
	}
}

func (p *parser) array() (interface{}, bool) {
	list := []interface{}{}
	if p.next(']') {
		return list, true
	}
	for {
		v, ok := p.value()
		if !ok {
			return nil, false
		}
		list = append(list, v)
		if p.next(']') {
			return list, true
		}
		if !p.next(',') {
			return nil, false
		}
	}
}

func (p *parser) digits() bool {
	start := p.pos
	for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
		p.pos++
	}
	return p.pos > start
}

func (p *parser) at(chars string) bool {
	if p.pos < len(p.src) && strings.IndexByte(chars, p.src[p.pos]) >= 0 {
		p.pos++
		return true
	}
	return false
}

func (p *parser) number() (interface{}, bool) {
	start := p.pos
	p.at("-")
	if !p.at("0") && !p.digits() {
		return nil, false
	}
	if p.at(".") && !p.digits() {
		return nil, false
	}
	if p.at("eE") {
		p.at("+-")
		if !p.digits() {
			return nil, false
		}
	}
	f, err := strconv.ParseFloat(string(p.src[start:p.pos]), 64)
	return f, err == nil // too large
}

func (p *parser) str() (string, bool) {
	p.pos++
	var b strings.Builder
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		switch {
		case c == '"':
			p.pos++
			return b.String(), true
		case c < ' ':
			return "", false
		case c == '\\':
			r, ok := p.escape()
			if !ok {
				return "", false
			}
			b.WriteRune(r)
		default:
			// Invalid bytes become U+FFFD.
			r, size := utf8.DecodeRune(p.src[p.pos:])
			b.WriteRune(r)
			p.pos += size
		}
	}
	return "", false
}

func (p *parser) escape() (rune, bool) {
	p.pos++
	if p.pos == len(p.src) {
		return 0, false
	}
	c := p.src[p.pos]
	p.pos++
	if i := strings.IndexByte(`"\/bfnrt`, c); i >= 0 {
		return rune("\"\\/\b\f\n\r\t"[i]), true
	}
	if c != 'u' {
		return 0, false
	}
	r, ok := p.hex()
	if ok && utf16.IsSurrogate(r) {
		// A pair, or U+FFFD for the half of one.
		if p.pos+1 < len(p.src) && p.src[p.pos] == '\\' && p.src[p.pos+1] == 'u' {
			start := p.pos
			p.pos += 2
			low, valid := p.hex()
			if !valid {
				return 0, false
			}
			if full := utf16.DecodeRune(r, low); full != utf8.RuneError {
				return full, true
			}
			p.pos = start
		}
		return utf8.RuneError, true
	}
	return r, ok
}

func (p *parser) hex() (rune, bool) {
	if p.pos+4 > len(p.src) {
		return 0, false
	}
	var r rune
	for _, c := range p.src[p.pos : p.pos+4] {
		switch {
		case c >= '0' && c <= '9':
			c -= '0'
		case c >= 'a' && c <= 'f':
			c -= 'a' - 10
		case c >= 'A' && c <= 'F':
			c -= 'A' - 10
		default:
			return 0, false
		}
		r = r<<4 | rune(c)
	}
	p.pos += 4
	return r, true
}

// Indent lays out a valid JSON with two spaces by level. The order of the keys
// and the way values are written are kept.
func Indent(raw []byte) string {
	var b strings.Builder
	level := 0
	line := func() {
		b.WriteByte('\n')
		for range level {
			b.WriteString("  ")
		}
	}
	quoted, opened := false, false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if quoted {
			b.WriteByte(c)
			if c == '\\' && i+1 < len(raw) {
				i++
				b.WriteByte(raw[i])
			} else if c == '"' {
				quoted = false
			}
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			continue
		}
		closing := c == '}' || c == ']'
		if opened && !closing { // {} and [] stay on one line
			level++
			line()
		}
		if closing && !opened {
			level--
			line()
		}
		opened = c == '{' || c == '['
		b.WriteByte(c)
		switch c {
		case '"':
			quoted = true
		case ',':
			line()
		case ':':
			b.WriteByte(' ')
		}
	}
	return b.String()
}
