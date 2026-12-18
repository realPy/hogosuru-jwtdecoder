package json

import (
	"bytes"
	stdjson "encoding/json"
	"math/rand/v2"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// check compares with encoding/json, and reports whether raw is an object.
func check(t *testing.T, raw []byte) bool {
	t.Helper()
	var want map[string]interface{}
	valid := stdjson.Unmarshal(raw, &want) == nil && want != nil
	got, ok := Object(raw)
	if ok != valid || valid && !reflect.DeepEqual(got, want) {
		t.Fatalf("%q:\ngot  %v %v\nwant %v %v", raw, got, ok, want, valid)
	}
	if valid {
		var b bytes.Buffer
		if err := stdjson.Indent(&b, raw, "", "  "); err != nil {
			t.Fatal(err)
		}
		if got, want := Indent(raw), strings.TrimRight(b.String(), " \t\r\n"); got != want {
			t.Fatalf("%q:\ngot  %q\nwant %q", raw, got, want)
		}
	}
	return valid
}

var examples = []string{
	``, ` `, `null`, `1`, `"a"`, `[]`, `{}`, ` { } `, `{"a":{}}`, `{"a":[]}`, `{"a":[ ],"b":[{}]}`,
	`{"iss":"https://a.b/c?d=e&f","n":12345678901234567890,"x":-0.5e+3,"l":[1,"2",null,true,false,{"z":[[]]}]}`,
	`{"a":1,"a":2}`, `{"a":01}`, `{"a":-}`, `{"a":1.}`, `{"a":.5}`, `{"a":1e}`, `{"a":1e999}`, `{"a":1e-999}`, `{"a":+1}`,
	`{"a":tru}`, `{"a":nullx}`, `{"a"}`, `{"a":}`, `{"a":1,}`, `{,}`, `{a:1}`, `{"a":1}}`, `{"a":1} x`, `{"a":[1,]}`, `{"a":[1 2]}`,
	`{"a":"\u00e9\ud83d\ude00\/\b\f\n\r\t\"\\"}`, `{"a":"\ud83d"}`, `{"a":"\ud83dx"}`, `{"a":"\ud83d\ud83d\ude00"}`, `{"a":"\ude00\ud83d"}`,
	`{"a":"\ud83d\u0041"}`, `{"a":"\ud83d\n"}`, `{"a":"\ud83d\u00"}`, `{"a":"\u12g4"}`, `{"a":"\x"}`, `{"a":"\`, `{"a":"`, `{"a":"\U0041"}`,
	"{\"a\":\"\n\"}", "{\"a\":\"\x7f\xff\xe2\x82\"}", "{\"\xff\":1}", "\ufeff{}", "{\"a\":\"\u2028<>&\"}", "{\x00}",
}

func TestExamples(t *testing.T) {
	for _, s := range examples {
		check(t, []byte(s))
	}
	nested := func(n int) []byte {
		return []byte(`{"a":` + strings.Repeat("[", n-1) + strings.Repeat("]", n-1) + "}")
	}
	for _, n := range []int{maxDepth - 1, maxDepth} {
		check(t, nested(n))
	}
	// Deeper, refused, where encoding/json goes to 10000.
	for _, n := range []int{maxDepth + 1, 10000, 100000} {
		if _, ok := Object(nested(n)); ok {
			t.Errorf("depth %d accepted", n)
		}
	}
}

// Mutations of the examples, most of them being invalid.
func TestRandom(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	const bytes = "{}[]:,\"\\ \n0123456789.eE+-truefalsnudDb\xff\xe9"
	valid := 0
	for range 300000 {
		raw := []byte(examples[r.IntN(len(examples))])
		for range 1 + r.IntN(3) {
			i := r.IntN(len(raw) + 1)
			switch c := bytes[r.IntN(len(bytes))]; {
			case i < len(raw) && r.IntN(3) == 0:
				raw = append(raw[:i], raw[i+1:]...)
			case i < len(raw) && r.IntN(2) == 0:
				raw[i] = c
			default:
				raw = append(raw[:i], append([]byte{c}, raw[i:]...)...)
			}
		}
		if check(t, raw) {
			valid++
		}
	}
	if valid < 10000 {
		t.Fatalf("only %d valid", valid)
	}
}

func FuzzObject(f *testing.F) {
	if runtime.GOOS == "js" {
		f.Skip("the seeds are read from a file system")
	}
	for _, s := range examples {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) { check(t, raw) })
}
