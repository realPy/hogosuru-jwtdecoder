package main

import (
	"strings"
	"time"

	"github.com/realPy/hogosuru-jwtdecoder/jwt"
	"github.com/realPy/hogosuru-jwtdecoder/samples"
	"github.com/realPy/hogosuru-jwtdecoder/signature"
	"github.com/realPy/hogosuru-jwtdecoder/view"

	"github.com/realPy/hogosuru/v2/dom"
	"github.com/realPy/hogosuru/v2/signal"
)

// MainWindow links the page to what it shows. The user changes Token and Key;
// the rest is computed from them, see NewMainWindow.
type MainWindow struct {
	Token *signal.Signal[string] `hogosuru:"#jwttextarea" prop:"value"`
	Key   *signal.Signal[string] `hogosuru:"#keyjwt" prop:"value"`

	Colored  *signal.Memo[string] `hogosuru:"#colored" prop:"innerHTML"`
	Problems *signal.Memo[string] `hogosuru:"#error"`
	Header   *signal.Memo[string] `hogosuru:"#headerjwt" prop:"innerHTML"`
	Payload  *signal.Memo[string] `hogosuru:"#payloadjwt" prop:"innerHTML"`
	Life     *signal.Memo[string] `hogosuru:"#life" prop:"innerHTML"`
	AlgNote  *signal.Memo[string] `hogosuru:"#algnote"`

	KeyLabel *signal.Memo[string] `hogosuru:"#keylabel"`
	KeyHint  *signal.Memo[string] `hogosuru:"#keyjwt" prop:"placeholder"`
	KeyRows  *signal.Memo[int]    `hogosuru:"#keyjwt" prop:"rows"`

	VerdictClass *signal.Memo[string] `hogosuru:"#verdict" attr:"class"`
	Verdict      *signal.Memo[string] `hogosuru:"#verdict" prop:"innerHTML"`

	NoHeader  *signal.Memo[bool] `hogosuru:"#copyheader" attr:"hidden"`
	NoPayload *signal.Memo[bool] `hogosuru:"#copypayload" attr:"hidden"`

	TokenArea     dom.HTMLTextAreaElement `hogosuru:"#jwttextarea" on:"input:Typed"`
	ButtonTheme   dom.HTMLButtonElement   `hogosuru:"#theme" on:"click:ToggleTheme"`
	ButtonClear   dom.HTMLButtonElement   `hogosuru:"#clear" on:"click:Clear"`
	ButtonHeader  dom.HTMLButtonElement   `hogosuru:"#copyheader" on:"click:CopyHeader"`
	ButtonPayload dom.HTMLButtonElement   `hogosuru:"#copypayload" on:"click:CopyPayload"`
	ButtonSamples []dom.HTMLButtonElement `hogosuru:"[]button.sample" on:"click:PickSample"`

	decoded *signal.Memo[jwt.Token]
	status  *signal.Signal[jwt.Status]
	checks  int // signature checks started: only the last one matters
	loads   int // samples asked: the same
}

var algNotes = map[string]string{
	"HS256": "HMAC with SHA-256. The same secret signs and verifies the token.",
	"HS384": "HMAC with SHA-384. The same secret signs and verifies the token.",
	"HS512": "HMAC with SHA-512. The same secret signs and verifies the token.",
	"RS256": "RSA with SHA-256. A private key signs, the public key verifies.",
	"RS512": "RSA with SHA-512. A private key signs, the public key verifies.",
}

type verdict struct{ class, icon, title, text string }

const (
	iconCheck = "M5 15l6 6L23 7"
	iconCross = "M7 7l14 14M21 7L7 21"
	iconDash  = "M6 14h16"
)

var verdicts = map[jwt.Status]verdict{
	jwt.Empty:       {"", iconDash, "Not checked yet", "Paste a token first."},
	jwt.Malformed:   {"", iconDash, "Cannot be checked", "Fix the token first."},
	jwt.Unsupported: {"", iconDash, "Algorithm not supported", "This tool checks HS256, HS384, HS512, RS256 and RS512."},
	jwt.MissingKey:  {"", iconDash, "Not checked yet", "Enter the key to check the signature."},
	jwt.BadKey:      {"bad", iconCross, "Key not readable", "Paste an RSA public key in PEM format, starting with BEGIN PUBLIC KEY."},
	jwt.Invalid:     {"bad", iconCross, "Signature invalid", "The key is wrong, or the token was changed."},
	jwt.Valid:       {"ok", iconCheck, "Signature valid", "This key matches the token."},
	jwt.Unavailable: {"", iconDash, "Cannot be checked here", "Browsers only check signatures on https pages."},
}

// keyField describes the key expected by an algorithm.
type keyField struct {
	note, label, hint string
	rows              int
}

func keyFieldFor(t jwt.Token) keyField {
	alg := t.Alg()
	f := keyField{algNotes[alg], "Shared secret", "Secret used to sign the token", 1}
	switch {
	case t.Header == nil:
		f.note, f.label = "The signing algorithm will appear here.", "Key"
	case alg == "RS256", alg == "RS512":
		f.label, f.hint, f.rows = "Public key (PEM)", "-----BEGIN PUBLIC KEY-----", 4
	case f.note == "":
		f.note, f.label = "This algorithm cannot be verified here.", "Key"
	}
	return f
}

// NewMainWindow describes how everything follows from the token and the key.
func NewMainWindow() *MainWindow {
	w := &MainWindow{Token: signal.New(""), Key: signal.New("")}
	text := func(f func(jwt.Token) string) *signal.Memo[string] {
		return signal.Computed(func() string { return f(w.decoded.Get()) })
	}

	w.decoded = signal.ComputedFunc(func() jwt.Token { return jwt.Decode(w.Token.Get()) }, nil)
	w.Colored = signal.Computed(func() string { return view.Token(w.Token.Get()) })
	w.Problems = text(func(t jwt.Token) string { return strings.Join(t.Problems, " ") })
	w.Header = text(func(t jwt.Token) string { return view.JSON(t.HeaderJSON, formatDate) })
	w.Payload = text(func(t jwt.Token) string { return view.JSON(t.PayloadJSON, formatDate) })
	w.Life = text(func(t jwt.Token) string {
		return view.Lifetime(t.Payload, float64(time.Now().Unix()), formatDate)
	})
	w.NoHeader = signal.Computed(func() bool { return w.decoded.Get().HeaderJSON == nil })
	w.NoPayload = signal.Computed(func() bool { return w.decoded.Get().PayloadJSON == nil })

	field := signal.Computed(func() keyField { return keyFieldFor(w.decoded.Get()) })
	w.AlgNote = signal.Computed(func() string { return field.Get().note })
	w.KeyLabel = signal.Computed(func() string { return field.Get().label })
	w.KeyHint = signal.Computed(func() string { return field.Get().hint })
	w.KeyRows = signal.Computed(func() int { return field.Get().rows })

	w.status = signal.New(jwt.Empty)
	signal.Effect(w.check)
	w.VerdictClass = signal.Computed(func() string { return verdicts[w.status.Get()].class })
	w.Verdict = signal.Computed(func() string {
		v := verdicts[w.status.Get()]
		return `<svg aria-hidden="true" width="24" height="24" viewBox="0 0 28 28" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="` + v.icon + `"/></svg>` +
			`<div><strong>` + v.title + `</strong><span>` + v.text + `</span></div>`
	})
	return w
}

// check asks the browser to verify the signature. The previous verdict stays
// until the answer, a few milliseconds later.
func (w *MainWindow) check() {
	w.checks++
	n := w.checks
	w.decoded.Get().Verify(w.Key.Get(), signature.Verify, func(s jwt.Status) {
		if n == w.checks {
			w.status.Set(s)
		}
	})
}

// LoadSample fills the page with a demo token, or empties it without a name.
func (w *MainWindow) LoadSample(name string) {
	w.loads++
	n := w.loads
	samples.Get(name, time.Now().Unix(), signature.SignHS256, func(token, key string) {
		if n != w.loads {
			return
		}
		signal.Batch(func() {
			w.Token.Set(token)
			w.Key.Set(key)
		})
		w.pressSample(name)
	})
}

func (w *MainWindow) pressSample(name string) {
	for _, button := range w.ButtonSamples {
		pressed := "false"
		if button.TextContent() == name {
			pressed = "true"
		}
		button.SetAttribute("aria-pressed", pressed)
	}
}

// Typed is called when the user edits the token: it is no longer a sample.
func (w *MainWindow) Typed(dom.InputEvent) {
	w.loads++
	w.pressSample("")
}

func (w *MainWindow) PickSample(e dom.PointerEvent) {
	button, _ := dom.As[dom.HTMLButtonElement](e.CurrentTarget())
	w.LoadSample(button.TextContent())
}

func (w *MainWindow) Clear(dom.PointerEvent) {
	w.LoadSample("")
	w.TokenArea.Focus()
}

func (w *MainWindow) CopyHeader(dom.PointerEvent) {
	copyJSON(w.ButtonHeader, w.decoded.Get().HeaderJSON)
}

func (w *MainWindow) CopyPayload(dom.PointerEvent) {
	copyJSON(w.ButtonPayload, w.decoded.Get().PayloadJSON)
}

// ToggleTheme switches the theme and remembers it. index.html applies it on load.
func (w *MainWindow) ToggleTheme(dom.PointerEvent) {
	root := dom.Doc().DocumentElement()
	theme := "light"
	if current, _, _ := root.GetAttribute("data-theme"); current == "light" {
		theme = "dark"
	}
	root.SetAttribute("data-theme", theme)

	// Storage can be blocked: the choice then lasts until the page is closed.
	if storage, err := dom.Win().LocalStorage(); err == nil {
		storage.SetItem("theme", theme)
	}
}
