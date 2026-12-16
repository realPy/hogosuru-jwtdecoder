package main

import (
	"bytes"
	"encoding/json"
	"syscall/js"
	"time"

	"github.com/realPy/hogosuru-jwtdecoder/jwt"
	"github.com/realPy/hogosuru-jwtdecoder/samples"
	"github.com/realPy/hogosuru-jwtdecoder/view"

	"github.com/realPy/hogosuru"
	"github.com/realPy/hogosuru/base/document"
	"github.com/realPy/hogosuru/base/event"
	"github.com/realPy/hogosuru/base/fetch"
	"github.com/realPy/hogosuru/base/htmlbuttonelement"
	"github.com/realPy/hogosuru/base/htmldivelement"
	"github.com/realPy/hogosuru/base/htmllabelelement"
	"github.com/realPy/hogosuru/base/htmltextareaelement"
	"github.com/realPy/hogosuru/base/node"
	"github.com/realPy/hogosuru/base/promise"
	"github.com/realPy/hogosuru/base/response"
	"github.com/realPy/hogosuru/base/window"
	"github.com/realPy/hogosuru/hogosurudebug"
	"github.com/realPy/hogosuru/htmlstruct"
	"github.com/realPy/hogosuru/routing"
)

type MainWindow struct {
	TextAreaJWT htmltextareaelement.HtmlTextAreaElement `hogosuru:"#jwttextarea"`
	TextAreaKey htmltextareaelement.HtmlTextAreaElement `hogosuru:"#keyjwt"`
	LabelKey    htmllabelelement.HtmlLabelElement       `hogosuru:"#keylabel"`

	Colored htmldivelement.HtmlDivElement `hogosuru:"#colored"`
	Error   htmldivelement.HtmlDivElement `hogosuru:"#error"`
	Header  htmldivelement.HtmlDivElement `hogosuru:"#headerjwt"`
	AlgNote htmldivelement.HtmlDivElement `hogosuru:"#algnote"`
	Payload htmldivelement.HtmlDivElement `hogosuru:"#payloadjwt"`
	Life    htmldivelement.HtmlDivElement `hogosuru:"#life"`
	Verdict htmldivelement.HtmlDivElement `hogosuru:"#verdict"`

	ButtonTheme       htmlbuttonelement.HtmlButtonElement   `hogosuru:"#theme"`
	ButtonClear       htmlbuttonelement.HtmlButtonElement   `hogosuru:"#clear"`
	ButtonCopyHeader  htmlbuttonelement.HtmlButtonElement   `hogosuru:"#copyheader"`
	ButtonCopyPayload htmlbuttonelement.HtmlButtonElement   `hogosuru:"#copypayload"`
	ButtonSamples     []htmlbuttonelement.HtmlButtonElement `hogosuru:"[]button.sample"`

	token jwt.Token
}

var algNotes = map[string]string{
	"HS256": "HMAC with SHA-256. The same secret signs and verifies the token.",
	"HS384": "HMAC with SHA-384. The same secret signs and verifies the token.",
	"HS512": "HMAC with SHA-512. The same secret signs and verifies the token.",
	"RS256": "RSA with SHA-256. A private key signs, the public key verifies.",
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
	jwt.Unsupported: {"", iconDash, "Algorithm not supported", "This tool checks HS256, HS384, HS512 and RS256."},
	jwt.MissingKey:  {"", iconDash, "Not checked yet", "Enter the key to check the signature."},
	jwt.BadKey:      {"bad", iconCross, "Key not readable", "Paste an RSA public key in PEM format, starting with BEGIN PUBLIC KEY."},
	jwt.Invalid:     {"bad", iconCross, "Signature invalid", "The key is wrong, or the token was changed."},
	jwt.Valid:       {"ok", iconCheck, "Signature valid", "This key matches the token."},
}

// formatDate uses the browser, which knows the reader's time zone.
func formatDate(unix float64) string {
	date := js.Global().Get("Date").New(unix * 1000)
	return date.Call("toLocaleString", "en-GB", map[string]interface{}{
		"day": "numeric", "month": "short", "year": "numeric", "hour": "2-digit", "minute": "2-digit",
	}).String()
}

func (w *MainWindow) InitMainComponents(d document.Document) {

	w.TextAreaJWT.OnInput(func(e event.Event) {
		w.pressSample("")
		w.renderToken()
	})
	w.TextAreaKey.OnInput(func(e event.Event) {
		w.renderVerdict()
	})

	for _, button := range w.ButtonSamples {
		name := button.TextContent_()
		button.OnClick(func(e event.Event) {
			w.loadSample(name)
		})
	}
	w.ButtonClear.OnClick(func(e event.Event) {
		w.loadSample("")
		w.TextAreaJWT.Focus()
	})

	w.ButtonCopyHeader.OnClick(func(e event.Event) {
		copyJSON(w.ButtonCopyHeader, w.token.HeaderJSON)
	})
	w.ButtonCopyPayload.OnClick(func(e event.Event) {
		copyJSON(w.ButtonCopyPayload, w.token.PayloadJSON)
	})

	w.ButtonTheme.OnClick(func(e event.Event) {
		toggleTheme(d)
	})

	w.loadSample("HS256")
}

// loadSample fills the page with a demo token, or empties it without a name.
func (w *MainWindow) loadSample(name string) {
	token, key := samples.Get(name, time.Now().Unix())
	w.TextAreaJWT.SetValue(token)
	w.TextAreaKey.SetValue(key)
	w.pressSample(name)
	w.renderToken()
}

func (w *MainWindow) pressSample(name string) {
	for _, button := range w.ButtonSamples {
		pressed := "false"
		if button.TextContent_() == name {
			pressed = "true"
		}
		button.SetAttribute("aria-pressed", pressed)
	}
}

func (w *MainWindow) renderToken() {
	raw, err := w.TextAreaJWT.Value()
	if !hogosuru.AssertErr(err) {
		return
	}
	w.token = jwt.Decode(raw)

	w.Colored.SetInnerHTML(view.Token(raw))
	problems := ""
	for _, problem := range w.token.Problems {
		problems += problem + " "
	}
	w.Error.SetTextContent(problems)

	w.Header.SetInnerHTML(view.JSON(w.token.HeaderJSON, formatDate))
	w.Payload.SetInnerHTML(view.JSON(w.token.PayloadJSON, formatDate))
	w.Life.SetInnerHTML(view.Lifetime(w.token.Payload, float64(time.Now().Unix()), formatDate))
	w.ButtonCopyHeader.ToggleAttribute("hidden", w.token.HeaderJSON == nil)
	w.ButtonCopyPayload.ToggleAttribute("hidden", w.token.PayloadJSON == nil)

	alg := w.token.Alg()
	note, label, placeholder, rows := algNotes[alg], "Shared secret", "Secret used to sign the token", 1
	switch {
	case w.token.Header == nil:
		note, label = "The signing algorithm will appear here.", "Key"
	case alg == "RS256":
		label, placeholder, rows = "Public key (PEM)", "-----BEGIN PUBLIC KEY-----", 4
	case note == "":
		note, label = "This algorithm cannot be verified here.", "Key"
	}
	w.AlgNote.SetTextContent(note)
	w.LabelKey.SetTextContent(label)
	w.TextAreaKey.SetPlaceholder(placeholder)
	w.TextAreaKey.SetRows(rows)

	w.renderVerdict()
}

func (w *MainWindow) renderVerdict() {
	key, err := w.TextAreaKey.Value()
	if !hogosuru.AssertErr(err) {
		return
	}
	v := verdicts[w.token.Verify(key)]
	w.Verdict.SetAttribute("class", v.class)
	w.Verdict.SetInnerHTML(`<svg aria-hidden="true" width="24" height="24" viewBox="0 0 28 28" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="` + v.icon + `"/></svg>` +
		`<div><strong>` + v.title + `</strong><span>` + v.text + `</span></div>`)
}

// copyJSON puts the indented JSON in the clipboard and says so on the button.
func copyJSON(button htmlbuttonelement.HtmlButtonElement, raw []byte) {
	say := func(text string) {
		button.SetTextContent(text)
		time.AfterFunc(1600*time.Millisecond, func() { button.SetTextContent("Copy") })
	}

	var buf bytes.Buffer
	json.Indent(&buf, raw, "", "  ")

	// Browsers only offer the clipboard on https and localhost.
	clipboard := js.Global().Get("navigator").Get("clipboard")
	if !clipboard.Truthy() {
		say("Copy failed")
		return
	}
	var done, failed js.Func
	release := func() {
		done.Release()
		failed.Release()
	}
	done = js.FuncOf(func(js.Value, []js.Value) interface{} {
		release()
		say("Copied")
		return nil
	})
	failed = js.FuncOf(func(js.Value, []js.Value) interface{} {
		release()
		say("Copy failed")
		return nil
	})
	clipboard.Call("writeText", buf.String()).Call("then", done, failed)
}

// toggleTheme switches the theme and remembers it. index.html applies it on load.
func toggleTheme(d document.Document) {
	root, err := d.DocumentElement()
	if !hogosuru.AssertErr(err) {
		return
	}
	theme := "light"
	if root.JSObject().Get("dataset").Get("theme").Equal(js.ValueOf("light")) {
		theme = "dark"
	}
	root.SetAttribute("data-theme", theme)

	if win, err := window.New(); hogosuru.AssertErr(err) {
		// Storage can be blocked: the choice then lasts until the page is closed.
		if storage, err := win.LocalStorage(); err == nil {
			storage.SetItem("theme", theme)
		}
	}
}

func (w *MainWindow) OnLoad(d document.Document, n node.Node, route string) (*promise.Promise, []routing.Rendering) {

	var ret *promise.Promise

	if f, err := fetch.New("main.html"); hogosuru.AssertErr(err) {
		textpromise, _ := f.Then(func(r response.Response) *promise.Promise {

			if promise, err := r.Text(); hogosuru.AssertErr(err) {
				return &promise
			}

			return nil

		}, nil)

		textpromise.Then(func(i interface{}) *promise.Promise {

			if element, err := d.DocumentElement(); hogosuru.AssertErr(err) {

				element.SetInnerHTML(i.(string))
				if hogosuru.AssertErr(htmlstruct.Unmarshal(d, w)) {
					w.InitMainComponents(d)
				}
			}
			return nil
		}, nil)

		ret = &textpromise
	}

	return ret, []routing.Rendering{}
}

func (w *MainWindow) OnEndChildsRendering() {

}
func (w *MainWindow) OnEndChildRendering(r routing.Rendering) {

}

func (w *MainWindow) Node(r routing.Rendering) node.Node {

	return node.Node{}
}

func (w *MainWindow) OnUnload() {

}

func main() {

	hogosuru.Init()
	hogosurudebug.EnableDebug()

	routing.Router().DefaultRendering(&MainWindow{})
	routing.Router().Start(routing.HASHROUTE)

	ch := make(chan struct{})
	<-ch

}
