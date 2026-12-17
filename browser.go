package main

import (
	"time"

	"github.com/realPy/hogosuru-jwtdecoder/json"

	"github.com/realPy/hogosuru/v2/dom"
	"github.com/realPy/hogosuru/v2/locale"
)

// formatDate uses the browser, which knows the reader's time zone.
func formatDate(unix float64) string {
	text, _ := locale.DateMilli(unix*1000, locale.DateOptions{
		Language: "en-GB",
		Day:      "numeric", Month: "short", Year: "numeric", Hour: "2-digit", Minute: "2-digit",
	})
	return text
}

// copyJSON puts the indented JSON in the clipboard and says so on the button.
func copyJSON(button dom.HTMLButtonElement, raw []byte) {
	go func() {
		text := "Copied"
		// Browsers only offer the clipboard on https and localhost.
		copied, err := dom.Win().Navigator().Clipboard().WriteText(json.Indent(raw))
		if err == nil {
			_, err = copied.Await()
		}
		if err != nil {
			text = "Copy failed"
		}
		button.SetTextContent(text)
		time.Sleep(1600 * time.Millisecond)
		button.SetTextContent("Copy")
	}()
}
