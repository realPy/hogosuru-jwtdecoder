package main

import (
	"github.com/realPy/hogosuru/v2/core"
	"github.com/realPy/hogosuru/v2/dom"
	"github.com/realPy/hogosuru/v2/fetch"
)

//go:generate go run github.com/realPy/hogosuru/v2/cmd/hogogen

func main() {
	if err := start(); err != nil {
		println("jwtdecode:", err.Error())
		dom.Doc().Body().SetTextContent("The decoder could not be loaded. Reload the page, or try another browser.")
	}
	select {}
}

// start replaces the content of index.html with the page, and links it.
func start() error {
	page, err := fetch.Text("main.html")
	if err != nil {
		return err
	}
	if err := dom.Doc().DocumentElement().SetInnerHTML(page); err != nil {
		return err
	}
	var scope core.Scope // never closed: the page lasts as long as the program
	window := NewMainWindow()
	if err := window.Bind(&scope, dom.Doc()); err != nil {
		return err
	}
	window.LoadSample("HS256")
	return nil
}
