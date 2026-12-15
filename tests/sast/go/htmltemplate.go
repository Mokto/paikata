package config

import (
	"html/template"
	"net/http"
)

var safePage = template.Must(template.New("page").Parse("<p>{{.}}</p>"))

func RenderSafe(w http.ResponseWriter, r *http.Request) {
	// ok: go-text-template-html
	safePage.Execute(w, r.URL.Query().Get("q"))
}
