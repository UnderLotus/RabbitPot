package assets

import (
	"embed"
	"html/template"
	"io"
)

//go:embed *.html
var fs embed.FS

var templates = template.Must(template.ParseFS(fs, "*.html"))

type PageData struct {
	Title    string
	Hostname string
	Firmware string
	Location string
	Action   string
	Error    string
}

func Render(w io.Writer, name string, data PageData) error {
	if templates.Lookup(name) == nil {
		name = "linux.html"
	}
	return templates.ExecuteTemplate(w, name, data)
}
