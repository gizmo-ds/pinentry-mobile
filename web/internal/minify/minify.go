package minify

import (
	"regexp"

	tminify "github.com/tdewolff/minify/v2"
	"github.com/tdewolff/minify/v2/css"
	"github.com/tdewolff/minify/v2/html"
	"github.com/tdewolff/minify/v2/js"
)

var jsMIME = regexp.MustCompile("^(application|text)/(x-)?(java|ecma)script$")

// HTML minifies a self-contained HTML document (markup, inline CSS, and inline JS)
// using tdewolff/minify/v2 while preserving quotes/tags and leaving <script type="application/json"> untouched.
func HTML(src string) (string, error) {
	m := tminify.New()
	m.Add("text/html", &html.Minifier{
		KeepQuotes:       true,
		KeepEndTags:      true,
		KeepDocumentTags: true,
	})
	m.AddFunc("text/css", css.Minify)
	m.AddFuncRegexp(jsMIME, js.Minify)
	return m.String("text/html", src)
}
