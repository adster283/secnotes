package secnotes

import (
	"embed"
	"io/fs"
)

//go:embed all:public
var embeddedPublic embed.FS

// PublicFS returns the embedded Hugo public/ static site filesystem rooted at public/.
func PublicFS() (fs.FS, error) {
	return fs.Sub(embeddedPublic, "public")
}
