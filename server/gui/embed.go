// Organization: Data in Peta
// Author: Arpana Shrivastva

// Package gui embeds the built web GUI (gui/dist, produced by `npm run build`).
package gui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// Files returns the built GUI. It holds only .keep when the GUI was not built.
func Files() fs.FS {
	f, _ := fs.Sub(dist, "dist")
	return f
}
