// Organization: Data in Peta
// Author: Arpana Shrivastva

// Package brand holds the organization and author names and prints the
// Data in Peta logo banner at the top of command output.
package brand

import (
	"fmt"
	"os"
	"runtime"
)

// Organization and Author of the software, shown in command headers, the
// GUIs and the build output.
const (
	Organization = "Data in Peta"
	Author       = "Arpana Shrivastva"
)

// Banner prints the Data in Peta logo and organization name above line, in
// the logo's colour when f is a terminal that shows colours.
func Banner(f *os.File, line string) {
	tile, bold, reset := "", "", ""
	if fi, err := f.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 &&
		runtime.GOOS != "windows" && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" {
		tile, bold, reset = "\x1b[1;38;2;129;140;248m", "\x1b[1m", "\x1b[0m"
	}
	fmt.Fprintf(f, "%s ╭──────╮%s\n", tile, reset)
	fmt.Fprintf(f, "%s │  DP  │%s  %s%s%s\n", tile, reset, bold, Organization, reset)
	fmt.Fprintf(f, "%s ╰──────╯%s  %s\n", tile, reset, line)
}
