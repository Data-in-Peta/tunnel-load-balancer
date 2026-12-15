// Organization: Data in Peta
// Author: Arpana Shrivastva

//go:build !linux

package server

import "errors"

func openFDs() (int, error) { return 0, errors.New("unsupported") }
