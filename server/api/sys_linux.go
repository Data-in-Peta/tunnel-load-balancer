// Organization: Data in Peta
// Author: Arpana Shrivastva

package server

import "os"

func openFDs() (int, error) {
	ents, err := os.ReadDir("/proc/self/fd")
	return len(ents), err
}
