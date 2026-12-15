// Organization: Data in Peta
// Author: Arpana Shrivastva

//go:build windows

package agent

// matchOwner: Windows ACLs are inherited from the state directory.
func matchOwner(path, dir string) error { return nil }

// FixOwnership: Windows ACLs are inherited from the state directory.
func FixOwnership(c *Config, cfgPath string) error { return nil }
