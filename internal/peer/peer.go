// Package peer validates machine labels and public-key fingerprints.
package peer

import (
	"encoding/hex"
	"strings"
)

func ValidFingerprint(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

// Names are human-readable labels, not filesystem paths or authority.
func ValidName(value string) bool {
	if len(value) == 0 || len(value) > 63 || value == "." || value == ".." {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}
