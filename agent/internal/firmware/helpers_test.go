package firmware

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
)

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func xmlName(local string) xml.Name { return xml.Name{Local: local} }
