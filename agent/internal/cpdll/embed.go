//go:build cpdll

package cpdll

import _ "embed"

//go:embed wmanager-cp.dll
var dll []byte
