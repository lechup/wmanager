// Package fonts holds the font the server's PDFs use (v1.2, requirement 14: the compliance report): DejaVu Sans
// 2.37, with every letter of the panel's languages (Polish and Romanian ones too), under its own license
// (dejavu/LICENSE: Bitstream Vera's and Arev's, DejaVu's changes public domain; in a folder of its own, as the font's
// license, not this package's), which lets it be shipped with a program, as it is here; checked against
// docs/architecture.md "License" on 2026-12-07. Its SHA-256:
// b4c632e3cdf9acc7f28758fb5a323c8524d7fc6660d46904d9b6cbe2809c419c (Debian's fonts-dejavu-core 2.37).
package fonts

import _ "embed"

// DejaVuSans is the font's file (TrueType).
//
//go:embed dejavu/DejaVuSans.ttf
var DejaVuSans []byte
