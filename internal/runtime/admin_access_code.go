// The enrollment access code is an out-of-band trust root. This file renders it
// as a QR image so the operator can move it to another machine without
// transcribing 90 characters by hand; it never accepts an incoming code.
package runtime

import (
	"bytes"
	"image/png"
	"net/http"

	"github.com/boombuler/barcode"
	"github.com/boombuler/barcode/qr"
)

// accessCodeOnly is the exact string a client may paste after `hufu connect`.
// Anything else is refused before rendering, so a compromised tunnel value can
// never become a scannable instruction.
func validAccessCode(code string) bool {
	if len(code) < 12 || len(code) > 4096 {
		return false
	}
	for _, r := range code {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_', r == '.', r == ':', r == '/', r == '=':
		default:
			return false
		}
	}
	return true
}

func (r *Runtime) getAccessCodeQR(w http.ResponseWriter, req *http.Request) {
	pin := r.fingerprint
	if r.identity != nil {
		if value, err := r.identity.Fingerprint(); err == nil {
			pin = value
		}
	}
	code := r.accessCode(pin)
	if !validAccessCode(code) {
		adminError(w, 503, "access_code_unavailable")
		return
	}
	image, err := qr.Encode(code, qr.M, qr.Auto)
	if err != nil {
		adminError(w, 503, "access_code_unavailable")
		return
	}
	image, err = barcode.Scale(image, 384, 384)
	if err != nil {
		adminError(w, 503, "access_code_unavailable")
		return
	}
	var buffer bytes.Buffer
	if err := png.Encode(&buffer, image); err != nil {
		adminError(w, 503, "access_code_unavailable")
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	// The image embeds a trust anchor the operator is about to scan. It must
	// never be reachable from another origin's renderer.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buffer.Bytes())
}
