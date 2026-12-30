package web

import "errors"

// ErrExternalAssets indicates a directory release is incomplete.
var ErrExternalAssets = errors.New("hufu: external web resources missing or invalid (resources/web must be next to the executable)")
