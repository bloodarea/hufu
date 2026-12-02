// correlation.go issues server-side request correlation identifiers for audit
// trails. Identifiers are generated only by server code and never accepted from
// clients, so they cannot be forged to overwrite or spoof another request's
// audit history. They carry no credential material.
package runtime

import (
	"github.com/google/uuid"
)

// newCorrelationID returns a globally unique, non-guessable request identifier.
// It is deliberately opaque: operators correlate rows, not read meaning into it.
func newCorrelationID() string {
	return uuid.New().String()
}
