// Bounded metadata reads keep small, rewrite-only proxy documents out of
// unbounded io.ReadAll while preserving the streaming path for everything else.
package proxy

import (
	"errors"
	"io"
)

var errInvalidReadLimit = errors.New("proxy: invalid read limit")

// readBounded reads at most limit bytes from r. Callers pass limit+1 and
// compare the length to detect oversized documents without buffering them
// without bound.
func readBounded(r io.Reader, limit int64) ([]byte, error) {
	if limit < 0 {
		return nil, errInvalidReadLimit
	}
	size := int64(32 << 10)
	if limit < size {
		size = limit
	}
	out := make([]byte, 0, int(size)+1)
	buf := make([]byte, 32<<10)
	for int64(len(out)) < limit {
		want := int64(len(buf))
		if remain := limit - int64(len(out)); remain < want {
			want = remain
		}
		n, err := r.Read(buf[:want])
		out = append(out, buf[:n]...)
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}
