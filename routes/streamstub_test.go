package routes

import (
	"bytes"
	"io"
	"net/http"
	"strconv"
	"sync/atomic"

	"github.com/gmb-lib/go-authbyte/authclient"
)

// trackedBody is a body that counts its closes.
type trackedBody struct {
	io.Reader
	closed *atomic.Int32
}

func (b trackedBody) Close() error {
	if b.closed != nil {
		b.closed.Add(1)
	}

	return nil
}

// streamFromBuffered answers a streamed call from a canned buffered answer: its body
// as a stream, with the length it has declared, so the doers that only know the
// buffered answer serve the streamed call too.
func streamFromBuffered(resp *authclient.BackgroundResponse, err error) (*authclient.StreamResponse, error) {
	if err != nil {
		return nil, err
	}
	h := resp.Header.Clone()
	if h == nil {
		h = http.Header{}
	}
	h.Set("Content-Length", strconv.Itoa(len(resp.Body)))

	return &authclient.StreamResponse{
		StatusCode: resp.StatusCode, Header: h, Body: io.NopCloser(bytes.NewReader(resp.Body)),
	}, nil
}

// patternReader answers n bytes of a fixed pattern, so a body of any length is made
// without being held.
type patternReader struct {
	left, off int64
}

func pattern(n int64) *patternReader { return &patternReader{left: n} }

func (p *patternReader) Read(b []byte) (int, error) {
	if p.left <= 0 {
		return 0, io.EOF
	}
	n := min(int64(len(b)), p.left)
	for i := int64(0); i < n; i++ {
		b[i] = byte((p.off + i) * 31)
	}
	p.off += n
	p.left -= n

	return int(n), nil
}
