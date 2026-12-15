package routes

import (
	"errors"
	"io"
	"time"

	"azugo.io/azugo"
	"github.com/valyala/fasthttp"
)

// A route that takes an uploaded file reads the request's body under a deadline that
// moves only while bytes arrive. The server's read timeout is for requests that are
// small, so it would cut a person on a slow link in the middle of a large file, while
// no deadline at all would let a sender that stops hold the memory of the body, and
// the person's upload slot, for ever.

// uploadReadChunk is the most taken from the connection in one read of the body.
const uploadReadChunk = 64 << 10

// uploadReadFirstBuffer is the most the buffer for a body is sized for up front from
// the length the sender declared; it grows from there as bytes arrive.
const uploadReadFirstBuffer = 1 << 20

// errUploadTooSlow ends a read whose window passed without the minimum rate.
var errUploadTooSlow = errors.New("the upload did not keep up its minimum rate within its window")

// errUploadTooLarge ends a read that went past the route's cap.
var errUploadTooLarge = errors.New("the upload is larger than the route accepts")

// pacedUpload reads a request's body stream. The read has a window of FILE_READ_STALL,
// with a deadline at its end: when at least FILE_READ_MIN_RATE times the window's
// length in bytes have arrived since the window began, a new window begins and the
// deadline moves to its end, never past the ceiling (FILE_READ_TIMEOUT). A sender
// slower than that rate is cut at the end of its window; one at or above it is read to
// the end or to the ceiling.
type pacedUpload struct {
	rc       *fasthttp.RequestCtx
	src      io.Reader
	window   time.Duration
	minBytes int64
	ceiling  time.Time

	deadline time.Time
	got      int64
}

// restart begins a window at now: the deadline is a window from now, or the ceiling
// when that is sooner, and nothing has arrived in it yet.
func (p *pacedUpload) restart(now time.Time) {
	p.deadline = now.Add(p.window)
	if p.deadline.After(p.ceiling) {
		p.deadline = p.ceiling
	}
	p.got = 0
	_ = p.rc.SetReadDeadline(p.deadline)
}

// Read takes the next piece of the body.
func (p *pacedUpload) Read(b []byte) (int, error) {
	if !time.Now().Before(p.deadline) {
		return 0, errUploadTooSlow
	}

	n, err := p.src.Read(b)
	p.got += int64(n)
	if n > 0 && p.got >= p.minBytes {
		p.restart(time.Now())
	}

	return n, err
}

// readPaced reads src to its end into a buffer no larger than limit.
func readPaced(src io.Reader, limit, declared int) ([]byte, error) {
	buf := make([]byte, 0, min(max(declared, 0), uploadReadFirstBuffer, limit))
	chunk := make([]byte, uploadReadChunk)

	for {
		n, err := src.Read(chunk)
		if n > 0 {
			if len(buf)+n > limit {
				return nil, errUploadTooLarge
			}
			buf = append(buf, chunk[:n]...)
		}
		if errors.Is(err, io.EOF) {
			return buf, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// readUploadBody reads the whole request body of an upload route, at most limit bytes,
// before the form is first read, and leaves it as the request's body so the form is
// parsed from the bytes read. A body that is not a stream (already whole in memory,
// or one that came over HTTP/2) is left as it is. A body over limit is refused as
// too large, with nothing read when its declared length is over; a sender that
// falls under the minimum rate or stops is cut at the end of its window and refused
// as a body that cannot be read. The caller answers the error and closes the
// connection after the answer (see closeAfter).
func (r *router) readUploadBody(ctx *azugo.Context, limit int) error {
	rc := ctx.Context()
	stream := rc.RequestBodyStream()
	if stream == nil {
		return nil
	}

	declared := rc.Request.Header.ContentLength()
	if declared > limit {
		return azugo.RequestEntityTooLargeError{}
	}

	cfg := r.Config()
	now := time.Now()
	// The ceiling counts from the start of the request, as the server saw it.
	start := rc.Time()
	if start.IsZero() || start.After(now) {
		start = now
	}
	p := &pacedUpload{
		rc:       rc,
		src:      stream,
		window:   cfg.FileReadStall,
		minBytes: max(1, int64(float64(cfg.FileReadMinRate)*cfg.FileReadStall.Seconds())),
		ceiling:  start.Add(cfg.FileReadTimeout),
	}
	p.restart(now)

	buf, err := readPaced(p, limit, declared)
	if err != nil {
		if errors.Is(err, errUploadTooLarge) {
			return azugo.RequestEntityTooLargeError{}
		}

		return azugo.BadRequestError{Description: "unable to read request body", Err: err}
	}

	// The body is whole: the deadline is not wanted while it is worked on.
	_ = rc.SetReadDeadline(time.Time{})
	rc.Request.SetBodyRaw(buf)

	return nil
}

// closeAfter ends the connection after the answer that is being written: the body
// of the request was not read to its end, so nothing more can be taken from it.
func closeAfter(ctx *azugo.Context) {
	ctx.Context().SetConnectionClose()
}
