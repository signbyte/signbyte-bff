package routes

import (
	"context"
	"errors"
	"io"

	"go.uber.org/zap"
)

// copyChunk is how much of the document service's body is read at a time.
const copyChunk = 32 << 10

// errBodyLength is what a copy fails with when the document service's body is not
// the length it declared: the receiver's read fails with it, never a clean end.
var errBodyLength = errors.New("the document's bytes are not the length declared for them")

// guardedBody hands a document's bytes onward and checks their length on the way.
// A mismatch is only known at the body's end, when the declared Content-Length has
// already been written to the browser, so the check has to be able to fail the copy
// itself: the reader counts what it reads, reads at most one byte beyond the declared
// length, and never releases the last byte it holds until the source's body has ended
// with exactly the declared length. A body that is short, or long by even one byte,
// ends in an error and the held byte is never handed on, so the receiver gets fewer
// bytes than the length it was promised and its read fails, never a clean end.
type guardedBody struct {
	src      io.ReadCloser
	limited  io.Reader
	size     int64
	log      *zap.Logger
	read     int64
	buf      []byte
	held     bool
	heldByte byte
	out      []byte
	err      error
}

// newGuardedBody wraps src, whose body is declared to be size bytes long. Closing the
// guard closes src.
func newGuardedBody(src io.ReadCloser, size int64, log *zap.Logger) *guardedBody {
	return &guardedBody{
		src: src, limited: io.LimitReader(src, size+1), size: size, log: log,
		buf: make([]byte, copyChunk+1),
	}
}

// prime reads ahead before the answer's status is chosen, so a body that is already
// known to be wrong answers an error status and not a 200 that fails: a document
// that fits one piece is read to its end and checked whole, and a larger one has its
// first piece read, which is enough to refuse an empty or a missing body. What it
// reads is kept for the copy.
func (g *guardedBody) prime() error {
	g.fill()
	for g.size <= copyChunk && g.err == nil {
		g.fill()
	}
	if g.err != nil && !errors.Is(g.err, io.EOF) {
		return g.err
	}

	return nil
}

// Read hands on the bytes that are safe to release.
func (g *guardedBody) Read(p []byte) (int, error) {
	for len(g.out) == 0 {
		if g.err != nil {
			return 0, g.err
		}
		g.fill()
	}
	n := copy(p, g.out)
	g.out = g.out[n:]

	return n, nil
}

// Close closes the source's body, and with it the call's context when the body came
// from BodyWithCancel.
func (g *guardedBody) Close() error { return g.src.Close() }

// fill reads one piece of the source's body and decides what of it can be released.
func (g *guardedBody) fill() {
	start := 0
	if g.held {
		g.buf[0] = g.heldByte
		start = 1
	}
	n, err := g.limited.Read(g.buf[start:])
	g.read += int64(n)
	total := start + n

	switch {
	case g.read > g.size:
		// Longer than declared, found without reading it all: nothing of this
		// piece is released, and what was released before it stopped a byte short
		// of the length the receiver was promised.
		g.fail()
	case errors.Is(err, io.EOF):
		if g.read != g.size {
			g.fail()

			return
		}
		g.out, g.held, g.err = append(g.out, g.buf[:total]...), false, io.EOF
	case err != nil:
		g.log.Error("a document's bytes could not be read to the end",
			zap.Int64("declaredBytes", g.size), zap.Int64("readBytes", g.read),
			zap.Bool("timedOut", errors.Is(err, context.DeadlineExceeded)))
		g.err = errors.New("the document's bytes could not be read to the end")
		g.out, g.held = nil, false
	case total > 0:
		g.out, g.heldByte, g.held = append(g.out, g.buf[:total-1]...), g.buf[total-1], true
	}
}

// fail ends the copy with an error and logs the declared length beside the measured
// one, and no name and no id.
func (g *guardedBody) fail() {
	g.log.Error("a document's bytes are not the length declared for them",
		zap.Int64("declaredBytes", g.size), zap.Int64("readBytes", g.read))
	g.err = errBodyLength
	g.out, g.held = nil, false
}
