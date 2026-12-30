package routes

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"azugo.io/azugo"
)

// The public check is open to anyone, and a checked file costs memory and
// computing. Both are bounded for all clients together, each where it is spent:
// memory by the bytes that have arrived, held until the request ends, and
// computing by places taken only while this service computes. Nothing is held
// for a sender that sends nothing or for the wait for the signing service, so
// neither shuts the check for others.

const (
	// verifyCheckWait is how long a check waits for a place to look at the file.
	verifyCheckWait = 15 * time.Second
	// verifyCoverageWait is how long it waits for a place to read which files the
	// signatures cover. Longer: the signing service has answered by then, and an
	// answer without that list would read as "all signed".
	verifyCoverageWait = 30 * time.Second
)

// errVerifyNoRoom ends the read of a body there is no room to hold.
var errVerifyNoRoom = errors.New("no room to hold more of the files being checked")

// byteBudget is how many more bytes of the files being checked may be held.
type byteBudget struct {
	mu   sync.Mutex
	left int64
}

func newByteBudget(total int64) *byteBudget { return &byteBudget{left: total} }

// take reserves n bytes, or reports that there is not that much left.
func (b *byteBudget) take(n int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	if n > b.left {
		return false
	}
	b.left -= n

	return true
}

// give returns n bytes that were taken.
func (b *byteBudget) give(n int64) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.left += n
}

// chargedReader reads src and takes every byte that arrives from the budget.
// held is what it has taken, for the caller to give back.
type chargedReader struct {
	src    io.Reader
	budget *byteBudget
	held   int64
}

func (c *chargedReader) Read(p []byte) (int, error) {
	n, err := c.src.Read(p)
	if n > 0 {
		if !c.budget.take(int64(n)) {
			return 0, errVerifyNoRoom
		}
		c.held += int64(n)
	}

	return n, err
}

// readVerifyBody reads the whole request body, at most limit bytes, charging it
// to the budget as it arrives, and leaves it as the request's body for the form
// to be parsed from. held is what was charged, on a failure too: the caller gives
// it back when the request ends. The read is under the server's own read timeout.
func (r *router) readVerifyBody(ctx *azugo.Context, limit int) (held int64, err error) {
	rc := ctx.Context()
	declared := rc.Request.Header.ContentLength()
	if declared > limit {
		return 0, azugo.RequestEntityTooLargeError{}
	}

	stream := rc.RequestBodyStream()
	if stream == nil {
		// The body came whole.
		n := int64(len(rc.Request.Body()))
		if n > int64(limit) {
			return 0, azugo.RequestEntityTooLargeError{}
		}
		if !r.verifyBytes.take(n) {
			return 0, errVerifyNoRoom
		}

		return n, nil
	}

	src := &chargedReader{src: stream, budget: r.verifyBytes}
	body, err := readPaced(src, limit, declared)
	if errors.Is(err, errUploadTooLarge) {
		return src.held, azugo.RequestEntityTooLargeError{}
	}
	if err != nil {
		return src.held, err
	}
	rc.Request.SetBodyRaw(body)

	return src.held, nil
}

// places are what may be computed at once.
type places chan struct{}

// take waits up to wait for a place, and no longer than the request lasts.
func (p places) take(ctx context.Context, wait time.Duration) bool {
	timer := time.NewTimer(wait)
	defer timer.Stop()

	select {
	case p <- struct{}{}:
		return true
	case <-timer.C:
	case <-ctx.Done():
	}

	return false
}

// do runs work in a place, or reports that none came free within wait.
func (p places) do(ctx context.Context, wait time.Duration, work func()) bool {
	if !p.take(ctx, wait) {
		return false
	}
	defer func() { <-p }()

	work()

	return true
}
