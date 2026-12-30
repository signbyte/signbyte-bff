package routes

import (
	"errors"
	"io"

	"azugo.io/azugo"
	"github.com/valyala/fasthttp"
)

// The server hands a route its request while the body is still arriving. A route that
// refuses an upload before reading it and then ends the exchange leaves the rest of the
// body unread on the connection, and the server drops at most a small part of that
// before it closes the connection under a sender that is still writing. Whatever sits
// between that sender and the person (a reverse proxy, most often) then reports its own
// failure in place of the refusal. So a refusal of an upload reads and discards the rest
// of the body first, up to the most the route takes, and only then answers.

// uploadDrainChunk is the most read from the request's body in one read. Small:
// every sender that stalls while being refused keeps one until the read timeout.
const uploadDrainChunk = 4 << 10

// errBodyOverBound ends a drain at the most an upload route takes.
var errBodyOverBound = errors.New("the request's body is larger than the route takes")

// protocolHTTP2 is what the server sets as the protocol of a request that came in as
// HTTP/2.
const protocolHTTP2 = "HTTP/2"

// drainRequestBody reads and discards what is left of the request's body. It reads at
// most bound bytes, and a body announced as larger is not read at all. It sets no
// deadline of its own: the read is under the one the server armed for the request, so a
// refused upload is held no longer than an accepted one would be. It reports whether
// the body was read to its end; on false the caller answers all the same and closes the
// connection after the answer. A request that came in as HTTP/2 is not drained: a
// refusal there ends one stream, and the connection is shared with other requests.
func drainRequestBody(rc *fasthttp.RequestCtx, bound int64) bool {
	if string(rc.Request.Header.Protocol()) == protocolHTTP2 {
		return true
	}

	stream := rc.RequestBodyStream()
	if stream == nil {
		// No body, or one that is whole in memory already: nothing is left on the wire.
		return true
	}

	if int64(rc.Request.Header.ContentLength()) > bound {
		return false
	}

	return discardWithin(stream, bound) == nil
}

// discardWithin reads r to its end and throws the bytes away. It stops with
// errBodyOverBound once more than bound bytes have come, and with the error of the
// read otherwise.
func discardWithin(r io.Reader, bound int64) error {
	buf := make([]byte, uploadDrainChunk)

	var total int64
	for {
		n, err := r.Read(buf)
		total += int64(n)
		if total > bound {
			return errBodyOverBound
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// drainRefusedUpload wraps an upload route so that any refusal it answers before the
// upload's body was read (a person over the limit of open uploads, a failed check)
// reads and drops the rest of the body first, up to bound, and reaches the sender. A
// route that has already decided to close the connection (a body it read and found cut
// or too large) is left as it is. When the body cannot be read to its end, the answer
// is sent all the same and the connection is closed after it.
func drainRefusedUpload(bound int64, next azugo.RequestHandler) azugo.RequestHandler {
	return func(ctx *azugo.Context) {
		next(ctx)

		if ctx.Response().StatusCode() < fasthttp.StatusBadRequest {
			return
		}
		if ctx.Response().Header.ConnectionClose() {
			return
		}
		if !drainRequestBody(ctx.Context(), bound) {
			ctx.Context().SetConnectionClose()
		}
	}
}

// drainRefused is drainRefusedUpload for a group of routes.
func drainRefused(bound int64) azugo.RequestHandlerFunc {
	return func(next azugo.RequestHandler) azugo.RequestHandler {
		return drainRefusedUpload(bound, next)
	}
}
