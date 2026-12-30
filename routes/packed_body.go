package routes

import (
	"strings"

	"azugo.io/azugo"
	"github.com/valyala/fasthttp"

	pkerrors "github.com/gmb-lib/go-platform-kit/errors"
)

// The form reader under the framework unpacks a body sent with a
// Content-Encoding. The routes that read a form bound what they hold by the
// bytes that arrive, and a few of those can unpack to a file of the whole limit,
// so they take a body only as it is. A browser never packs a body it sends.

// refuseEncodedBody answers 415 with code to a request whose body is packed, and
// reports that it did; it is called before the body is read. "identity" says the
// body is as it is: the header is then dropped, as the form reader refuses any.
func refuseEncodedBody(ctx *azugo.Context, code string) bool {
	header := &ctx.Context().Request.Header
	for _, value := range header.PeekAll(fasthttp.HeaderContentEncoding) {
		for coding := range strings.SplitSeq(string(value), ",") {
			if coding = strings.TrimSpace(coding); coding != "" && !strings.EqualFold(coding, "identity") {
				ctx.Error(pkerrors.NewProblem(code,
					pkerrors.WithStatus(fasthttp.StatusUnsupportedMediaType),
					pkerrors.WithTitle("Packed request body"),
					pkerrors.WithPublicDetail("send the body as it is, without a Content-Encoding")))

				return true
			}
		}
	}
	header.Del(fasthttp.HeaderContentEncoding)

	return false
}
