package routes

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"mime/multipart"
	"strconv"
	"time"

	portalapi "github.com/signbyte/signbyte-bff"
	"github.com/signbyte/signbyte-bff/clients"
	"github.com/signbyte/signbyte-bff/routes/response"

	"azugo.io/azugo"
	"github.com/gmb-lib/go-authbyte/authclient"
	pkerrors "github.com/gmb-lib/go-platform-kit/errors"
	"github.com/gmb-lib/go-platform-kit/propagation"
	pkweb "github.com/gmb-lib/go-platform-kit/web"
	"github.com/valyala/fasthttp"
	"go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"
)

// multipartOverheadBytes is the room a multipart/form-data request gets beyond
// its file cap, for the boundaries, part headers and the small text fields that
// travel with the file.
const multipartOverheadBytes = portalapi.MultipartOverheadBytes

// uploadDocument forwards the user's upload to the document service on the user's
// behalf, so the stored document is owned by the user.
//
// @operationId PortalUploadDocument
// @title Upload a document
// @route /api/portal/v1/documents [post].
func (r *router) uploadDocument(ctx *azugo.Context) {
	if !r.documentsReady(ctx) {
		return
	}

	// A person holds only a few uploads open at once; one over the limit is refused
	// before the route reads its body (the wrapper in the router drops the rest of
	// the body before the answer, so that the answer reaches the sender).
	_, sess := sessionFromCtx(ctx)
	who := ""
	if sess != nil {
		who = sess.Subject
	}
	if !r.uploadSlots.acquire(who) {
		ctx.Log().Warn("a person's uploads are at the limit; the request was refused")
		ctx.Error(uploadsBusy())

		return
	}
	defer r.uploadSlots.release(who)

	obo, ok := r.onBehalf(ctx)
	if !ok {
		return
	}

	if refuseEncodedBody(ctx, "err:files:encodedBody") {
		return
	}

	// The upload is multipart/form-data; read the file + the caller's fields and
	// re-encode them for the document service (the framework parses multipart into
	// the form, so the raw body is not forwardable verbatim).
	// Hold the whole request to the upload cap plus the multipart framing, before
	// the form is first read; the framework answers 413 over it.
	limit := int(r.Config().DocumentUploadMaxBytes + multipartOverheadBytes)
	ctx.SetMaxBodySize(limit)

	// The body is read here, under the upload read deadline (FILE_READ_STALL,
	// FILE_READ_MIN_RATE, FILE_READ_TIMEOUT), and the form is parsed from the bytes.
	if err := r.readUploadBody(ctx, limit); err != nil {
		ctx.Error(err)
		closeAfter(ctx)

		return
	}

	fh, err := ctx.Form.File("file")
	if err != nil {
		ctx.Error(err) // ParamRequiredError → 400 when the file part is absent

		return
	}
	data, err := readUpload(fh)
	if err != nil {
		r.fail(ctx, err)

		return
	}

	fields := map[string]string{}
	pc, err := ctx.Form.StringOptional("preservation_class")
	if err != nil {
		ctx.Error(err)

		return
	}
	if pc != nil {
		fields["preservation_class"] = *pc
	}
	m, err := ctx.Form.StringOptional("mime")
	if err != nil {
		ctx.Error(err)

		return
	}
	if m != nil {
		fields["mime"] = *m
	}

	body, contentType, err := encodeUpload("file", fh.Filename, data, fields)
	if err != nil {
		r.fail(ctx, err)

		return
	}

	meta, err := r.Documents().Upload(ctx, obo, contentType, body)
	if err != nil {
		r.relayErr(ctx, err)

		return
	}

	ctx.StatusCode(fasthttp.StatusCreated)
	ctx.JSON(meta)
}

// readUpload reads an uploaded file part fully into memory.
func readUpload(fh *multipart.FileHeader) ([]byte, error) {
	f, err := fh.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	return io.ReadAll(f)
}

// encodeUpload builds a single-file multipart/form-data body plus the extra text
// fields the document service expects, and returns it with its Content-Type.
func encodeUpload(field, filename string, data []byte, fields map[string]string) ([]byte, string, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)

	part, err := w.CreateFormFile(field, filename)
	if err != nil {
		return nil, "", err
	}
	if _, err := part.Write(data); err != nil {
		return nil, "", err
	}
	for k, v := range fields {
		if err := w.WriteField(k, v); err != nil {
			return nil, "", err
		}
	}
	if err := w.Close(); err != nil {
		return nil, "", err
	}

	return buf.Bytes(), w.FormDataContentType(), nil
}

// listDocuments returns a page of the caller's own documents for the library view.
//
// @operationId PortalListDocuments
// @title List documents
// @route /api/portal/v1/documents [get].
func (r *router) listDocuments(ctx *azugo.Context) {
	if !r.documentsReady(ctx) {
		return
	}
	obo, ok := r.onBehalf(ctx)
	if !ok {
		return
	}

	limit := 0
	if l, err := ctx.Query.IntOptional("limit"); err == nil && l != nil {
		limit = *l
	}
	after := ""
	if a := ctx.Query.StringOptional("after"); a != nil {
		after = *a
	}

	out, err := r.Documents().List(ctx, obo, limit, after)
	if err != nil {
		r.relayErr(ctx, err)

		return
	}

	ctx.JSON(out)
}

// getDocument returns a document's metadata (the user's own document).
//
// @operationId PortalGetDocument
// @title Document metadata
// @route /api/portal/v1/documents/{id} [get].
func (r *router) getDocument(ctx *azugo.Context) {
	if !r.documentsReady(ctx) {
		return
	}
	obo, ok := r.onBehalf(ctx)
	if !ok {
		return
	}

	meta, err := r.Documents().Metadata(ctx, obo, ctx.Params.String("id"))
	if err != nil {
		r.relayErr(ctx, err)

		return
	}

	ctx.JSON(meta)
}

// getDocumentChain returns ONE document chain as its live head — what the
// document screen states about it: signed here or merely uploaded signed, its
// preservation class, its retention horizon, whether a signing workflow has the
// result frozen, and what is inside the container.
//
// It is addressed by any id in the chain (its root or its head), and it answers
// independently of the dashboard listing. That independence is the point: the
// listing collapses a chain into the envelope that covers it and it pages, so a
// screen that took its facts from the listing lost them the moment a workflow
// touched the document — and rendered a completed signing as an unsigned draft.
//
// @operationId PortalGetDocumentChain
// @title Document chain
// @route /api/portal/v1/documents/{id}/chain [get].
func (r *router) getDocumentChain(ctx *azugo.Context) {
	if !r.documentsReady(ctx) {
		return
	}
	obo, ok := r.onBehalf(ctx)
	if !ok {
		return
	}

	chain, err := r.Documents().GetChain(ctx, obo, ctx.Params.String("id"))
	if err != nil {
		r.relayErr(ctx, err)

		return
	}

	ctx.JSON(chain)
}

// downloadDocument streams a document's bytes to the browser, relaying the content
// type and filename from the document service.
//
// @operationId PortalDownloadDocument
// @title Download a document
// @route /api/portal/v1/documents/{id}/download [get].
func (r *router) downloadDocument(ctx *azugo.Context) {
	if !r.documentsReady(ctx) {
		return
	}
	obo, ok := r.onBehalf(ctx)
	if !ok {
		return
	}

	// The bytes are copied to the browser after this handler has returned, so the
	// call is made under a context of its own with a deadline for the whole copy.
	sctx, cancel := streamContext(ctx, downloadTimeout)
	resp, err := r.Documents().ContentStream(sctx, obo, ctx.Params.String("id"))
	if err != nil {
		cancel()
		r.relayErr(ctx, err)

		return
	}

	r.relayDocumentStream(ctx, resp, cancel, func() {
		// Record the user-facing personal-data access: the person retrieved their
		// document's bytes through the browser. Routine and fail-open — never blocks the
		// download.
		r.Audit().DocumentDownloaded(ctx, obo.Sub, ctx.Params.String("id"))
	})
}

// relayDocumentStream copies an opened document body to the browser, checking it
// against the length the document service declared for it. Before the first byte it
// refuses what can be refused: a declared length that is missing or not a length, and a
// small body already known to be wrong; each answers 502 and closes the body. Once the
// answer is certain it calls opened (when not nil), sets the document service's type and
// filename, and hands the body to the writer, which closes it, and with it the call's
// context, when the copy ends. cancel is the call's context's cancel function.
func (r *router) relayDocumentStream(ctx *azugo.Context, resp *authclient.StreamResponse, cancel context.CancelFunc, opened func()) {
	// Known before the first byte: the store must declare the length of the body it
	// is about to send, because that length is what the copy is checked against.
	size, perr := strconv.ParseInt(resp.Header.Get("Content-Length"), 10, 64)
	if perr != nil || size < 0 || size > math.MaxInt32 {
		_ = resp.BodyWithCancel(cancel).Close()
		r.log(ctx).Error("the document service declared no usable length for a document's bytes",
			zap.String("declaredBytes", resp.Header.Get("Content-Length")))
		ctx.Error(pkerrors.Relay(nil, r.AppName, fasthttp.StatusBadGateway))

		return
	}

	// From here the body belongs to the writer, which closes it, and with it the
	// call's context, when the copy ends.
	body := newGuardedBody(resp.BodyWithCancel(cancel), size, r.log(ctx))
	if err := body.prime(); err != nil {
		_ = body.Close()
		ctx.Error(pkerrors.Relay(nil, r.AppName, fasthttp.StatusBadGateway))

		return
	}

	if opened != nil {
		opened()
	}

	if ct := resp.Header.Get("Content-Type"); ct != "" {
		ctx.Header.Set("Content-Type", ct)
	}
	if cd := resp.Header.Get("Content-Disposition"); cd != "" {
		ctx.Header.Set("Content-Disposition", cd)
	}
	// Guaranteed at this boundary too, not just relayed: the browser must
	// honour the declared Content-Type rather than sniff its way into
	// rendering an uploaded file as active script content.
	ctx.Header.Set("X-Content-Type-Options", "nosniff")

	// The server's write timeout is for answers that are built, not for one that is
	// copied for as long as the store takes.
	_ = ctx.SetWriteDeadline(time.Now().Add(downloadTimeout))
	ctx.Response().SetBodyStream(body, int(size))
}

// downloadTimeout is the whole of a document download: the call to the document
// service and the copy of its bytes to the browser.
const downloadTimeout = 10 * time.Minute

// log is the logger of the routes that copy a body after the handler has returned:
// the application's own, with the correlation id of the request, because a
// request's own logger is pooled and reused the moment the handler returns. It
// writes no name and no id.
func (r *router) log(ctx *azugo.Context) *zap.Logger {
	return r.Log().With(zap.String("correlation_id", propagation.CorrelationID(ctx)))
}

// streamContext is the context a streamed call is made with: built from the
// background because a request's own is pooled and reused the moment the handler
// returns, while the body is copied after that. It holds the request's trace span
// and its correlation ids, copied now, and the deadline of the whole copy.
func streamContext(ctx *azugo.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	out := context.Background()
	if span := trace.SpanFromContext(ctx); span.SpanContext().IsValid() {
		out = trace.ContextWithSpan(out, span)
	}
	if id := propagation.CorrelationID(ctx); id != "" {
		out = propagation.WithCorrelationID(out, id)
	}
	if id := propagation.AppInstanceID(ctx); id != "" {
		out = propagation.WithAppInstanceID(out, id)
	}

	return context.WithTimeout(out, timeout)
}

// deleteDocument removes the user's document before its retention window lapses.
//
// @operationId PortalDeleteDocument
// @title Delete a document
// @success 200 OK response.OK "Deleted"
// @route /api/portal/v1/documents/{id} [delete].
func (r *router) deleteDocument(ctx *azugo.Context) {
	if !r.documentsReady(ctx) {
		return
	}
	obo, ok := r.onBehalf(ctx)
	if !ok {
		return
	}

	if err := r.Documents().Delete(ctx, obo, ctx.Params.String("id")); err != nil {
		r.relayErr(ctx, err)

		return
	}

	ctx.JSON(&response.OK{OK: true})
}

// archiveTimestamp refreshes the user's signed document with a qualified
// archive timestamp (B-LT → B-LTA), via the signing orchestrator on the user's
// behalf. The document keeps its id — its bytes are replaced in place with the
// archived form, so the dashboard row and the hub simply show the refreshed head.
//
// @operationId PortalArchiveTimestamp
// @title Add an archive timestamp to a signed document
// @route /api/portal/v1/documents/{id}/archive-timestamp [post].
func (r *router) archiveTimestamp(ctx *azugo.Context) {
	if !r.signingReady(ctx) {
		return
	}
	obo, ok := r.onBehalf(ctx)
	if !ok {
		return
	}

	// The timestamp request is made in the acting user's name: their
	// authentication certificate rides along, the one the sign-in captured (the
	// card's own for a card sign-in).
	authCert := ""
	if _, sess := sessionFromCtx(ctx); sess != nil && sess.Capabilities != nil {
		authCert = sess.Capabilities.AuthCertificate
	}
	// No captured certificate on this session (an older session, a lost cache,
	// a login whose capture failed): the fallback is to CAPTURE one — the app
	// starts a fresh sign-in with the session's own method, whose new session
	// carries the capabilities it captured; this call then succeeds on retry.
	// Refused here, precisely, before any upstream traffic.
	if authCert == "" {
		ctx.Error(pkerrors.NewProblem("err:signing:authCertificateRequired",
			pkerrors.WithStatus(fasthttp.StatusConflict),
			pkerrors.WithDetail("no authentication certificate is captured on this session; re-authenticate and retry")))

		return
	}

	out, err := r.Signflow().ArchiveTimestamp(ctx, obo, ctx.Params.String("id"), authCert)
	if err != nil {
		r.relayArchiveErr(ctx, err)

		return
	}

	ctx.JSON(out)
}

// relayArchiveErr is relayErr for the archive-timestamp route, with one case of
// its own: when the signing provider refuses, its message is shown to the person.
// A detail decoded from another service is internal and its public mark does not
// travel with it, so it is marked public again here, for that case alone.
func (r *router) relayArchiveErr(ctx *azugo.Context, err error) {
	var he *clients.HTTPError
	if errors.As(err, &he) && he.StatusCode == fasthttp.StatusUnprocessableEntity {
		if down, ok := pkerrors.ParseProblem([]byte(he.Body)); ok && isProviderRefusal(down) {
			p := pkerrors.Relay(down, r.AppName, he.StatusCode)
			pkerrors.WithPublicDetail(down.Detail)(p)
			ctx.Error(p)

			return
		}
	}

	r.relayErr(ctx, err)
}

// isProviderRefusal tells the signing provider's refusal, relayed by the
// orchestrator, from the other 422s of this route. It is a signing code the
// orchestrator passed on from the service beneath it (the problem carries a hop
// chain; the orchestrator's own problems carry none), other than that service's
// own rejection of the upload, whose detail is internal. The refusal's code is
// not listed here, since a deployment may name its own.
func isProviderRefusal(p *pkerrors.Problem) bool {
	code, ok := pkerrors.ParseCode(p.Code)

	return ok && code.Domain == "signing" && len(p.Chain) > 0 && p.Code != "err:signing:uploadRejected"
}

// validateDocument validates the user's signed document on demand (an uploaded
// already-signed file, or any signed head) and relays the normalized answer.
// Nothing is persisted — repeatable evidence-on-request.
//
// @operationId PortalValidateDocument
// @title Validate a signed document on demand
// @route /api/portal/v1/documents/{id}/validate [post].
func (r *router) validateDocument(ctx *azugo.Context) {
	if !r.signingReady(ctx) {
		return
	}
	obo, ok := r.onBehalf(ctx)
	if !ok {
		return
	}

	// Render-recent: a repeat Validate press within the window serves the
	// just-produced answer; ?force=1 runs a fresh upstream round.
	key := answerKey(obo.Sub, "doc", ctx.Params.String("id"))
	if r.serveCachedAnswer(ctx, key) {
		return
	}

	out, err := r.Signflow().ValidateDocument(ctx, obo, ctx.Params.String("id"))
	if err != nil {
		r.relayErr(ctx, err)

		return
	}

	r.storeAnswer(ctx, key, out)
	ctx.JSON(out)
}

// listHistory returns the user's history — terminal chains whose storage is
// destroyed, listed as records for the platform's bounded keep window.
//
// @operationId PortalListHistory
// @title List history records
// @route /api/portal/v1/history [get].
func (r *router) listHistory(ctx *azugo.Context) {
	if !r.documentsReady(ctx) {
		return
	}
	obo, ok := r.onBehalf(ctx)
	if !ok {
		return
	}

	limit := 0
	if l, err := ctx.Query.IntOptional("limit"); err == nil && l != nil {
		limit = *l
	}
	after := ""
	if a := ctx.Query.StringOptional("after"); a != nil {
		after = *a
	}

	out, err := r.Documents().ListHistory(ctx, obo, limit, after)
	if err != nil {
		r.relayErr(ctx, err)

		return
	}

	ctx.JSON(out)
}

// deleteHistory removes one of the user's history records early.
//
// @operationId PortalDeleteHistory
// @title Remove a history record
// @route /api/portal/v1/history/{chainRoot} [delete].
func (r *router) deleteHistory(ctx *azugo.Context) {
	if !r.documentsReady(ctx) {
		return
	}
	obo, ok := r.onBehalf(ctx)
	if !ok {
		return
	}

	if err := r.Documents().DeleteHistory(ctx, obo, ctx.Params.String("chainRoot")); err != nil {
		r.relayErr(ctx, err)

		return
	}

	ctx.JSON(&response.OK{OK: true})
}

// bundleRequest is the eager-bundle input: the staged loose source ids in final
// (sender-set) order — that order is the container's inner-file order.
type bundleRequest struct {
	SourceIDs []string `json:"sourceIds"`
}

// rebundleRequest is the draft-edit input: the bundle's entries in final order (an
// existing inner file by name, or a newly staged loose source by id).
type rebundleRequest struct {
	Entries []clients.BundleEntry `json:"entries"`
}

// bundleDocuments packages the user's staged loose uploads into ONE unsigned ASiC-E
// bundle on the user's behalf — the eager draft-save commit point. The whole set
// signs together under one signature, and (because the set is a container from the
// moment it is staged) an abandoned wizard leaves one bundle row rather than a pile
// of loose drafts. The loose sources are absorbed by the document service.
//
// @operationId PortalBundleDocuments
// @title Bundle staged documents
// @route /api/portal/v1/documents/bundle [post].
func (r *router) bundleDocuments(ctx *azugo.Context) {
	if !r.documentsReady(ctx) {
		return
	}
	obo, ok := r.onBehalf(ctx)
	if !ok {
		return
	}

	var req bundleRequest
	if err := ctx.Body.JSON(&req); err != nil {
		ctx.Error(err)

		return
	}

	meta, err := r.Documents().Bundle(ctx, obo, req.SourceIDs)
	if err != nil {
		r.relayErr(ctx, err)

		return
	}

	ctx.StatusCode(fasthttp.StatusCreated)
	ctx.JSON(meta)
}

// rebundleDocument rebuilds the user's unsigned bundle from the given entries in
// final order — a draft edit (add / remove / reorder inner files) on the user's
// behalf. Existing inner files are kept by name; newly staged loose sources are
// added by id and absorbed.
//
// @operationId PortalRebundleDocument
// @title Rebundle an unsigned bundle
// @route /api/portal/v1/documents/{id}/rebundle [post].
func (r *router) rebundleDocument(ctx *azugo.Context) {
	if !r.documentsReady(ctx) {
		return
	}
	obo, ok := r.onBehalf(ctx)
	if !ok {
		return
	}

	var req rebundleRequest
	if err := ctx.Body.JSON(&req); err != nil {
		ctx.Error(err)

		return
	}

	meta, err := r.Documents().Rebundle(ctx, obo, ctx.Params.String("id"), req.Entries)
	if err != nil {
		r.relayErr(ctx, err)

		return
	}

	ctx.JSON(meta)
}

// extractDataObject streams one named inner file out of the user's ASiC-E container
// on the user's behalf. A multi-file bundle absorbs its originals, so the container
// is an inner file's only home — this is how the wizard re-stages a file when a
// bundle dissolves back to a single natively-signed PDF, and how an original is
// pulled on demand. The document service records the personal-data access.
//
// @operationId PortalExtractDataObject
// @title Extract one inner file
// @route /api/portal/v1/documents/{id}/data-objects/{name} [get].
func (r *router) extractDataObject(ctx *azugo.Context) {
	if !r.documentsReady(ctx) {
		return
	}
	obo, ok := r.onBehalf(ctx)
	if !ok {
		return
	}

	// An inner original can be as large as a stored file, and is copied to the browser
	// after this handler has returned: the call is made under a context of its own with
	// a deadline for the whole copy, and relayed with the same length check as a download.
	sctx, cancel := streamContext(ctx, downloadTimeout)
	resp, err := r.Documents().ExtractObjectStream(sctx, obo, ctx.Params.String("id"), pkweb.PathParam(ctx, "name"))
	if err != nil {
		cancel()
		r.relayErr(ctx, err)

		return
	}

	r.relayDocumentStream(ctx, resp, cancel, nil)
}

// documentsReady guards the document routes until the document service is wired.
func (r *router) documentsReady(ctx *azugo.Context) bool {
	if r.Documents() == nil {
		ctx.Error(pkerrors.NewProblem("err:document:notConfigured",
			pkerrors.WithStatus(fasthttp.StatusServiceUnavailable),
			pkerrors.WithDetail("document composition not configured")))

		return false
	}

	return true
}

// onBehalf builds the delegation context for the current session, refreshing the
// access token first if it is near expiry. On failure it writes the response and
// returns false.
func (r *router) onBehalf(ctx *azugo.Context) (clients.OnBehalf, bool) {
	sid, sess := sessionFromCtx(ctx)

	token, err := r.freshToken(ctx, sid, sess)
	if err != nil {
		ctx.Error(pkerrors.NewProblem("err:session:unauthorized",
			pkerrors.WithDetail("session could not be refreshed")))

		return clients.OnBehalf{}, false
	}

	return clients.OnBehalf{
		Sub:   sess.Subject,
		Token: token,
	}, true
}
