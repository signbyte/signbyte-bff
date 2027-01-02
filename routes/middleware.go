package routes

import (
	"errors"

	"azugo.io/azugo"
	"github.com/valyala/fasthttp"
	"go.uber.org/zap"

	pkerrors "github.com/gmb-lib/go-platform-kit/errors"

	"github.com/signbyte/signbyte-bff/session"
)

// Per-request context keys for the resolved session.
const (
	ctxSessionID = "portal.session_id"
	ctxSession   = "portal.session"
)

// requireSession resolves the session cookie to the server-held session, failing
// closed when it is absent or expired, and when the store cannot be read. Only a
// session the store does not hold loses its cookie: after a store fault the same
// session may serve again. With signingOut the cookie is dropped then too, for a
// person who asked to leave. A write another origin's page sent never gets this
// far: the router refuses it first.
func (r *router) requireSession(signingOut bool) azugo.RequestHandlerFunc {
	sessionCookie := r.Config().CookieName

	return func(next azugo.RequestHandler) azugo.RequestHandler {
		return func(ctx *azugo.Context) {
			sid := readCookie(ctx, sessionCookie)
			if sid == "" {
				ctx.Error(pkerrors.NewProblem("err:session:unauthorized",
					pkerrors.WithDetail("no session")))

				return
			}

			sess, err := r.Sessions().GetSession(ctx, sid)
			// The cookie is cleared after the error is written: writing it starts
			// the answer afresh.
			if errors.Is(err, session.ErrNotFound) {
				ctx.Error(pkerrors.NewProblem("err:session:unauthorized",
					pkerrors.WithDetail("session expired")))
				clearSessionCookies(ctx, sessionCookie)

				return
			}
			if err != nil {
				r.sessionUnavailable(ctx, err)
				if signingOut {
					clearSessionCookies(ctx, sessionCookie)
				}

				return
			}

			ctx.SetUserValue(ctxSessionID, sid)
			ctx.SetUserValue(ctxSession, sess)
			next(ctx)
		}
	}
}

// sessionUnavailable answers a request the session store failed. The session may
// well be live, so the answer says try again, not signed out. The cause stays off
// the wire.
func (r *router) sessionUnavailable(ctx *azugo.Context, err error) {
	ctx.Log().Error("session store failed", zap.Error(err))
	ctx.Error(pkerrors.NewProblem("err:session:unavailable",
		pkerrors.WithStatus(fasthttp.StatusServiceUnavailable),
		pkerrors.WithTitle("Session temporarily unavailable")))
}

// sessionFromCtx returns the session + its id resolved by requireSession.
func sessionFromCtx(ctx *azugo.Context) (string, *session.Session) {
	sid, _ := ctx.UserValue(ctxSessionID).(string)
	sess, _ := ctx.UserValue(ctxSession).(*session.Session)

	return sid, sess
}

func stateChanging(method string) bool {
	switch method {
	case fasthttp.MethodGet, fasthttp.MethodHead, fasthttp.MethodOptions:
		return false
	default:
		return true
	}
}
