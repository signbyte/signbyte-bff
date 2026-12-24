package routes

import (
	"azugo.io/azugo"
	"github.com/valyala/fasthttp"

	pkerrors "github.com/gmb-lib/go-platform-kit/errors"

	"github.com/signbyte/signbyte-bff/session"
)

// Per-request context keys for the resolved session.
const (
	ctxSessionID = "portal.session_id"
	ctxSession   = "portal.session"
)

// requireSession resolves the session cookie to the server-held session, failing
// closed when it is absent or expired. A write another origin's page sent never
// gets this far: the router refuses it first.
func (r *router) requireSession() azugo.RequestHandlerFunc {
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
			if err != nil {
				clearSessionCookies(ctx, sessionCookie)
				ctx.Error(pkerrors.NewProblem("err:session:unauthorized",
					pkerrors.WithDetail("session expired")))

				return
			}

			ctx.SetUserValue(ctxSessionID, sid)
			ctx.SetUserValue(ctxSession, sess)
			next(ctx)
		}
	}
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
