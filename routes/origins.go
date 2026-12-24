package routes

import (
	"net/url"
	"slices"
	"strings"

	"azugo.io/azugo"
	"azugo.io/azugo/middleware"
)

// ownOrigins is the application's own origin, scheme://host[:port], as its
// configuration names it: the sign-in's return address, the landing page and,
// where set, the signing return are all addresses of this application. An
// address that does not parse to a scheme and a host adds none.
func ownOrigins(addresses ...string) []string {
	var out []string
	for _, raw := range addresses {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" || u.Host == "" {
			continue
		}
		if o := strings.ToLower(u.Scheme + "://" + u.Host); !slices.Contains(out, o) {
			out = append(out, o)
		}
	}

	return out
}

// fromOwnOrigin reports whether the request's Origin is one of own.
func fromOwnOrigin(ctx *azugo.Context, own []string) bool {
	origin := ctx.Header.Get("Origin")

	return origin != "" && slices.Contains(own, strings.ToLower(origin))
}

// fromAnotherOrigin reports whether a browser marks the request as another
// origin's: by Sec-Fetch-Site when it sends one, else by its Origin, which must
// then be the application's own as configured. What the framework would compare
// it with is what a proxy reports, and behind a proxy it does not trust that is
// plain HTTP. A caller that is no browser sends neither.
func fromAnotherOrigin(ctx *azugo.Context, own []string) bool {
	if fromOwnOrigin(ctx, own) {
		return false
	}
	if ctx.Header.Get("Sec-Fetch-Site") == "" {
		return ctx.Header.Get("Origin") != ""
	}

	return ctx.IsCrossOrigin()
}

// refuseForeignOrigin refuses a change that fromAnotherOrigin marks. It stands in
// front of the framework's own check, which lets through an Origin naming this
// host over plain HTTP when the proxy is not trusted.
func refuseForeignOrigin(own []string) azugo.RequestHandlerFunc {
	return func(next azugo.RequestHandler) azugo.RequestHandler {
		return func(ctx *azugo.Context) {
			if stateChanging(string(ctx.Method())) && fromAnotherOrigin(ctx, own) {
				ctx.Error(middleware.CrossOriginError{})

				return
			}
			next(ctx)
		}
	}
}
