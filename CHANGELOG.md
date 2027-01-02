# Changelog

Notable changes to this service, newest first, per release. This file is written for whoever
runs the service or integrates against it.

## v0.9.1

### Fixed

- **A failing session store no longer ends sessions.** When the store cannot be read, or does not take a renewed
  session, the answer is `503 err:session:unavailable` and the session cookie is kept, where it was `401`. Only a session
  the store does not hold answers `401`. Signing out during such a fault answers `503` and drops the cookie. **What to
  do:** a client takes this `503` as "try again", not as signed out.
- **The cookie of an ended session is cleared.** The `401` for an absent or expired session now carries the cookie's
  removal.
- **Two documents without a document service answer `503`.** Creating an envelope of two or more documents answers
  `503 err:document:notConfigured` where it answered `500`.

## v0.9.0

**Deploy the document store, the envelope service and the signing service that go with it first** (their database
migrations before them), **then this service, then the web application.** With an older one of them nothing is marked
and signing works as before.

### Added

- **A file in a signed container that not every signer signed is shown.** Wherever `innerFiles[]` are answered, such a
  file carries `notSignedByAll: true`. A signed container put beside other files, with such a file inside it, carries it
  too, and `holdsUnsignedFile: true` beside it. It is confirmed by its own name, like the others.
- **Signing it takes a confirmation.** `POST /api/portal/v1/envelopes/{id}/slots/{slot}/sign` takes `confirmedFiles`
  (file names) and the begun signing answers the ones accepted. Without it the signing service refuses
  `409 err:signing:filesNotSignedByAll`. **What to do:** a client that signs containers received from outside sends the
  names of the marked files the person agreed to sign.
- **The confirmation is on the envelope.** `slots[].confirmedFiles` in `GET /api/portal/v1/envelopes/{id}`. When it
  cannot be recorded, the begun signing is abandoned and the call fails.
- **The public check names them.** `POST /api/portal/v1/verify` answers `filesNotSignedByAll` beside the validation
  answer, which is unchanged.
- **The public check is bounded for all clients together.** `VERIFY_UPLOAD_BYTES_TOTAL` (default 128 MiB) is how many
  bytes of their files are held at once, counted as they arrive, and `VERIFY_CHECKS_AT_ONCE` (default `4`) how many are
  computed on at once; over either the answer is `503 err:verify:busy` with `Retry-After`. A sender that stops, and the
  wait for the signing service, take no place from anyone. **What to do:** raise the bytes only with the memory given to
  the service; the start stops if they are less than `VERIFY_MAX_BYTES` plus 1 MiB.

### Changed

- **A PDF without a signature is answered `422 err:verify:notSigned` by the public check, also when it is damaged**; it
  was `err:verify:malformed`. A blank form with an empty place to sign was taken as signed and sent to the provider; it
  now gets the same `notSigned`. **What to do:** a client that told "damaged" from "not signed" by these codes now reads
  both as not signed.
- **`PASSED` needs every counted signature listed.** A validation report that counts more or fewer signatures than it
  lists is answered `INDETERMINATE`.
- go-asice v1.8.0, go-docgate v1.0.9, go-validation-answer v2.0.1, go-authbyte v0.58.0, go-gdpr-audit v1.6.0 and
  go-sec-events v1.6.0.

### Security

- **The public check reads less of a container:** a file list or a signature file that unpacks to more than 8 MiB, all of
  them together to more than 16 MiB, or that hold more than 100,000 XML elements and attributes, is refused,
  `413 err:verify:fileTooLarge`. So is a container that unpacks to more than 128 MiB in all, the signed files counted. The
  answer now says that the container holds more than this check reads, not that the file exceeds the size limit.
- **A packed upload is refused.** `POST /api/portal/v1/verify` and `POST /api/portal/v1/documents` answer a body sent
  with a `Content-Encoding` other than `identity` with `415` (`err:verify:encodedBody`, `err:files:encodedBody`) without
  reading it: a few kilobytes unpacked to a file of the whole limit, outside what the bounds count. **What to do:** a
  client that packs what it uploads sends it as it is.
- **An IPv6 client of the public check is counted by its /64 network,** in the rate limit and in the one check at a time:
  before, each address had its own allowance.
- **A small PDF can no longer make the public check use much memory:** a PDF is no longer parsed, only looked at for a
  signature.
- **An access record given while the service stops is no longer lost without a word.** Nothing to set.

## v0.8.1

### Changed

- **go-platform-kit v1.20.0.** The start waits up to 30 seconds for a file named by a `<NAME>_FILE` variable to exist
  and hold something; `SECRET_FILE_WAIT` changes the wait and `0` turns it off. A file that never comes is read as
  before, half a minute later, so a deploy that only looks whether the container runs learns of it later. The image’s
  `health` command never waits.
- **With it, what go-platform-kit v1.19.0 brought:** the request log carries a request’s path without its query, and
  a referrer without its query and fragment; a request the server refuses before routing it is no longer written with
  its raw bytes. **What to do:** logs already written may still hold them. Look for `error when reading request headers`
  and `contents:`, remove those lines or restrict who reads them, and treat tokens and cookies found there as exposed.
  A dashboard or search that reads a query from the request log finds nothing.

## v0.8.0

**Deploy together with the signing orchestrator, the signing service and the web application that go with it:** `level` changes its values, and an older web application does not word them.

### Added

- **Why a signing failed.** `GET /api/portal/v1/signings/{jobId}/status` answers `error: {code, providerMessage?}` on a failed signing, when the signing orchestrator says why.
- **The signing provider's message on a refused archive timestamp.** `POST /api/portal/v1/documents/{id}/archive-timestamp` answers `422` with an `err:signing:*` code and the provider's own message as `detail`.
- **A document can be out for one signing at a time.** `POST /api/portal/v1/envelopes/{id}/send` answers `409 err:document:inAnotherSigning` when one of the envelope's documents is in another open signing, and the envelope stays a draft. Needs the envelope service that goes with this release.
- **A signing that can no longer be finished is marked.** On the dashboard, an open workflow whose documents' bytes are all deleted carries `"filesDeleted": true`. The read asks the document service about at most 20 documents that its chain listing does not hold.

### Changed

- **go-gdpr-audit v1.5.0.** A record of access to personal data is no longer given up while the access audit is away: it
  is sent again after a wait that grows to 5 minutes, without a maximum. One that the access audit refuses as invalid is
  set aside and logged once.
- **go-platform-kit v1.18.0.** In a logged address the values of `state`, `code`, `nonce`, `ticket`, tokens and other
  sign-in parameters read `[REDACTED]`; their names stay.
  A request's trace no longer carries the caller's address; the request log keeps it (`source.ip`).
- **`level` in every validation answer is the validation provider's own code** (`QESIG`, `ADESIG_QC`, ...) where it was a label (`QES`, `AdES`, `SEAL`). An answer cached before the upgrade keeps its label for up to `VALIDATION_CACHE_TTL`; a validation stored earlier keeps it for good.
- **`go-validation-answer` v2.0.0** (was v1.1.6).

### Fixed

- **A person with more than 100 documents no longer loses finished workflows from the dashboard.** A finished workflow is left out only when the whole document listing holds none of its documents, not the first page of 100. When a finished workflow's documents are not on the first page, the read asks the document service for further pages of 1000 (at most 10).
- **A cancelled workflow no longer hides another one on the dashboard.** Where several workflows cover a document, a cancelled one is shown only when all of them are cancelled, so a later cancelled one does not replace the row of one still out for signing.

## v0.7.0

A document's download is relayed as a stream, so a stored document of any size the document service keeps reaches the browser whole, and a download that cannot be completed ends in an error instead of a short file.

**Deploy document-store v0.3.0 or later first:** on an older store a slow download is cut after about 10 seconds.

**Before you deploy behind a proxy:** an upload can now take up to `FILE_READ_TIMEOUT` (10 minutes by default). A proxy in front of this service must allow a request to be read for that long, or it cuts a slow upload before this service does.

**Before you deploy, the web application:** this release goes before the web application's next release, or together with it. It serves the older application too, which still sends an anti-forgery token that is now ignored. After rolling back to v0.6.1, every change by a person who signed in to this release is refused, the sign-out included, until they sign in again: their sessions hold no token.

**Before you deploy behind a proxy, the public verify page:** set `REVERSE_PROXY_TRUSTED_IPS` to the proxy's address or network. Otherwise every visitor of the public verify page shares the proxy's address: one verification at a time and one rate limit for all of them. The client's address is read from `X-Real-IP` first and then `X-Forwarded-For`, so the proxy must set or remove `X-Real-IP`, or set `REVERSE_PROXY_TRUSTED_HEADERS=X-Forwarded-For`.

### Added

- **A large file uploads over a slow link.** `POST /api/portal/v1/documents` reads the request body itself, with a read deadline that moves while bytes arrive, instead of the server's 30 seconds for the whole request. The read has a window of `FILE_READ_STALL` (default 30 seconds); when at least `FILE_READ_MIN_RATE` (default 16384 bytes per second) times the window has arrived, a new window begins, never past `FILE_READ_TIMEOUT` (default 10 minutes) from the start of the read. A sender slower than that rate, or one that stops, is cut at the end of its window and answered `400`, as a body that cannot be read, and the connection is closed after the answer. A body is still held to its cap plus the multipart framing: one declared larger is refused `413` before any byte is read. Every other route, the public `POST /api/portal/v1/verify` included, keeps the server's 30 seconds.
- **Three new settings:** `FILE_READ_TIMEOUT`, `FILE_READ_STALL` and `FILE_READ_MIN_RATE` (1 to 10485760). A value of zero, or one out of range, stops the service at start and names the setting.
- **A person may have only a few document uploads open at once (`FILES_PER_PERSON`, default 2, 1 to 8).** `POST /api/portal/v1/documents` is counted in this process by the session's subject; a request over the limit is refused `429 err:files:busy` ("Too many files at once") with a `Retry-After` header of 5 seconds, and the rest of its body, up to the upload's cap plus its framing, is read and dropped first so that the answer reaches the sender and not a reset connection; when the body is announced larger, or cannot be read to its end, the answer is sent all the same and the connection is closed after it. The same holds for any other refusal of an upload made before its body is read. A slot is given back when the upload's handler returns. A value outside 1 to 8 stops the service at start. With more than one instance the limit is per instance. The public verify route keeps its own per-address limit.

### Changed

- **A write a page of another origin sent is refused, in place of the anti-forgery token.** Every state-changing request on every route, the start of a sign-in and the public verify included, is refused `403 err:request:forbidden` when the browser marks it as sent by a page of another origin or site. Reads pass, and so do callers that are no browser. A browser that sends no `Sec-Fetch-Site` passes when its `Origin` is this application's own, so set `AUTH_REDIRECT_URI`, `POST_LOGIN_URL` and, where used, `SIGNING_RETURN_BASE_URL` to the address people open. A refused write that carries the cookie of a live session leaves an edge-block security event, rule `cross_origin_write`, in place of the former `authz.denied` event; it names the route and the address, no longer the person.
- **`GET /api/portal/v1/documents/{id}/download` streams the document.** The bytes are copied from the document service to the browser as they arrive, with the service's `Content-Type`, `Content-Disposition` and `Content-Length`; the service no longer holds the whole document in memory first, and a document over 16 MiB is no longer refused. The call to the document service and the copy together are allowed 10 minutes.
- **A download that is not the length the document service declared fails.** The service checks the length while it copies: if the document service's body ends early or runs on past its declared length, the connection to the browser is ended with fewer bytes than the length it was promised, so the browser's download fails, and the service logs an error line with the two lengths (never a name). A document service that declares no usable length is answered with `502` before the first byte. A refusal by the document service is relayed as before.
- **`GET /api/portal/v1/documents/{id}/data-objects/{name}` streams the inner file the same way.** An inner original can be as large as a stored file; it is copied to the browser as it arrives under the same length check and the same 10 minutes, and is no longer refused above 16 MiB. The review purpose of the call is unchanged.
- **Built with Go 1.27.5** (`go.mod`, the Dockerfile's `GO_VERSION`), for four advisories in the standard library (GO-2026-7038, GO-2026-7049, GO-2026-7051, GO-2026-7052); `golang.org/x/net` v0.65.0 and `golang.org/x/crypto` v0.62.0 (GO-2026-7051 in x/net).
- **`go-authbyte` v0.49.0** (was v0.46.0). Its buffered calls now refuse an answer over 16 MiB and a body cut short, none of its calls follows a redirect any more, and the path rules of v0.48.0 apply to the calls this service signs. No other call of this service moves with it.
- **`go-authbyte` v0.50.0** (was v0.49.0): the proof check honours `X-Forwarded-Proto` and `X-Forwarded-Host` only from a proxy the service trusts (`REVERSE_PROXY_TRUSTED_IPS`, judged on the connection's own peer).
- **Azugo v0.53.2** (was v0.50.2), with go-platform-kit v1.16.0 and go-authbyte v0.54.0. Behind a proxy, forwarded
  values (`X-Forwarded-For`, `-Host`, `-Proto`) are taken from the nearest `REVERSE_PROXY_LIMIT` proxies only
  (default 1): a deployment with more than one proxy in front must set it, and `0` now means none (it meant no limit).
  A proxy listed by address in `REVERSE_PROXY_TRUSTED_IPS` stays trusted after the client's address is read.
- **The trace span of an outgoing call is named by its method alone** (`GET`, was `HTTP GET`): a filter or dashboard
  that names the old form needs the new one.
- A request line that carries a fragment (`/path#part`) is refused with `400` before any handler runs.

### Fixed

- **A caller can no longer choose its own verify limit with a header.** The rate limit, the one-at-a-time limit and the abuse-evidence events of `POST /api/portal/v1/verify` took the first `X-Forwarded-For` value from anyone. They now key on the connection's peer, or, when that peer is a trusted proxy (`REVERSE_PROXY_TRUSTED_IPS`), on the client the proxy names.

### Removed

- **The anti-forgery token:** the `portal_csrf` cookie is no longer set or cleared (a browser that holds one keeps it until it closes), the `X-CSRF-Token` header is not read, and `403 err:session:csrf` is no longer answered.

### What a caller of this service may meet

The service is called by the browser with a session cookie, not with a DPoP-bound token, so the library's changes from v0.47.1 to v0.49.0 to the checking of incoming proofs (the proof's address compared with the path as it arrived; a path with a dot segment or a malformed escape refused with `401`; a proof's key matched before the nonce challenge) do not apply to any route of this service. On its outgoing calls no redirect is followed: a `3xx` from a platform service is returned as the answer, not followed.

## v0.6.1

### Fixed

- **Trace spans no longer carry a cache key or a rate-limit key.** The service takes go-platform-kit v1.14.0:
  its cache spans keep their names, attributes and counts without the key (a session id or a one-time code
  could be written into the trace store before), and its rate-limit spans are named by the operation alone,
  never by a client's address or a person's subject. Nothing to configure.

## v0.6.0

### Changed

- **Runs on Go 1.27.4 and Azugo v0.50.2.**
- **Request bodies are held to the framework's limit.** A body over it answers `413` as a problem document. The
  default is 4 MiB; `SERVER_MAX_REQUEST_BODY_SIZE` overrides it for the whole service.
- **The two upload routes set their own limit.** `POST /api/portal/v1/verify` takes a request of up to
  `VERIFY_MAX_BYTES` plus 1 MiB for the multipart framing; `POST /api/portal/v1/documents` takes up to the new
  `DOCUMENT_UPLOAD_MAX_BYTES` (default 25 MiB, the same as the verify default) plus the same 1 MiB. The existing
  `VERIFY_MAX_BYTES` keeps its default and its meaning. A verify request over its limit still answers
  `413 err:verify:fileTooLarge`.
- **A malformed multipart upload answers `400`.**

## v0.5.0

### Added

- **`GET /api/portal/v1/sign-in-methods`** (anonymous): which ways of signing in this deployment offers, so a
  sign-in page shows only those. The list is the Auth Service's own (`acr_values_supported` in its discovery
  document), in its order, each name what the page sends as `acr_values` to `POST /api/portal/v1/login/start`:

  ```json
  {"methods":["eparakstsMobile","eidScan","webEid"]}
  ```

  It is read from the Auth Service at most once a minute. If it has never answered, the route returns
  `503 err:upstream:unavailable`, never an empty list.
- **The `legacyEid` signing flow** (the eID card signed in the browser through the eParaksts provider's own plugin
  rather than Web eID) is signed in the browser like `webEid` at
  `POST /api/portal/v1/envelopes/{id}/slots/{slot}/sign`: the request carries the card's `signingCertificate`, the
  authentication certificate comes from the card sign-in, and the browser is never sent away. `/me` offers it only
  to a sign-in that permits it, and only where the signing service runs it.

## v0.4.0

### Removed — the step-up (breaking change)

- **Breaking change: `POST /api/portal/v1/step-up` is gone** and answers `404`. A session's sign-in method is fixed;
  where the app needs another proof (adding an archive timestamp to a session that holds no captured certificate),
  it starts a fresh sign-in at `POST /api/portal/v1/login/start` naming the session's own method, which makes a new
  session with what that sign-in captured.
- **A step-up begun before the upgrade raises nothing:** its return to `/api/portal/v1/login/callback` is answered
  with `error=login_failed`, the code is not redeemed, and the session it named stays as it was.

## v0.3.2

### Removed — the card sign-in's own routes

`POST /api/portal/v1/login/webeid/start` and `POST /api/portal/v1/login/webeid/complete` are gone and answer `404`.
A card sign-in now starts like every other one, naming the card:

```http
POST /api/portal/v1/login/start
{"acr_values": "webEid"}
```

authbyte reads the card on its own sign-in page (from authbyte v0.4.0), and the browser comes back to
`/api/portal/v1/login/callback` with a code. Card signing takes the card's authentication certificate from the
sign-in's signing capabilities, which authbyte returns for a card sign-in; a session made by the removed routes
still carries those, so a card session signed in before this version keeps signing. Needs signbyte-spa v0.4.1,
whose card button starts the sign-in this way.

### Security — every cookie is `__Host-` and read by its own name

Over TLS, and in every environment but `development`, the cookies are named `__Host-portal_session`,
`__Host-portal_csrf` and `__Host-portal_signin`, set `Secure`, `Path=/` and without a Domain, and each is read under
that exact name only. Before this, each was read by its plain name, which the framework resolves to a `__Host-` or
`__Secure-` copy first, so whoever could set a cookie for this host — a page on a sibling host, or anyone on the network
path — could plant a session or a sign-in binding of their own and have it read. Sign-out clears the cookies with
`Secure`, as the prefix requires. A `development` edge reached over plain HTTP keeps the plain names. **Everyone signed
in when this version starts signs in once more** (the plain-named cookie is no longer read), and a sign-in in progress
is refused once with `expired`. The application reads the anti-forgery cookie under the new name from signbyte-spa
v0.4.1.

### Security — a sign-in belongs to the browser that started it

Every sign-in — by redirect, by card, and a step-up — sets a short-lived, http-only, `SameSite=Lax` cookie,
`portal_signin`, when it starts, and is parked under its state together with the hash of that cookie's value. The
return to `/login/callback` and the card completion find it only with the same browser's cookie: a return address
opened in another browser lands on the `expired` marker (the card completion answers `400 err:session:flowExpired`)
with no session, and the sign-in stays open for the browser that started it. Before this, a return address opened in
any browser signed that browser in as whoever had started the sign-in. A browser keeps its value across sign-ins, so
two started in two tabs both finish; the cookie lives for `FLOW_TTL` and is never cleared. A sign-in in progress when
this version starts is refused once with `expired`, and the person starts again.

### Changed — every sign-in is a fresh one

The sign-in asks authbyte for `prompt=login` and `max_age=0`, and its ID token's `auth_time` must not be earlier than
the moment the sign-in started (allowing `go-authbyte`'s 30-second clock skew); a card sign-in is checked the same way
from its challenge. A signature rests on this sign-in, so on a shared browser the provider is asked not to let its own
session answer the next person's sign-in. A provider that ignores `prompt=login` and names an authentication earlier
than the request is refused by authbyte, and the person sees the sign-in fail; one that ignores it and names no
authentication time cannot be told apart here.

### Changed — a sign-in is proven by its ID token

On `go-authbyte` v0.36.0, every sign-in, by redirect and by card, asks authbyte for an ID token with a nonce kept with
the parked flow, and establishes a session only when that ID token passes the library's check: authbyte's issuer, this
client as its only audience, authbyte's signature, the nonce, and a method among the ones asked for. A sign-in that
fails it ends the session authbyte opened: a redirect sign-in lands on the app with `error=login_failed`, a card
sign-in's completion answers `502 err:upstream:unavailable`. The browser's return must
name authbyte's issuer (`iss`, RFC 9207) or its code is never redeemed and its error is not read. A step-up answers no
ID token and is redeemed as before. The login no longer sends `prompt=login`: authbyte refuses a sign-in completed with
a method the request did not name, which is what the parameter was there for.

**`acr_values` on `POST /api/portal/v1/login/start` takes authbyte's method names**, `eparakstsMobile` or `eidScan`,
no longer the provider's codes. **Needs an authbyte that issues ID tokens and names its issuer in its returns**; the
issuer checked is `AUTH_ISSUER_URL`, unless the new optional `AUTH_ISSUER` names it, for a deployment where the
browser reaches authbyte at another address than its issuer.

### Changed — the sign-in client proves itself with the service's secret

On `go-authbyte` v0.35.0, the sign-in client (`AUTH_CLIENT_ID`) sends `SERVICE_CLIENT_SECRET` to authbyte by HTTP
Basic at the code exchange, refresh and revocation, and in the step-up's body. **Run it against authbyte's per-client
registry, where the sign-in client's row is `type: confidential` with the same secret as the service client's row:**
authbyte refuses a client that sends a secret its row does not hold, and a confidential row refuses one that sends
none. The configuration does not change.

A security release. A token exchanged for one sign-in is no longer reused for another, a sign-out no longer puts
the session's refresh token in the browser's address, and **the service now builds with Go 1.27.3**. Nothing about
the API, the configuration or the database changes.

**Needs authbyte v0.3.0 or later**, which ends a session at `POST /revoke` and names a step-up's session by
`refresh_token`; an older authbyte refuses this service's step-up.

### Security

- **Sign-out ends the session at authbyte server to server, and the browser's address names no session.** The
  logout answer's `logoutUrl` used to carry the session's refresh token (`sid=`), so it reached the browser's
  history and any log of that address. Now `POST /api/portal/v1/logout` first ends the session at authbyte with the
  refresh token and a proof of the session's key, then answers a `logoutUrl` holding only the client, the landing
  address and the login method (`login_method=`, which decides whether the browser passes through the identity
  provider's logout). A refusal or an outage at authbyte is logged and does not keep the person signed in here.
- **A step-up names the session to authbyte by its refresh token** (`refresh_token`; it was `session_id`).

- **The authentication library moves to `go-authbyte` v0.31.1.** It caches a token exchanged on a user's behalf
  under that user's own token, not under the person alone, and stops reusing it once the user's token has expired.
  Before, a person who signed in again, with another method or into another organisation, could have this
  service's calls to the domain services carried for a few minutes by the token exchanged for the earlier sign-in.
  This service had guarded the sign-in method half of that itself, by adding the login method and assurance level
  to the cache key; that guard is removed, since the library now covers every claim the token carries. Nothing to
  configure; one more exchange per renewed sign-in.
- **Go 1.27.3** (was 1.27.2), in `go.mod` and as the image's default build toolchain (`ARG GO_VERSION` in the
  `Dockerfile`). Go 1.27.3 fixes GO-2026-6809 in `crypto/x509`, which code making TLS calls reaches. **Rebuild the
  image to pick the fix up.**
- **The public verify route's abuse-evidence event now names its own request's caller.** The event is posted in
  the background after the answer has gone out, and it took the caller's address, user agent and correlation id
  as read off the request, which share a buffer the server reuses for the next request on the connection. An
  event could therefore reach the audit service carrying another caller's address or user agent, or garbled
  bytes. The event now holds copies of its own.
- **Access records and correlation ids keep their own request's values** (`go-gdpr-audit` v1.1.8, `go-platform-kit`
  v1.11.6). An access record queued while the access audit was unreachable, and the correlation id carried on
  traces, audit records and background calls, could name another request's document, person or id. Both libraries
  now keep copies of their own.

### Fixed

- **Development only, without `REDIS_URL`:** the in-memory session store keeps its own copy of each session id and
  login-flow state it stores. A token refresh stored the session again under the id as read from the cookie,
  which shares a buffer the server reuses, so the session could end up filed under another value and be lost.

### Changed

- **The client for authbyte is now `go-authbyte`'s `asclient`.** This service's own copy is gone. Sign-in, refresh,
  step-up, sign-out and the signing capabilities a sign-in hands over work as before, and the identity code that
  marks a person's own signer slot is still compared in its one stored spelling.
- **Libraries:** azugo → v0.40.2, go-authbyte → v0.34.0, go-docgate → v1.0.6, go-gdpr-audit → v1.1.8,
  go-platform-kit → v1.11.6, go-sec-events → v1.2.3, go-validation-answer → v1.1.4, `fasthttp` → v1.77.0, `pdfcpu` →
  v0.16.4, `valkey-go` → v1.0.79, `go-jose` → v4.1.7, plus their indirect modules.

## v0.3.1

A security release. **The service now builds with Go 1.27.2**, and its libraries move to their Go
1.27.2 releases. Nothing about the API, the configuration or the database changes.

### Changed

- **Go 1.27.2** (was 1.27.0), both in `go.mod` and as the image's default build toolchain
  (`ARG GO_VERSION` in the `Dockerfile`). Go 1.27.2 and `golang.org/x/net` v0.60.0 fix
  vulnerabilities that this service's code reaches under 1.27.0: `govulncheck` found nine it calls,
  GO-2026-6603, -6605, -6607, -6608, -6610, -6611, -6612, -6613 and -6617, in `net/http`,
  `crypto/tls`, `mime/multipart` and `golang.org/x/net`. Under the new set it finds none. **Rebuild
  the image to pick the fixes up**; an image built before this change still carries them.
- **Libraries:** `go-authbyte` → v0.29.1 (from v0.23.1), `go-platform-kit` → v1.11.4,
  `go-sec-events` → v1.2.2, `go-gdpr-audit` → v1.1.6, `go-docgate` → v1.0.5, `go-validation-answer`
  → v1.1.3, azugo → v0.40.0, `go-redis` → v9.23.0, `fasthttp` → v1.75.0, plus 42 indirect modules
  with them. The go-authbyte releases in between add features this service does not use, with one
  visible change: when the authorization server refuses a token request, the error no longer repeats
  the server's answer, so a log line built from that error stops carrying it (the message is now
  `the token call responded <status>`). azugo v0.40.0 changed how cookies are named and read; the
  session cookies are unaffected. Both are still written under the configured name and
  `portal_csrf`, with `Path=/`, `SameSite=Lax` and `Secure` over TLS: the new `__Host-`/`__Secure-`
  naming applies only to cookies written with azugo's default-security option, which this service
  does not use. Reading a cookie now also finds a `__Host-` or `__Secure-` variant under its bare
  name; this service never writes one. Nothing else in azugo v0.40.0 reaches it (no redirects after
  a non-GET request, no outbound calls through azugo's HTTP client, no azugo cache of its own).

### Notes

- CI's linter moved to golangci-lint v2.14.0. The earlier release cannot read Go 1.27.2's compiled
  standard library and stops before linting anything.
- The gate is green on Go 1.27.2: `go mod verify`, `go mod tidy -diff`, build, vet, `gofmt`,
  golangci-lint v2.14.0, `go test -race` with **0 races**; `govulncheck` reports **no
  vulnerabilities found**.

## v0.3.0

### Changed — starting a signing no longer fails while the signing service is still starting it

Signing a slot now waits up to **120 s** for the orchestrator to begin the job, as validation and
archive-timestamping already do; it used to give up after the default 15 s. The provider behind the
signing service sometimes takes a minute to answer a request of a signing, and the person was shown `502`
for a signing that then began anyway. Nothing to configure.

### Changed — the app is offered only the signing methods this deployment runs

`/me`'s `permitted_flows` are now the flows the login permits **and** the signing service runs. The BFF reads
the signing service's `GET /api/v1/info` with its own identity (the grant it already holds for the public
verify, `signatures:read`) and reuses the answer for `SIGNER_FLOWS_TTL` (default one minute). A deployment
without a CSC client therefore never shows a CSC signing card that would be refused.

```json
GET /api/portal/v1/me      (a Web eID login; the signing service runs no CSC flow)
{ "login_method": "webEid", "permitted_flows": ["webEid"], … }
```

When the signing service cannot be asked, the last answer is used; before any answer, the login's flows are
listed as they are, and `/me` keeps answering.

## v0.2.0

### Changed — a co-signer must be a person, not an organisation

An invitation whose `identityRef` names a **legal person** — a trade-register number (`NTR…`) or any other
organisation identifier — is refused on both invite bodies (`POST /envelopes` and
`POST /envelopes/{id}/slots`) with `422 err:request:unprocessable`. An organisation does not sign: it applies
an e-seal, which is a method one of its people chooses after authenticating as themselves. A slot invited
under an organisation's number could never be matched by any login, so it would sit as a pending signature
that never arrives.

Every **natural-person** identity type is accepted unchanged — `PNO`, `PAS`, `IDC`, `TIN` — in any of the four
spellings, with the country beside a bare code.

**The composed envelope view says who requested the signing, and where each signer goes back.**
When a document system prepared an envelope through the platform's integration API, the envelope
carries an origin — the requester's registered display name and its own reference — and each signer
may carry their own return address. `GET /api/portal/v1/envelopes/{id}` now relays them, so the portal
can show *Requested by Acme DMS* and, after the ceremony, offer *Return to Acme DMS*. **A default
return address the envelope may store on its origin is relayed to nobody** (2026-09-07): the way back
belongs to one signer and travels on that signer's slot, so an outside co-signer is never handed the
requester's location by omission. The view is described below as first shipped, with that one change: the
composed `origin` carries `name` and `ref` only. It lets the portal show the requester and, after the ceremony, offer
*Return to Acme DMS*:

```http
GET /api/portal/v1/envelopes/{id}
{ "envelope": { "id": "…", "status": "sent",
                "origin": { "name": "Acme DMS", "returnUrl": "https://dms.example/return", "ref": "contracts/2026-117" } },
  "slots": [ { "id": "…", "orderIndex": 1, "you": true, "returnUrl": "https://dms.example/contracts/2026-117", … } ] }
```

A signer's own return address is forwarded on the viewer's own slot, and on every slot to the
envelope owner; another party's is not, the same rule the view already applies to identity codes.
An envelope started in the portal has no origin and nothing changes for it: neither key appears.
The return address is data for the app to render as a button — this service performs no redirect
to it. Nothing to configure.

### Changed — the metrics endpoint no longer offers OpenMetrics

A scraper that asked for the OpenMetrics format by sending `Accept: application/openmetrics-text`
used to be answered in it, with the `# EOF` terminator that format requires. This service now
answers in the Prometheus text format whatever the scraper asks for, and writes no `# EOF`:

```http
GET /metrics
Accept: application/openmetrics-text

200 OK
Content-Type: text/plain; version=0.0.4; charset=utf-8
```

**The metric names, labels and values are unchanged**, so Prometheus — and anything else that
accepts the plain-text exposition format — needs nothing done. Two setups need a look: a scrape
configuration that *requires* the OpenMetrics content type, and a check that reads a missing
`# EOF` as a truncated scrape. Both need their expectation relaxed.

The endpoint itself is unchanged otherwise: still `/metrics` (or `METRICS_PATH`), still enabled by
default, and still answered only for trusted addresses (`METRICS_TRUSTED_IPS`, `127.0.0.1` by
default) — so if nothing scrapes this service, there is nothing to do. The change arrives from the
web framework this service is built on rather than from a change of its own, carried in with the
shared libraries below.

### Added — a `country` beside the invited signer's identity code

Both invite bodies now take an optional two-letter `country` beside `identityRef`, and the code is
rewritten to **one canonical spelling** before it is relayed — the identity type, the country, a
hyphen, and the national code with its separators removed:

```http
POST /api/portal/v1/envelopes
Content-Type: application/json

{ "title": "contract", "slots": [ { "orderIndex": 1, "identityRef": "XXXXXX-XXXXX", "country": "LV" } ] }
```

The envelope service is asked to store `PNOLV-XXXXXXXXXXX`. The same applies to
`POST /api/portal/v1/envelopes/{id}/slots`.

`country` is used **only** when the code names none of its own. A code that already says which
country's register issued it is believed, whatever was chosen — a Lithuanian colleague's
`PNOLT-…` pasted while the list still shows Latvia stays Lithuanian, because the same eleven digits
belong to a different person in a different country.

A code that names no country **and** comes with none is refused with the service's ordinary
`422 err:request:unprocessable`. Nothing is guessed: the person inviting is the last one who can
still answer the question, and an invitation filed under the wrong nationality is one its recipient
can never claim. **The refusal names no field** — this service withholds error detail at the public
boundary, as it does for every rejected request — so the screen that collects the code is where a
person is told what to fix.

### Changed — a signer sees their own slot however each side spells their code

The *this slot is yours* marker on the composed envelope view now compares identity **keys** rather
than text, on both sides: the slot's stored code and the code in the viewer's own token are each
reduced to the one canonical spelling first. A person invited as `PNOLV-XXXXXX-XXXXX` who signs in
with a card whose certificate spells it `PNOLV-XXXXXXXXXXX` is now shown their slot; before, they
were not, and nothing on the screen said why.

### Notes

- The shared libraries moved to their current releases — the auth client at v0.21.0 and the
  platform kit at v1.11.2 — which carried the web framework, the HTTP stack and the JOSE library up
  with them. No endpoint, field, error or setting of this service changed, and no configuration
  needs touching. The move also clears two published advisories in the cryptography library this
  service depends on; a third has no fix available yet and was already present before the move, and
  the vulnerability scanner reports nothing this service's own code can reach.

### Changed — the shared libraries move to their current releases

`go-platform-kit` v1.11.3, `go-authbyte` v0.23.1, `go-docgate` v1.0.4, `go-gdpr-audit` v1.1.5,
`go-sec-events` v1.2.1 and `go-validation-answer` v1.1.2 (with `go-asice` v1.6.2 arriving indirectly
through the document gate). No endpoint, field, error or setting changes with them, nothing in your
configuration needs touching, and this service's own behaviour is unchanged — the validation answer
it relays has the same shape, and the upload gate admits and refuses exactly what it did before.
`go-sec-events` crosses v1.2.0 on the way, which allows a security event to be emitted from work
with no request behind it — an addition to the library, not a change here.

## v0.1.0

Initial code.

The browser-facing Backend-for-Frontend as first released: the single public trust boundary the
signing portal's SPA talks to — terminates the cookie session, drives the login against the
authorization server, and composes the domain services (documents, signing, envelopes, preview)
into coarse-grained endpoints, each reached on the acting user's behalf. Emits typed security
events at the edge. AGPL-3.0-only.
