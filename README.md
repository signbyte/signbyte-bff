# signbyte-bff

The **browser-facing** service of the signing portal — the single public trust boundary the product single-page app (the SPA) talks to. It terminates the cookie session, drives the login against authbyte-core, and **composes** the domain services — document-store, signflow, envelope, previewbyte — into coarse-grained endpoints, each reached **on the acting user's behalf**. It is a Backend-for-Frontend (BFF): the one internet-facing edge in front of an otherwise cluster-internal service mesh.

The defining property is that **no token ever reaches the browser**. The SPA carries only an opaque, http-only session cookie; the access/refresh tokens and the per-session sender-constraint key are held server-side in Redis. A logged-in browser can drive the product, but it never holds a bearer credential it could replay or leak. Every server-side hop to authbyte-core proves possession of the per-session key ([DPoP, RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)), and every downstream call is minted from the user's own token by [OAuth 2.0 Token Exchange (RFC 8693)](https://www.rfc-editor.org/rfc/rfc8693) so the service it reaches sees the *user's* identity, not this one's.

What it does **not** do: it holds **no durable relational data** (only a short-lived session + login-flow state in Redis), holds **no signing keys** (the card signs in the browser; the signature material lives in signflow), and stores **no document bytes** (it streams them through from document-store). It owns no schema; it composes services that do. Cross-cutting concerns — structured logging with redaction, tracing, correlation — are installed once by the shared platform-kit and are never wired per-handler.

---

## Where it sits

`signbyte-bff` is the only service the browser ever reaches. It fronts authbyte-core for login and identity, and composes four domain services on the user's behalf; it keeps its session + delegation state in Redis and emits user-facing access records to access-audit. The diagram is the full composition; in a skeleton/dev deployment the collaborator clients are simply absent until their base URLs are configured, and the routes report not-ready.

```mermaid
flowchart LR
    SPA["portal SPA<br/>(browser)"]

    subgraph Edge["public trust boundary"]
        BFF["signbyte-bff<br/>(this service — BFF)"]
        RDS[(Redis<br/>session · per-session key · tokens · login-flow state)]
    end

    subgraph Mesh["internal service mesh (never reached by the browser)"]
        AS["authbyte-core<br/>login · token · identity · sign-out"]
        DOC["document-store<br/>bytes · hashes · lifecycle"]
        SF["signflow<br/>signing orchestrator · validation"]
        ENV["envelope<br/>signer slots · lifecycle"]
        PV["previewbyte<br/>review-only render"]
        AUD["access-audit<br/>GDPR access records"]
    end

    SPA -- "cookie session<br/>(no token in the browser)" --> BFF
    BFF -- "server-side session + tokens" --> RDS
    BFF -- "authorization-code + DPoP<br/>(on the user's behalf)" --> AS
    BFF -- "token exchange → on-behalf" --> DOC
    BFF -- "token exchange → on-behalf" --> SF
    BFF -- "token exchange → on-behalf" --> ENV
    BFF -- "token exchange → on-behalf" --> PV
    BFF -. "own identity · fail-open" .-> AUD
```

Division of labour: the SPA renders and holds no secrets; `signbyte-bff` owns everything at the public edge — session termination, refusing other origins' writes, input validation, error projection, and the delegation that lets a user's own data reach the services that owner-filter on the acting user. authbyte-core owns authentication and token issuance; document-store, signflow, envelope, and previewbyte own their domains and each owner-filter on the delegated user subject. The two sides meet at the cookie boundary (browser ↔ BFF) and the delegated-token boundary (BFF ↔ mesh) — a delegated call that carries no subject token **fails closed** rather than falling back to this service's own identity.

---

## HTTP surface

Base path `/api/portal/v1`. The session is a cookie: **anonymous** endpoints establish it; the rest require a valid session cookie. On every route, the anonymous ones included, a state-changing request the browser marks as sent by a page of another origin is refused `403 err:request:forbidden` (see [Session & delegation model](#session--delegation-model)). Errors are projected to the public problem envelope — the originating service id and the internal hop chain are stripped before the body reaches the browser.

| Method + path | Auth | Purpose |
|---|---|---|
| `GET /healthz` | — | Liveness — 200 whenever the process is up |
| `GET /readyz` | — | Readiness — pings the session store; 503 `not_ready` when it is unreachable |
| `POST /api/portal/v1/login/start` | anonymous | Begin a login, every way the same (the card too, `acr_values=webEid`: authbyte reads it on its own sign-in page): mint the per-session key + PKCE verifier + state, park them bound to this browser (the `portal_signin` cookie), return `{authorize_url, state}`; the address asks authbyte for a fresh sign-in (`prompt=login`, `max_age=0`) |
| `GET /api/portal/v1/login/callback` | anonymous | Land the browser back — only the browser that started the sign-in, else the `expired` marker — redeem the code for a key-bound token, set the session cookie, redirect to the SPA |
| `GET /api/portal/v1/sign-in-methods` | anonymous | Which ways of signing in the deployment offers, for the sign-in page: `{"methods":[…]}`, the Auth Service's own list (`acr_values_supported` in its discovery document, read at `AUTH_INTERNAL_URL`), in its order, each name what the page sends as `acr_values` to `/login/start`. Read at most once a minute; never answered yet ⇒ `503 err:upstream:unavailable` |
| `GET /api/portal/v1/me` | session | The user's identity + permitted signing flows (composed from authbyte-core, narrowed to the flows the signing service runs — see `SIGNER_FLOWS_TTL`), plus seal availability when the login captured it: `can_eseal` (null = unknown, false = verifiably none) and `seals[{id,label}]` for the picker — certificates never reach the browser |
| `POST /api/portal/v1/session/refresh` | session | Re-issue the access token within the session |
| `POST /api/portal/v1/logout` | session | End the session at authbyte-core server to server (`POST /revoke` with the refresh token and the session key), invalidate the session, clear the cookies, return the front-channel logout URL — which names no session, only the client, the landing address and the login method |
| `GET /api/portal/v1/dashboard` | session | The composed library view in one fetch: the signer inbox + the user's envelopes + their **standalone document chains** (one live-head row per chain; a chain covered by an envelope — owned **or** awaiting the user's signature as an invited signer — is subtracted server-side, so one envelope/chain = one row; a cancelled envelope is a document's row only when every envelope over it is cancelled). A **terminal envelope whose documents' storage retention has destroyed** is dropped too: the record's home is history, and a live row over gone bytes could only offer actions that answer 410. It is dropped only when the whole listing holds none of its documents: past the first 100 documents the listing is read further, 1000 at a time, until they are found or it ends (at most 10 further reads); when it cannot be read that far, no row is dropped. A workflow that is **still open** while the bytes of all its documents are deleted stays, on the owner's row (`envelopes[]`) and on an invited signer's (`tasks[].envelope`), with `"filesDeleted": true` (left out otherwise). It is said only when the document service reports each document's live head as expired: one read asks about at most 20 documents, and a row it could not ask about, or got no clear answer for, is not marked |
| `POST /api/portal/v1/documents` | session | Upload (multipart) on the user's behalf → `{id, contentHash, mime, size, preservationClass}` |
| `GET /api/portal/v1/documents` | session | List the user's own documents (`?limit` / `?after` keyset paging) |
| `GET /api/portal/v1/documents/{id}` | session | Document metadata (the user's own). Wherever a document's `innerFiles[]` are answered (this read, the chain, an upload, bundle or rebundle), a file the document service says not every signature in the container covers carries `notSignedByAll: true`, and so does a signed container among them that holds such a file, with `holdsUnsignedFile: true` beside it; absent means nothing is marked |
| `GET /api/portal/v1/documents/{id}/chain` | session | One document **chain** as its live head, by any id in it: signed-ness (`hasSignatures` / `platformSigned`), preservation class, retention, the download freeze, and the head container's inner files. The document screen's source of truth — the dashboard listing represents a covered chain by its envelope and pages, so a screen must not take a chain's own facts from there |
| `GET /api/portal/v1/documents/{id}/download` | session | Stream the bytes (content type + filename relayed); records a GDPR access event |
| `POST /api/portal/v1/documents/{id}/archive-timestamp` | session | Refresh the user's signed document with a qualified archive timestamp (B-LT → B-LTA) via the orchestrator; the document keeps its id. The session's auth certificate (the one the sign-in captured; a card sign-in's is the card's) rides along — the timestamp request is made in the acting user's name. When the signing provider refuses, the answer is `422` with an `err:signing:*` code (`err:signing:providerRefused`, or a more exact one) and the provider's own message as `detail`, left out when it sent none. `409 err:document:chainAdvanced` / `err:document:headMoved` and `422 err:document:notTheSameDocument` say that the stored document was left as it is |
| `POST /api/portal/v1/documents/{id}/validate` | session | Validate a signed document on demand (e.g. a file uploaded already signed) → the normalized answer; nothing persisted |
| `POST /api/portal/v1/documents/bundle` | session | Eager-bundle the staged loose uploads into ONE unsigned ASiC-E (the draft-save commit point) `{sourceIds[]}` in order → the bundle row; the loose sources are absorbed |
| `POST /api/portal/v1/documents/{id}/rebundle` | session | Rebuild an unsigned bundle from `{entries[]}` in final order (an existing inner file by name, or a newly staged source by id) — a draft edit (add / remove / reorder) |
| `GET /api/portal/v1/documents/{id}/data-objects/{name}` | session | Extract one named inner file out of an ASiC-E container (re-stage / download an original). Declares the review purpose downstream, so it stays available while the chain's signed result is download-frozen mid-workflow (only an inner original is returned, never the signed container) |
| `POST /api/portal/v1/verify` | **public** | Verify an uploaded signed document without an account (multipart `file`): admission-gated (only a signed PDF / ASiC-E is forwarded; typed `422` reasons; a PDF without a signature, a damaged one or a blank form with a place to sign included, is `err:verify:notSigned`), a body sent with a `Content-Encoding` other than `identity` is refused `415 err:verify:encodedBody` before it is read, size-capped (`413 err:verify:fileTooLarge` before any proxying, for the upload and for a container whose own XML, its file list and signature files, unpacks past 8 MiB for one file or 16 MiB together, or holds more than 100,000 elements and attributes, or that unpacks to more than 128 MiB in all, the signed files counted), rate-limited per client address, an IPv6 one counted by its /64 network (`429`; see `REVERSE_PROXY_TRUSTED_IPS`), bounded for all clients together in the bytes held and the files computed on at once (`503 err:verify:busy` with `Retry-After`, see `VERIFY_UPLOAD_BYTES_TOTAL` and `VERIFY_CHECKS_AT_ONCE`), then proxied to the signing service under this service's own identity and answered with the normalized validation report. For a signed container the answer also holds `filesNotSignedByAll` (names), the files at least one signature does not cover, a file changed after signing among them, read here from the uploaded bytes beside the unchanged report; a signed file no longer in the container is not named, and the field is left out when there are no names or when the container cannot be read that way. Stateless — the bytes are never persisted here. A file that gets as far as the signed-document check leaves a purpose-scoped abuse-evidence event, whether it passes or not; a request refused before that (rate, busy, size, form or encoding) leaves none |
| `GET /api/portal/v1/history` | session | The user's history: terminal chains whose storage is destroyed, kept as records for the platform's bounded window (keyset paging) |
| `DELETE /api/portal/v1/history/{chainRoot}` | session | Erase one history record early |
| `DELETE /api/portal/v1/documents/{id}` | session | Delete before the retention window lapses |
| `GET /api/portal/v1/documents/{id}/preview` | session | Review-only preview manifest; records a GDPR access event |
| `GET /api/portal/v1/documents/{id}/preview/pages/{n}` | session | One rendered, inert page image (`Cache-Control: no-store`) |
| `GET /api/portal/v1/documents/{id}/preview/text` | session | Extracted plain-text layer |
| `GET /api/portal/v1/documents/{id}/data-objects/{name}/preview` | session | Review-only preview manifest for one inner file of an ASiC-E container |
| `GET /api/portal/v1/documents/{id}/data-objects/{name}/preview/pages/{n}` | session | One rendered, inert page image of an inner file |
| `GET /api/portal/v1/documents/{id}/data-objects/{name}/preview/text` | session | Extracted plain-text layer of an inner file |
| `GET /api/portal/v1/signings/{jobId}/status` | session | Poll to completion; `?wait=<s>` (clamped to 10s) turns it into a long-poll. During the device-push confirmation window (eID Scan) the body carries `verificationCode`, `verificationMessage` + `signingDeadline` — the code and prompt the SPA shows for the user to match on their phone. A `FAILED` signing carries `error: {code, providerMessage?}` when the orchestrator says why: the code for the app to word, and the signing provider's own message when the provider refused. The submit route below answers the same shape |
| `POST /api/portal/v1/signings/{jobId}/client-signature` | session | Submit the in-browser card signature(s) |
| `POST /api/portal/v1/signings/{jobId}/abandon` | session | Release a stuck attempt's chain lock without declining |
| `GET /api/portal/v1/chain-free` | session | Long-poll (`?envelopeId`, `?wait`) until a co-sign chain is free to sign |
| `GET /api/portal/v1/signatures/{sigId}/validation` | session | The normalized validation verdict (relayed verbatim). `level`, here, on on-demand validation and on the public verify, is the validation provider's own code (`QESIG`, `ADESIG_QC`, `INDETERMINATE_QESIG`, ...); the app words it |
| `POST /api/portal/v1/envelopes` | session | Create a draft envelope `{title?, orderPolicy?, profile?, documents?[], slots?[]}` — a slot's `identityRef` may carry a `country` beside it and is relayed in the platform's canonical spelling; it must name a **natural person** — an organisation's identifier is refused `422`, since nobody logs in as an organisation and the slot could never be matched; 2+ `documents` are first bundled into ONE unsigned ASiC-E the envelope references (without a document service configured that answers `503 err:document:notConfigured` and no envelope is made) → `{id, status, version, slotIds}` |
| `GET /api/portal/v1/envelopes` | session | List the user's own envelopes (`?limit` / `?cursor` keyset paging). `?documentId=` turns it into a targeted lookup: the envelopes covering that document which the user may see (owner or matched participant), newest first |
| `GET /api/portal/v1/signing-tasks` | session | The signer inbox — envelopes awaiting the user's signature as an invited co-signer |
| `GET /api/portal/v1/envelopes/{id}` | session | Composed detail → header (with `origin` `{name, ref?}` when a document system prepared the envelope — never the requester's default address: a return travels on the signer's own slot — what the app shows as *Requested by …* — absent for an envelope started in the portal) + `slots[]` (each enriched with its live signing state; a signer's own `returnUrl` is forwarded on the viewer's own slot, and on every slot to the owner, never on another party's; `slots[].confirmedFiles` names the files that slot's signer confirmed they sign although not all had signed them, shown to every viewer of the envelope) + `documents[]` |
| `POST /api/portal/v1/envelopes/{id}/documents` | session | Attach a document `{documentId}` (draft-only) |
| `POST /api/portal/v1/envelopes/{id}/slots` | session | Add a signer slot `{orderIndex, role?, flow?, requiredLoa?, identityRef?, country?}` → `{id}`. `country` (two letters) supplies the identity code's country when the code itself names none; a code that names one is believed. A code with neither is refused `422`, as is one naming an organisation rather than a person |
| `POST /api/portal/v1/envelopes/{id}/send` | session | Leave draft for the active signing lifecycle → `{id, status, version}`. A document that is already out for another signing answers `409 err:document:inAnotherSigning`, and the envelope stays a draft |
| `POST /api/portal/v1/envelopes/{id}/cancel` | session | Cancel the envelope → `{id, status, version}` |
| `POST /api/portal/v1/envelopes/{id}/reopen` | session | Reopen a **completed** envelope so a further signature joins the workflow that already covers the container, instead of a new envelope per signing run → `{id, status, version}`. Owner only; anything but `completed` answers `409 err:envelope:invalidState`. Reopening does not open signing — add the slot and send, and the send is what grants the new signer access to the document |
| `POST /api/portal/v1/envelopes/{id}/slots/{slot}/decline` | session | A signer declines a slot → drives the envelope to `declined` |
| `POST /api/portal/v1/envelopes/{id}/slots/{slot}/sign` | session | Trigger signing for an eligible slot (ordering-gated; `409 not_eligible` before its turn) `{documentId, flow, sigFormat, sealId?, confirmedFiles?}` → `{jobId, state, authorizeUrl?, confirmedFiles?}`. `confirmedFiles` (at most 1000 names of 1 to 1024 characters) names the files of a container the person confirms they sign although not every signature covers them; without the confirmation the signing service refuses `409 err:signing:filesNotSignedByAll`. What it accepts is recorded on the slot; when that cannot be recorded, the begun signing is abandoned and the call fails with the recording's error. `sealId` picks which seal signs (the e-seal flow when the person holds several; ids from `/me`). Redirect flows are silently enriched with the login-captured identity + certificates so the signing provider skips its own identity-resolution leg; absent capture, the provider resolves identities itself as before. The in-browser card flows (`webEid`, and `legacyEid` through the provider's own plugin) carry `signingCertificate` from the card read in the browser instead, with the card sign-in's authentication certificate, and get no return URLs |

Each composed route reports `503 …notConfigured` until its collaborator base URL is wired — the surface is registered but fails closed by absence, so a half-configured deployment cannot silently drop delegation.

---

## Architecture

One application object (`App` in [`app.go`](app.go)) wires every dependency at startup. The session store, the authbyte-core client, the outbound delegated-token client, and the four collaborator clients are each constructed once; a missing collaborator base URL leaves that client `nil` and its routes fail closed. The composed service clients share one delegation primitive (`clients.doOnBehalf`) so the fail-closed rule (no subject token ⇒ no call) is enforced in exactly one place.

```mermaid
flowchart TB
    subgraph App["App (app.go) — built once by New()"]
        Init["init(): platform glue → session store →<br/>authbyte-core client → outbound token client →<br/>document/envelope/signflow/preview clients → GDPR recorder"]
    end

    subgraph Routes["routes/ — HTTP handlers (the SPA talks only here)"]
        SESS["session.go<br/>login · callback · me · refresh · logout"]
        DOCS["documents.go · preview.go"]
        SIGN["signing.go"]
        ENVL["envelope.go"]
        MW["middleware.go · cookies.go<br/>requireSession + cookie writer"]
    end

    subgraph Session["session/ — server-side session store"]
        REDIS["redis.go (prod) · memory.go (dev)<br/>Flow + Session, TTL-bounded"]
    end

    subgraph AS["go-authbyte/asclient — authbyte-core driver (library)"]
        DPOP["authorization-code + PKCE + DPoP<br/>token · identity · revocation"]
    end

    subgraph Clients["clients/ — on-behalf composition"]
        OBO["doOnBehalf — token exchange, fail-closed"]
        C1["Documents"]; C2["Envelope"]; C3["Signflow"]; C4["Preview"]
    end

    AUDIT["audit/ — GDPR access recorder<br/>(fail-open outbox drain)"]
    RDS[(Redis)]

    Routes --> App
    MW --> REDIS
    SESS --> DPOP
    DOCS & SIGN & ENVL --> OBO
    OBO --> C1 & C2 & C3 & C4
    DOCS --> AUDIT
    App --> REDIS & DPOP & OBO & AUDIT
    REDIS -. "prod backend" .-> RDS
```

---

## Login → cookie session → on-behalf composed call

A redirect login, then an upload composed on the user's behalf. A card sign-in is the same redirect login: authbyte reads the card on its own sign-in page, and the browser comes back to the callback with a code.

```mermaid
sequenceDiagram
    participant B as Browser (SPA)
    participant P as signbyte-bff
    participant R as Redis
    participant A as authbyte-core
    participant D as document-store
    participant U as access-audit

    B->>P: POST /login/start
    P->>P: mint per-session key + PKCE verifier + state + nonce
    P->>R: PutFlow(state → {key, verifier, nonce})
    P-->>B: {authorize_url, state}

    B->>A: follow authorize_url (scope=openid, nonce)
    A-->>B: redirect to /login/callback?code&state&iss
    B->>P: GET /login/callback?code&state&iss
    P->>P: iss must be the authority's issuer
    P->>R: TakeFlow(state) — single use
    P->>A: POST /token (code + PKCE) + DPoP(key)
    A-->>P: access + refresh + ID token (bound to key)
    P->>P: check the ID token (issuer, audience, signature, nonce, method)
    P->>R: PutSession(sid → {key, tokens, subject})
    P-->>B: Set-Cookie sid (http-only)<br/> redirect to SPA

    Note over B,P: later — an authenticated, on-behalf call
    B->>P: POST /documents (cookie, multipart)
    P->>R: GetSession(sid)<br/> refresh access token if near expiry
    P->>A: token exchange (subject = user token) → delegated token
    P->>D: POST /api/v1/documents (delegated token, on the user's behalf)
    D-->>P: {id, contentHash, ...}
    P-->>B: 201 {id, contentHash, ...}
    P-)U: record document access (own identity, fail-open)
```

---

## Session & delegation model

**To the browser** the service hands a session cookie and nothing else that carries the session (a sign-in also sets a short-lived cookie binding it to the browser that started it). `portal_session` is an opaque, http-only session id — never a token, so script cannot read it and it cannot be replayed as a bearer credential. Both cookies are `SameSite=Lax`.

**A write another origin's page sent is refused** `403 err:request:forbidden` before anything is read, on every route, the start of a sign-in and the public verify included. The browser says who sent a request in `Sec-Fetch-Site`, else in `Origin`; a request that says it came from another origin or another site (a sibling host too) is refused. Reads pass, and so do callers that are no browser, which send neither header. This application's own origin, as `AUTH_REDIRECT_URI`, `POST_LOGIN_URL` and `SIGNING_RETURN_BASE_URL` name it, is always accepted, so set them to the address people open: a browser that sends only `Origin` is judged against them. A browser too old to send either header is held only by the session cookie's `SameSite=Lax`, which stops another site but not a sibling host.

**Every cookie is `__Host-` wherever it is `Secure`, and read by that exact name.** Over TLS (as the trusted proxy reports it) and in every environment but `development`, the session and the sign-in binding cookies are `Secure`, `Path=/`, without a Domain, and named `__Host-portal_session` and `__Host-portal_signin`; a browser keeps such a cookie only when this host set it so, so no other host and no plain-HTTP answer can plant or overwrite one. Each is read under that one name, never under another: a page on a sibling host, or anyone on the network path, can set a `__Secure-` or plain-named copy for this host, and it is never taken for the real one. Only a `development` edge reached over plain HTTP (the test overlays) uses the plain names. Set `COOKIE_NAME` without a prefix; the service adds it.

**Server-side** each session holds the per-session **sender-constraint key** (a freshly generated EC key, PKCS#8-serialized), the access/refresh tokens, the person's subject, and — when the auth service captured one — the login's signing-capability set (sign identity, certificates, seals; a card sign-in's carries the card's authentication certificate, which card signing reuses), stored on the code exchange, kept across refreshes, gone on logout; a fresh sign-in makes a new session with its own. The capability certificates carry personal data: they stay server-side and are never logged. Every call `signbyte-bff` makes to authbyte-core (token, identity, revoke) carries a fresh [DPoP (RFC 9449)](https://www.rfc-editor.org/rfc/rfc9449) proof of possession of that key, retrying once on a server-issued nonce; the tokens are therefore useless without the key, and the key never leaves the server. Login uses the OpenID Connect authorization-code flow with [PKCE (RFC 7636)](https://www.rfc-editor.org/rfc/rfc7636) `S256` and asks for an ID token with a nonce kept with the parked flow. The browser's return must name the authority's issuer ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)), or its code is never redeemed; a sign-in establishes a session only when its ID token passes go-authbyte's check (issuer, this client alone, signature, the nonce, and a method among the ones asked for). The method asked for (`acr_values` on `/login/start`) is named in the authority's own method names, `eparakstsMobile`, `eidScan` or `webEid`, and the authority refuses a sign-in completed with another one (the login method binds which signing flows are permitted).

**A session the store does not hold is over; a store that fails is not.** A request naming a session that is absent or expired answers `401 err:session:unauthorized` and clears the cookie. When the store cannot be read, or does not take a renewed session, the answer is `503 err:session:unavailable`: nothing is done on anyone's behalf and the cookie is kept, so the request can be tried again. Only signing out (`POST /logout`) drops the cookie then too.

**To reach a domain service** the handler exchanges the user's access token for a downstream token that carries the *user's* identity, via [OAuth 2.0 Token Exchange (RFC 8693)](https://www.rfc-editor.org/rfc/rfc8693). document-store, envelope, signflow, and previewbyte each owner-filter on that delegated subject, so the user's own data is reachable and no cross-user access is possible. A call with no subject token does not fall back to this service's identity — it fails closed. The delegated token is cached by the authentication library, keyed on a fingerprint of the user's own token, never on the person alone: a delegated token bakes in the claims of the token it was exchanged for (the login method, the assurance level, the organisation), so a re-login with a *different* method gets a fresh exchange instead of a token carrying the *old* method, which signflow's login-to-flow binding check would reject. A cached token is not reused once the user's token has expired.

---

## State and data model

`signbyte-bff` **owns no relational schema**. Its only persistent state is a short-lived, TTL-bounded footprint in Redis; everything durable lives in the services it composes.

| Key | Value | TTL | Role |
|---|---|---|---|
| `portal:flow:{state}` | login-in-progress: the per-session key + PKCE verifier, the nonce and the methods it named | `FLOW_TTL` (10m) | write on login start; single-use `GETDEL` on callback |
| `portal:sess:{id}` | logged-in session: per-session key, access/refresh tokens + expiry, subject, signing capabilities | `SESSION_TTL` (12h) | write on login; read on every authenticated request; deleted on logout |

The login flow is redeemed with an atomic get-and-delete, so a replayed callback finds nothing. In development, an in-memory store backs the same interface (it does **not** survive a restart and does **not** scale past one instance); production must set `REDIS_URL`.

---

## Configuration

Standard fleet env (`SERVER_URLS`, `SERVICE_NAME`, `ENVIRONMENT`, `LOG_*`, `OTEL_*`, `METRICS_ENABLED`) comes from the shared base configuration, plus:

| Env var | Default | Meaning |
|---|---|---|
| `AUTH_ISSUER_URL` | — (required) | authbyte-core public base — the browser authorization redirect + the trusted token issuer |
| `AUTH_ISSUER` | — (⇒ `AUTH_ISSUER_URL`) | authbyte's issuer identifier, exactly as its discovery document states it: a sign-in's return (`iss`) and its ID token must name it. Set it only where the browser reaches authbyte at another address than its issuer |
| `AUTH_INTERNAL_URL` | — (⇒ issuer) | In-network authbyte-core address for server-side token/identity/revocation calls + the DPoP proof URL; falls back to the issuer when no proxy sits between them |
| `AUTH_CLIENT_ID` | `portal-spa` | The sign-in client the login runs as. It is confidential: it proves itself at the authority with `SERVICE_CLIENT_SECRET` |
| `AUTH_REDIRECT_URI` | — (required) | Registered callback the browser is returned to after authentication |
| `POST_LOGIN_URL` | — (required) | The SPA's sign-in callback, `<origin>/auth/callback`, not its root: the browser is sent here after a login, and with `?error=<marker>` when a sign-in does not complete. Also derives the logout + signing-return origin |
| `SIGNING_RETURN_BASE_URL` | — (⇒ POST_LOGIN_URL origin) | App origin a redirect-flow signing provider returns the browser to (always BFF-controlled — no open-redirect surface) |
| `REDIS_URL` | — (empty ⇒ in-memory, dev only) | Backs the session + login-flow store |
| `SESSION_TTL` | `12h` | Logged-in session lifetime |
| `FLOW_TTL` | `10m` | Window a login may take from start to callback |
| `COOKIE_NAME` | `portal_session` | Name of the http-only session cookie |
| `SERVICE_CLIENT_ID` | `svc:portal-api` | Outbound service-client id authenticating the token-exchange requests |
| `SERVICE_CLIENT_SECRET` | — | Outbound client secret, and the sign-in client's proof at the authority's code exchange, refresh and revocation (HTTP Basic). Secret: supports the `SERVICE_CLIENT_SECRET_FILE` convention (an explicit plain value still overrides it) |
| `SECRET_FILE_WAIT` | `30s` | How long the start waits for a file named by a `<NAME>_FILE` variable to exist and hold something; `0` turns the wait off. |
| `OUTBOUND_ISSUER_URL` | — (⇒ issuer) | In-network address for the outbound token mint (the trusted issuer stays authbyte-core) |
| `DOCUMENT_BASE_URL` · `ENVELOPE_BASE_URL` · `SIGNFLOW_BASE_URL` · `PREVIEW_BASE_URL` | — | Collaborator base URLs; each unset ⇒ its routes fail closed with `503 …notConfigured` |
| `DOCUMENT_AUDIENCE` · `ENVELOPE_AUDIENCE` · `SIGNFLOW_AUDIENCE` · `PREVIEW_AUDIENCE` | `svc:document` · `svc:envelope` · `svc:signflow` · `svc:preview` | Target audience for each collaborator's delegated token |
| `ACCESS_AUDIT_URL` | — (empty ⇒ recording off) | access-audit base URL; unset disables GDPR access recording (dev). The public verify flow's abuse-evidence events post to the same service (`/v1/verify-events`, scope `verify-audit:write`) and are disabled with it |
| `ACCESS_AUDIT_AUDIENCE` | `svc:access-audit` | Audience of the outbound service token to access-audit |
| `ACCESS_AUDIT_SCOPE` | `access-audit:write` | Scope requested on that token |
| `ACCESS_AUDIT_OUTBOX_DIR` | — (⇒ in-memory) | When set, buffers undelivered access records to disk for crash-durable background retry |
| `SIGNER_BASE_URL` | — (empty ⇒ verify off) | Signing-service base URL for the public verify proxy and for the read of which signing flows it runs; unset ⇒ `POST /verify` fails closed with `503` and `/me` lists the login's flows as they are. The verify call runs client-credentials (no user on the path) under a 90s per-call ceiling — long-term-archival validations legitimately run tens of seconds |
| `SIGNER_FLOWS_TTL` | `1m` | How long the signing service's answer to which signing flows it runs (`GET /api/v1/info`, client-credentials, `signatures:read`, 5s ceiling) is reused. `/me`'s `permitted_flows` are the login's flows that the signing service runs, so the app never offers a method this deployment would refuse. When the signing service cannot be asked, the last answer is used; before any answer, the login's flows are listed as they are (the signing service's own refusal stays the floor). A failure is remembered as long as an answer, so an unreachable signing service costs one timeout per period, not one per page load |
| `SIGNER_AUDIENCE` | `svc:eparaksts-signer` | Audience of the outbound service token for the verify call and the flows read |
| `VERIFY_MAX_BYTES` | `26214400` (25 MB) | Upload cap on `POST /verify`, rejected before any proxying |
| `DOCUMENT_UPLOAD_MAX_BYTES` | `26214400` (25 MB) | Upload cap on `POST /documents`; a larger request answers `413` before it is read, and one sent with a `Content-Encoding` other than `identity` answers `415 err:files:encodedBody` |
| `FILE_READ_STALL` | `30s` | The window of the read of an uploaded file's request body (`POST /documents`; the public `POST /verify` keeps the server's own read timeout): the read has a deadline at the end of its window, and when at least `FILE_READ_MIN_RATE` times the window's length in bytes have arrived, a new window begins. A sender slower than the minimum rate, or one that stops, is cut at the end of its window and answered `400`, and the connection is closed. Must be greater than zero |
| `FILE_READ_MIN_RATE` | `16384` | The rate, in bytes per second, a sender must keep up for an upload to go on. `1` to `10485760`; a value outside it stops the service at boot |
| `FILE_READ_TIMEOUT` | `10m` | The most the read of one uploaded file may take, whatever the sender's speed. A proxy in front of this service must allow a request to be read for this long. Must be greater than zero |
| `FILES_PER_PERSON` | `2` | How many document uploads (`POST /documents`) one person may have open at once, counted in this process by the session's subject. A request over the limit is refused `429 err:files:busy` with a `Retry-After` header (5 seconds) before its upload is read; the rest of its body (up to the cap plus framing) is read and dropped first so the answer reaches the sender. `1` to `8`; a value outside it stops the service at boot. With several instances the limit is per instance |
| `VERIFY_RATE_PER_MINUTE` · `VERIFY_RATE_BURST` | `6` · `3` | Token bucket on `POST /verify`, per client address; an IPv6 address is counted by its /64 network (see `REVERSE_PROXY_TRUSTED_IPS`) |
| `VERIFY_CONCURRENT_PER_IP` | `1` | In-flight `POST /verify` requests allowed per client address, an IPv6 one counted by its /64 network |
| `VERIFY_UPLOAD_BYTES_TOTAL` | `134217728` (128 MiB) | The most bytes of files sent to `POST /verify`, of all clients together, held at once, counted in this process as they arrive and given back when each request ends. A request that would pass it is refused `503 err:verify:busy` with a `Retry-After` header (5 seconds), and the rest of its body is read and dropped so the answer reaches the sender. A check holds several times its file's size in memory, so raise it with the memory given to the service. At least `VERIFY_MAX_BYTES` plus 1 MiB; less stops the service at boot |
| `VERIFY_CHECKS_AT_ONCE` | `4` | How many of those files are computed on at once: the admission check and the read of which files the signatures cover. Not held while a file is received or while the signing service is asked. A check waits 15 seconds for a place to look at the file and 30 seconds for one to read the signatures' files, then is refused `503 err:verify:busy`. Must be greater than zero |
| `REVERSE_PROXY_TRUSTED_IPS` | `127.0.0.1` | The proxies whose forwarded headers are believed: addresses or networks, separated by `;` (`*` trusts every peer — never where the service can be reached directly). The client address the public verify limits and evidence key on is the connection's peer, unless that peer is listed here. **Behind a proxy, list it:** otherwise every visitor of the public verify page shares the proxy's address, so one verification at a time and one rate limit for all of them |
| `REVERSE_PROXY_LIMIT` | `1` | How many proxies stand in front: the client's address is counted this many entries from the right of `X-Forwarded-For`, so what a client writes before them is ignored |
| `REVERSE_PROXY_TRUSTED_HEADERS` | `X-Real-IP;X-Forwarded-For` | The headers a trusted proxy names the client in, in order of preference. **`X-Real-IP` is read first**, so the proxy must set or remove it; a proxy that only appends `X-Forwarded-For` and passes a client's `X-Real-IP` through needs this set to `X-Forwarded-For` |
| `VALIDATION_CACHE_TTL` | `5m` | Render-recent window for validation answers: a repeat fetch of an answer that just passed through here is served from cache (Redis when configured, else in-process) instead of re-running the upstream validation round. `?force=1` on the validation endpoints bypasses and refreshes it; answers carry their `validatedAt`. `0` disables |

**TLS is selected by the URL scheme.** `rediss://…` connects over TLS; `redis://…` does not. `skip_verify=true` only relaxes certificate verification on a `rediss://` URL — on a `redis://` URL the client rejects it outright (`redis: unexpected option: skip_verify`) rather than silently upgrading the connection. Earlier Azugo versions did treat `skip_verify=true` as an implicit request for TLS; that side-effect is fixed from **Azugo v0.37** onwards, so a TLS endpoint must always be addressed as `rediss://`.

The outbound delegated-token client is built only when at least one collaborator base URL is set; GDPR recording is wired only when `ACCESS_AUDIT_URL` **and** an outbound client are both present (otherwise the recorder is a safe no-op).

---

## Directory layout

```
signbyte-bff/
├── app.go, config.go, auditposter.go, testing.go   — App container, config, audit poster, test harness
├── cmd/server/                                      — CLI entrypoint (web default, health subcommand)
├── routes/                                          — HTTP handlers (the only surface the SPA reaches)
│   ├── session.go              — login · callback · me · refresh · logout
│   ├── documents.go, preview.go — document + review-only preview passthroughs (on-behalf)
│   ├── signing.go              — signing-job status · client signature · abandon · validation
│   ├── envelope.go             — multi-signer envelopes + composed detail view
│   ├── middleware.go, cookies.go — requireSession gate, session-cookie writer
│   ├── origins.go              — the refusal of another origin's writes
│   ├── health.go, router.go    — probes + route registration + downstream error relay
│   ├── request/, response/     — request/response DTOs
├── session/                                         — server-side session store
│   ├── session.go   — Store interface, Flow + Session, key (de)serialization
│   ├── redis.go     — production store (TTL-bounded, GETDEL single-use flow)
│   └── memory.go    — in-memory store (development/test)
├── clients/                                         — on-behalf composition (token exchange, fail-closed)
│   ├── clients.go   — doOnBehalf (token exchange, fail-closed)
│   ├── document.go, envelope.go, signflow.go, preview.go
├── audit/                                           — GDPR access recorder + background outbox drain
├── Dockerfile, go.mod, go.sum
```

---

## Development

There is no Makefile; the toolchain is plain Go plus a Dockerfile that produces one static binary on a minimal rootless scratch base.

```bash
go build ./...            # build
go test ./...             # unit + handler tests (in-process fakes; no Docker/network)
go vet ./...              # vet
docker build -t signbyte-bff .   # one static binary on rootless scratch (nonroot)

/server web               # serve (the default subcommand)
/server health            # health-probe subcommand (used by the container HEALTHCHECK)
```

The test suite runs entirely against in-process fakes — an in-memory session store, stub outbound doers for the collaborator clients, and stub authbyte-core responses — so it needs no Docker or network. Observability (metrics on `/metrics`, traces, log redaction, correlation) is provided by the shared platform-kit; the service registers no custom metrics of its own.

---

## Security invariants

- **No token in the browser** — the browser holds only an opaque http-only session id; the sender-constraint key and the access/refresh tokens stay server-side in Redis.
- **Sender-constrained calls** — every server-side hop to authbyte-core carries a fresh DPoP proof of possession of the per-session key ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)); the tokens are worthless without the key.
- **On-behalf delegation, fail-closed** — downstream calls are minted from the user's token by token exchange ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)) so services owner-filter on the acting user; a call with no subject token is refused, never downgraded to this service's own identity.
- **No write from another origin** — a state-changing request a page of another origin or site sent is refused on every route; together with `SameSite=Lax` cookies this closes the cross-site request-forgery surface of a cookie session.
- **Refusals only this edge can see become typed security events** — another origin's write sent with the cookie of a live session (`edge.block`, rule `cross_origin_write`, with the route and the client address) and a public-verify rate-limit trip (`edge.block`, with the client address and rule) are emitted as structured security events into the log stream, distinct from plain request logs, so abuse against the anonymous surface and forged writes are triageable in the SIEM. Emission is best-effort — the refusal itself never depends on it. An expired-session 401 stays a request log on purpose: it is the normal re-login path, and recording it as a security event would bury the real signals.
- **No open-redirect surface** — the login return, logout return, and signing-return URLs are all built from this service's own configuration, never from client-supplied input. The one return address relayed *to* the browser — an envelope origin's, or a signer's own — is data the app renders as a *Return to …* action, never a redirect this service performs: it was admitted by the service that created the envelope (https only, checked against the requesting system's registration), and it is forwarded only to the signer it belongs to, or to the owner.
- **Public-error projection** — as the internet-facing edge, the service strips the originating service id and internal hop chain and withholds internal occurrence detail before any error body reaches the browser (the one exception is the signing provider's own message when it refuses an archive timestamp); a downstream server error becomes a gateway error (502) that still carries a traceable terminal envelope.
- **Holds nothing durable or secret** — no signing keys, no document bytes, no relational schema; only TTL-bounded session + flow state.
- **GDPR access recording is fail-open** — an interactive personal-data reveal (a download or a preview open) is recorded with the person as the actor, but a recording failure never blocks the user's action.
- **Downloads guarantee nosniff independently** — the document download route sets `X-Content-Type-Options: nosniff` at this boundary too, not just by relaying what the document service sent, so a stored file can never come back capable of running as a script.

---

## Known limitations

- **Single-instance session store in dev** — without `REDIS_URL` the in-memory store does not survive a restart and does not scale past one instance; it is development-only. Production must set `REDIS_URL`.
- **Downstream status granularity is relayed, not re-derived** — the BFF relays a downstream problem envelope's terminal code and maps a downstream 5xx / unreachable upstream onto a 502; it does not itself re-classify a domain error.
- **Slot live-state and filename enrichment are best-effort** — the composed envelope view reads each slot's live signing state and resolves document filenames per item; a miss on either leaves that field empty rather than failing the whole view.
- **GDPR access recording covers interactive reveals only** — document download and preview open are recorded here; background service-to-service reads are recorded by the service that performs them, not by this boundary.
