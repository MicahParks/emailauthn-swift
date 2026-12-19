# emailauthn-swift

The Swift SDK for [EmailAuthn](https://emailauthn.com): email codes and links, passwords, passkeys, social sign-in, authenticator apps, users, sessions, and groups.

## Install

Swift Package Manager:

```swift
dependencies: [
    .package(url: "https://github.com/MicahParks/emailauthn-swift.git", from: "0.1.0"),
],
targets: [
    .target(
        name: "App",
        dependencies: [
            .product(name: "EmailAuthn", package: "emailauthn-swift"),
        ]
    ),
]
```

Swift 6.2 or later, on iOS 13, macOS 10.15, tvOS 13, or watchOS 6 and later. The package does not build on Linux, because [connect-swift](https://github.com/connectrpc/connect-swift), which it is built on, does not.

**It has not been tested on an Apple platform yet.** Its tests have run on Linux only, against a copy of connect-swift patched to compile there. If something fails on an Apple platform, [open an issue](https://github.com/MicahParks/emailauthn-swift/issues).

## Client

```swift
import EmailAuthn

let emailauthn = EmailAuthnClient(
    apiKey: "ea_pk_…",
    baseURL: URL(string: "https://auth.example.com/api")!
)
```

`baseURL` is your instance's public URL plus `/api`. The client holds one generated [Connect](https://connectrpc.com) client per service: `emailauthn.flows`, `emailauthn.users`, `emailauthn.userEmails`, `emailauthn.sessions`, `emailauthn.passwords`, `emailauthn.totp`, `emailauthn.passkeys`, `emailauthn.socialIdentities`, `emailauthn.groups`, and `emailauthn.projectConfig`. The key is sent as `Authorization: Bearer <key>`. An app ships a publishable key (`ea_pk_…`); a secret key (`ea_sk_…`) stays on a server; a user's access token in a key's place calls the self-service methods as that user. `httpClient` replaces connect-swift's `URLSessionHTTPClient`.

A call refused with `RATE_LIMITED` whose `google.rpc.RetryInfo` asks for at most `maxRetryDelay` seconds (default 2) is retried after that delay plus up to 100 ms of jitter, at most `maxRetries` times (default 2; `0` turns retries off). Cancelling the task ends the wait. An hourly limit asks for the time to the next clock hour, so it returns at once unless the hour is under 2 seconds away.

```swift
let patient = EmailAuthnClient(apiKey: "ea_pk_…", baseURL: baseURL, maxRetries: 4, maxRetryDelay: 5)
```

Every method is `async` and returns a `ResponseMessage` instead of throwing: read `message` and `error`, or call `result.get()`. Requests are built with `.with { … }`; a oneof member is set by assigning it. `import EmailAuthn` also re-exports `Connect` and `SwiftProtobuf`.

## Sign in

Every sign-in is a flow. Create one for the address; EmailAuthn emails a code and a link. Keep the flow's name and its flow token: every later call for the flow needs them.

```swift
let created = try await emailauthn.flows.createFlow(
    request: .with {
        $0.intent = .signIn
        $0.email = "ada@example.com"
    }
).result.get()
let flowName = created.flow.name
let flowToken = created.flowToken
```

Submit the code the user typed. When the flow is done, the result holds the user and the session's tokens.

```swift
let advanced = try await emailauthn.flows.advanceFlow(
    request: .with {
        $0.name = flowName
        $0.flowToken = flowToken
        $0.input = .with { $0.emailCode = code }
    }
).result.get()
if advanced.hasResult {
    let user = advanced.result.user
    let accessToken = advanced.result.accessToken
    let refreshToken = advanced.result.refreshToken
}
```

Until then, `advanced.flow.step` says what to ask for next: a code, a password, a passkey, a second factor, an enrollment. Passwords, passkeys, social sign-in, and authenticator apps are inputs to the same flow (`Emailauthn_V1_FlowInput`); the project's sign-in policy decides which it offers. `getFlow` reads the flow's state and step again:

```swift
let flow = try await emailauthn.flows.getFlow(
    request: .with {
        $0.name = flowName
        $0.flowToken = flowToken
    }
).result.get().flow
```

The email's link is one of the project's redirect URIs with a `token` query parameter. The app at that URI exchanges it, with the flow token it holds. A server with a secret key sends `$0.flow = flowName` instead: a secret key's flow token is ignored.

```swift
func completeSignIn(from url: URL, flowToken: String) async throws -> Emailauthn_V1_VerifyEmailLinkResponse {
    let linkToken = URLComponents(url: url, resolvingAgainstBaseURL: false)?
        .queryItems?.first { $0.name == "token" }?.value
    return try await emailauthn.flows.verifyEmailLink(
        request: .with {
            $0.linkToken = linkToken ?? ""
            $0.flowToken = flowToken
        }
    ).result.get()
}
```

`result` is set when the link completed this flow. A link opened on another device returns `approval` instead: the person there approves or denies. Once approved, the flow's `approvedElsewhere` is true: on the device that started the flow, ask the person to continue as the flow's `email`, then take the result, once, with `advanceFlow` and `$0.collect = .with { $0.confirmed = true }`; without the confirmation the call fails with `CONFIRMATION_REQUIRED`. A code and a link from one email share one challenge: using either spends both.

With a secret key, `$0.sendEmail = .with { $0.delivery = .returned }` sends nothing and returns `created.code` and `created.link` for you to deliver.

## Sessions

The access token is a short-lived JWT. The refresh token is single use: each refresh returns its replacement; store the new one and drop the old. Presenting a spent refresh token revokes the session.

```swift
let refreshed = try await emailauthn.sessions.refreshSession(
    request: .with {
        $0.refreshToken = refreshToken
    }
).result.get()

_ = try await emailauthn.sessions.revokeSession(
    request: .with {
        $0.refreshToken = refreshed.refreshToken
    }
).result.get()
```

A secret key may also revoke by `name` (`projects/…/users/…/sessions/…`) and call `revokeUserSessions`, `authenticateSession`, `getSession`, and `listSessions`.

## Publishable keys

A publishable key may call only the four `flows` methods, `sessions.refreshSession`, `sessions.revokeSession` by refresh token, and `projectConfig.getProjectConfig`. Every other method, `delivery = .returned`, and `skipSession` need a secret key and fail with `SECRET_KEY_REQUIRED`. A request that carries an `Origin` header must come from one of the project's allowed origins, or it fails with `ORIGIN_NOT_ALLOWED`; a native app sends no `Origin` and is not restricted by that list.

## Errors

Every error is a `ConnectError` with a `code`. `reasonOf(_:)` returns its reason, an `Emailauthn_V1_ErrorReason`. Branch on the reason, never on the message:

```swift
let response = await emailauthn.flows.advanceFlow(
    request: .with {
        $0.name = flowName
        $0.flowToken = flowToken
        $0.input = .with { $0.emailCode = code }
    })
if let error = response.error {
    switch reasonOf(error) {
    case .codeIncorrect:
        print("wrong code, try again")
    case .challengeExpired, .challengeFailed:
        print("ask for a new code")
    case .flowExpired, .flowFailed:
        print("start again")
    default:
        print(error.code, error.message ?? "")
    }
}
```

`reasonOf(_:)` returns `.unspecified` for `nil`, for an error that is not from EmailAuthn, and for a reason newer than this version of the SDK. The reason comes from the error's `google.rpc.ErrorInfo` detail, whose domain is `errorDomain`.

## Access tokens

A server verifies the access tokens its clients send; an app does not. `TokenVerifier` verifies one locally against the project's published keys. The issuer, `{base URL}/projects/{project}`, is the "Token issuer" on the project's API keys page. Make one verifier per project, once, and share it: it is an actor.

```swift
import EmailAuthn
import Foundation

struct SignedInUser {
    let claims: AccessTokenClaims
    let userName: String
    let sessionName: String
}

struct Authenticator {
    let verifier: TokenVerifier

    init(issuer: String = ProcessInfo.processInfo.environment["EMAILAUTHN_ISSUER"] ?? "") throws {
        self.verifier = try TokenVerifier(issuer: issuer)
    }

    func authenticate(_ accessToken: String) async throws -> SignedInUser {
        let claims = try await self.verifier.verify(accessToken)
        return SignedInUser(
            claims: claims,
            userName: userName(project: self.verifier.project, user: claims.subject),
            sessionName: sessionName(project: self.verifier.project, user: claims.subject, session: claims.sessionID)
        )
    }
}
```

`TokenVerifier(issuer:session:)` throws `TokenVerifierError.invalidIssuer(reason:)` for an issuer that is not an http or https URL ending in `/projects/{project}`, and does no network I/O; `project` is that last segment. `verify(_:)` accepts RS256, ES256, and EdDSA and nothing else, and checks the signature against the key the token's `kid` names, `typ` `at+jwt` (so an ID token is refused), `iss`, `exp` (and `nbf` when present), and that `aud` is the project ID or, for an OpenID Connect session, an array that contains it. Any failure throws `TokenVerifierError.invalidToken(reason:underlying:)`. It fetches `{issuer}/.well-known/jwks.json` with the `URLSession` you pass (default `.shared`) on first use, refreshes it every ten minutes, and refetches when a token names an unknown key, at most once every 30 seconds; concurrent verifications share one fetch, and a failed refresh keeps the keys it has. The signatures are checked with [swift-crypto](https://github.com/apple/swift-crypto).

`AccessTokenClaims` has `issuer`, `subject`, `audience` (always an array), `expiresAt`, `issuedAt`, `tokenID`, `sessionID`, `clientID`, `authTime`, `acr` (`aal1` or `aal2`), `amr`, `scope` (OpenID Connect sessions only), `email`, `emailVerified`, `groups` (group IDs), `externalID`, and `claims`, the user's custom claims as a `Google_Protobuf_Struct`, the type `Emailauthn_V1_User.customClaims` has.

Local verification does not see a revoked session until its access token expires. `emailauthn.sessions.authenticateSession` with a secret key asks the server and does.

## Names

`sub` and `sid` are bare IDs; the API takes `projects/{project}/users/{user}` and `projects/{project}/users/{user}/sessions/{session}`. `userName(project:user:)` and `sessionName(project:user:session:)` build them; `parseUserName(_:)` returns `(project, user)` and `parseSessionName(_:)` returns `(project, user, session)`, each `nil` for a name the server would refuse.

## Webhooks

Verify the signature over the raw request body before trusting it:

```swift
import EmailAuthn
import Foundation

func handleWebhook(signatureHeader: String?, body: Data) throws -> Int {
    do {
        let event = try verifyWebhook(
            secret: ProcessInfo.processInfo.environment["EMAILAUTHN_WEBHOOK_SECRET"] ?? "",
            signatureHeader: signatureHeader,
            body: body
        )
        if event.type == .userCreated {
            print(event.endUser, event.email)
        }
        return 204
    } catch is WebhookSignatureError {
        return 400
    }
}
```

`secret` is the endpoint's signing secret (`whsec_…`), `signatureHeader` the value of the `EmailAuthn-Signature` header (`webhookSignatureHeader`), and `body` the bytes as received. `verifyWebhook` checks the header (`t=…,v1=…`, HMAC-SHA256 of `{t}.{body}` with the secret) in constant time and refuses a timestamp further than `tolerance` from now (`defaultWebhookTolerance`, 300 seconds). Of several `v1` values, one match is enough. A failed check, a missing header included, throws `WebhookSignatureError`, whose `reason` says which; an empty secret throws `EmptyWebhookSecretError`; a body that is signed but is not an event throws swift-protobuf's decoding error.

`event.type` is an `Emailauthn_V1_EventType` such as `.sessionCreated`, and an event type newer than this SDK reads as `.unspecified`. `event.project`, `event.endUser`, and `event.email` say what the event concerns; `event.user` is the user as it was when the event was written, and `event.session` is set for session events. The `EmailAuthn-Event-Id` header (`webhookEventIDHeader`) is the same on every retry of one event: use it to deduplicate.

A Linux server cannot import this package yet (see Install), so neither `TokenVerifier` nor `verifyWebhook` runs there. There, check the signature with [swift-crypto](https://github.com/apple/swift-crypto) and decode the JSON body yourself.

## Development

This repository is generated. `clients/generate.sh swift` in the [EmailAuthn repository](https://github.com/MicahParks/emailauthn) writes `Sources/EmailAuthn/Gen/` from `proto/emailauthn/v1` (plus `google/rpc/error_details.proto` and `google/rpc/status.proto`) and copies every other file from `clients/swift/`. Edit there, not here.

The messages are generated by swift-protobuf 1.43.0 from the Edition 2024 files. The Connect clients are generated by connect-swift 1.2.3 from an Edition 2023 view of the same files, because that plugin rejects Edition 2024; the two are identical on the wire.

```sh
swift build
swift test
swift test --package-path ReadmeChecks
```

`swift test` runs the unit tests, the token verifier's against tokens the server signed and `verifyWebhook`'s against a webhook it signed. `ReadmeChecks` is a package of its own that depends on this one as an app would and compiles the access-token code above exactly as shown; its tests run that code against the same tokens, serving the key set on 127.0.0.1:18473. With `EMAILAUTHN_API_KEY` set to the secret key of a project kept for testing and `EMAILAUTHN_BASE_URL` to the instance's API base URL, `swift test` also runs a round trip against a real server; `EMAILAUTHN_ISSUER` adds the verifier to it, and `EMAILAUTHN_PUBLISHABLE_KEY` the publishable-key check. The link flow needs a redirect URI registered on the project.

## License

Apache-2.0, copyright Hypoxia, LLC. See [LICENSE](LICENSE).
