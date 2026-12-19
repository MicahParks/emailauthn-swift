import EmailAuthn
import Foundation
import Testing

private let environment = ProcessInfo.processInfo.environment

private func makeClient(apiKey: String) throws -> EmailAuthnClient {
    let base = try #require(environment["EMAILAUTHN_BASE_URL"])
    return EmailAuthnClient(apiKey: apiKey, baseURL: try #require(URL(string: base)))
}

private func uniqueEmail() -> String {
    return "sdk-swift-\(UUID().uuidString.lowercased().prefix(13))@example.com"
}

@Suite(.enabled(if: environment["EMAILAUTHN_API_KEY"] != nil && environment["EMAILAUTHN_BASE_URL"] != nil))
struct RoundTripTests {
    let client: EmailAuthnClient

    init() throws {
        self.client = try makeClient(apiKey: try #require(environment["EMAILAUTHN_API_KEY"]))
    }

    private func startSignIn(_ email: String) async throws -> Emailauthn_V1_CreateFlowResponse {
        let created = try await self.client.flows.createFlow(
            request: .with {
                $0.intent = .signIn
                $0.email = email
                $0.sendEmail = .with { $0.delivery = .returned }
            }
        ).result.get()
        #expect(created.flow.email == email)
        #expect(created.flow.state == .active)
        #expect(created.flow.step == .firstFactor)
        #expect(!created.flowToken.isEmpty)
        #expect(!created.code.isEmpty)
        return created
    }

    @Test func codeFlow() async throws {
        let email = uniqueEmail()
        let created = try await self.startSignIn(email)

        let wrong = await self.client.flows.advanceFlow(
            request: .with {
                $0.name = created.flow.name
                $0.flowToken = created.flowToken
                $0.input = .with { $0.emailCode = created.code == "000000" ? "111111" : "000000" }
            })
        #expect(wrong.message == nil)
        #expect(reasonOf(wrong.error) == .codeIncorrect)

        let advanced = try await self.client.flows.advanceFlow(
            request: .with {
                $0.name = created.flow.name
                $0.flowToken = created.flowToken
                $0.input = .with { $0.emailCode = created.code }
            }
        ).result.get()
        #expect(advanced.flow.state == .completed)
        let signedIn = try #require(
            advanced.hasResult ? advanced.result : nil, "the test project must sign in by email alone")
        #expect(signedIn.user.email == email)
        #expect(signedIn.userCreated)
        let session = try #require(parseSessionName(signedIn.session.name))
        #expect(userName(project: session.project, user: session.user) == signedIn.user.name)
        #expect(signedIn.accessTokenExpireTime.date > Date())
        #expect(signedIn.refreshToken.hasPrefix("ea_rt_"))

        if let issuer = environment["EMAILAUTHN_ISSUER"] {
            let verifier = try TokenVerifier(issuer: issuer)
            let claims = try await verifier.verify(signedIn.accessToken)
            #expect(claims.email == email)
            #expect(userName(project: verifier.project, user: claims.subject) == signedIn.user.name)
            #expect(
                sessionName(project: verifier.project, user: claims.subject, session: claims.sessionID)
                    == signedIn.session.name)
        }

        let refreshed = try await self.client.sessions.refreshSession(
            request: .with {
                $0.refreshToken = signedIn.refreshToken
            }
        ).result.get()
        #expect(refreshed.session.name == signedIn.session.name)
        #expect(refreshed.refreshToken != signedIn.refreshToken)

        let authenticated = try await self.client.sessions.authenticateSession(
            request: .with {
                $0.accessToken = refreshed.accessToken
            }
        ).result.get()
        #expect(authenticated.user.name == signedIn.user.name)

        let revoked = try await self.client.sessions.revokeSession(
            request: .with {
                $0.refreshToken = refreshed.refreshToken
            }
        ).result.get()
        #expect(revoked.session.hasRevokeTime)

        let afterRevoke = await self.client.sessions.refreshSession(
            request: .with {
                $0.refreshToken = refreshed.refreshToken
            })
        #expect(reasonOf(afterRevoke.error) == .sessionRevoked)
    }

    @Test func linkFlow() async throws {
        let email = uniqueEmail()
        let created = try await self.startSignIn(email)
        try #require(!created.link.isEmpty, "register a redirect URI on the project to test the link flow")

        let link = try #require(URL(string: created.link))
        let token = try #require(
            URLComponents(url: link, resolvingAgainstBaseURL: false)?.queryItems?.first { $0.name == "token" }?.value
        )
        let verified = try await self.client.flows.verifyEmailLink(
            request: .with {
                $0.linkToken = token
                $0.flow = created.flow.name
            }
        ).result.get()
        #expect(verified.result.user.email == email)
        #expect(verified.result.session.hasExpireTime)

        let reused = await self.client.flows.verifyEmailLink(
            request: .with {
                $0.linkToken = token
                $0.flow = created.flow.name
            })
        #expect(reasonOf(reused.error) == .flowCompleted)
    }

    @Test(.enabled(if: environment["EMAILAUTHN_PUBLISHABLE_KEY"] != nil))
    func publishableKeyNeedsASecretKeyElsewhere() async throws {
        let publishable = try makeClient(apiKey: try #require(environment["EMAILAUTHN_PUBLISHABLE_KEY"]))
        let response = await publishable.users.listUsers(request: .init())
        #expect(response.error?.code == .permissionDenied)
        #expect(reasonOf(response.error) == .secretKeyRequired)
    }
}
