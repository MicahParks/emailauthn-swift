import EmailAuthn
import Foundation
import Testing

final class StubHTTPClient: HTTPClientInterface, @unchecked Sendable {
    private let lock = NSLock()
    private var recorded: [HTTPRequest<Data?>] = []
    private let response: HTTPResponse

    init(response: HTTPResponse) {
        self.response = response
    }

    var requests: [HTTPRequest<Data?>] {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self.recorded
    }

    func unary(
        request: HTTPRequest<Data?>,
        onMetrics: @escaping @Sendable (HTTPMetrics) -> Void,
        onResponse: @escaping @Sendable (HTTPResponse) -> Void
    ) -> Cancelable {
        self.lock.lock()
        self.recorded.append(request)
        self.lock.unlock()
        onResponse(self.response)
        return Cancelable {}
    }

    func stream(
        request: HTTPRequest<Data?>,
        responseCallbacks: ResponseCallbacks
    ) -> RequestCallbacks<Data> {
        return RequestCallbacks(cancel: {}, sendData: { _ in }, sendClose: {})
    }
}

func okResponse() -> HTTPResponse {
    return HTTPResponse(
        code: .ok,
        headers: ["content-type": ["application/proto"]],
        message: Data(),
        trailers: [:],
        error: nil,
        tracingInfo: .init(httpStatus: 200)
    )
}

@Test func sendsTheKeyToTheBaseURL() async throws {
    let http = StubHTTPClient(response: okResponse())
    let client = EmailAuthnClient(
        apiKey: "ea_sk_example",
        baseURL: URL(string: "https://auth.example.com/api")!,
        httpClient: http
    )

    let response = await client.flows.createFlow(
        request: .with {
            $0.intent = .signIn
            $0.email = "ada@example.com"
        })

    #expect(response.error == nil)
    #expect(response.message != nil)
    let request = try #require(http.requests.first)
    #expect(request.url.absoluteString == "https://auth.example.com/api/emailauthn.v1.FlowService/CreateFlow")
    #expect(request.headers["authorization"] == ["Bearer ea_sk_example"])
    #expect(request.headers["content-type"] == ["application/proto"])
    #expect(request.headers["connect-protocol-version"] == ["1"])
}

@Test func ignoresATrailingSlash() async throws {
    let http = StubHTTPClient(response: okResponse())
    let client = EmailAuthnClient(
        apiKey: "ea_sk_example",
        baseURL: URL(string: "http://localhost:8080/api/")!,
        httpClient: http
    )

    _ = await client.users.getUser(request: .with { $0.name = "projects/1/users/1" })

    #expect(http.requests.map(\.url.absoluteString) == ["http://localhost:8080/api/emailauthn.v1.UserService/GetUser"])
}

@Test func exposesEveryService() async throws {
    let http = StubHTTPClient(response: okResponse())
    let client = EmailAuthnClient(
        apiKey: "ea_sk_example", baseURL: URL(string: "https://auth.example.com/api")!, httpClient: http)

    _ = await client.flows.getFlow(request: .init())
    _ = await client.users.getUser(request: .init())
    _ = await client.userEmails.listUserEmails(request: .init())
    _ = await client.sessions.getSession(request: .init())
    _ = await client.passwords.changePassword(request: .init())
    _ = await client.totp.beginTotpEnrollment(request: .init())
    _ = await client.passkeys.listPasskeys(request: .init())
    _ = await client.socialIdentities.listSocialIdentities(request: .init())
    _ = await client.groups.listGroups(request: .init())
    _ = await client.projectConfig.getProjectConfig(request: .init())

    #expect(
        http.requests.map { $0.url.path.split(separator: "/").suffix(2).joined(separator: "/") } == [
            "emailauthn.v1.FlowService/GetFlow",
            "emailauthn.v1.UserService/GetUser",
            "emailauthn.v1.UserEmailService/ListUserEmails",
            "emailauthn.v1.SessionService/GetSession",
            "emailauthn.v1.PasswordService/ChangePassword",
            "emailauthn.v1.TotpService/BeginTotpEnrollment",
            "emailauthn.v1.PasskeyService/ListPasskeys",
            "emailauthn.v1.SocialIdentityService/ListSocialIdentities",
            "emailauthn.v1.GroupService/ListGroups",
            "emailauthn.v1.ProjectConfigService/GetProjectConfig",
        ])
}
