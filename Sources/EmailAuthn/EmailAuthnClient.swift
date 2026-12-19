@_exported import Connect
import Foundation
@_exported import SwiftProtobuf

public final class EmailAuthnClient: Sendable {
    public static let defaultMaxRetries = 2
    public static let defaultMaxRetryDelay: TimeInterval = 2

    public let flows: Emailauthn_V1_FlowServiceClient
    public let users: Emailauthn_V1_UserServiceClient
    public let userEmails: Emailauthn_V1_UserEmailServiceClient
    public let sessions: Emailauthn_V1_SessionServiceClient
    public let passwords: Emailauthn_V1_PasswordServiceClient
    public let totp: Emailauthn_V1_TotpServiceClient
    public let passkeys: Emailauthn_V1_PasskeyServiceClient
    public let socialIdentities: Emailauthn_V1_SocialIdentityServiceClient
    public let groups: Emailauthn_V1_GroupServiceClient
    public let projectConfig: Emailauthn_V1_ProjectConfigServiceClient

    public init(
        apiKey: String,
        baseURL: URL,
        httpClient: HTTPClientInterface = URLSessionHTTPClient(),
        maxRetries: Int = EmailAuthnClient.defaultMaxRetries,
        maxRetryDelay: TimeInterval = EmailAuthnClient.defaultMaxRetryDelay
    ) {
        var host = baseURL.absoluteString
        while host.hasSuffix("/") {
            host.removeLast()
        }
        let protocolClient = ProtocolClient(
            httpClient: httpClient,
            config: ProtocolClientConfig(
                host: host,
                networkProtocol: .connect,
                codec: ProtoCodec(),
                interceptors: [InterceptorFactory { _ in AuthorizationInterceptor(apiKey: apiKey) }]
            )
        )
        let client: ProtocolClientInterface =
            maxRetries > 0
            ? RateLimitRetry(client: protocolClient, maxRetries: maxRetries, maxRetryDelay: maxRetryDelay)
            : protocolClient
        self.flows = Emailauthn_V1_FlowServiceClient(client: client)
        self.users = Emailauthn_V1_UserServiceClient(client: client)
        self.userEmails = Emailauthn_V1_UserEmailServiceClient(client: client)
        self.sessions = Emailauthn_V1_SessionServiceClient(client: client)
        self.passwords = Emailauthn_V1_PasswordServiceClient(client: client)
        self.totp = Emailauthn_V1_TotpServiceClient(client: client)
        self.passkeys = Emailauthn_V1_PasskeyServiceClient(client: client)
        self.socialIdentities = Emailauthn_V1_SocialIdentityServiceClient(client: client)
        self.groups = Emailauthn_V1_GroupServiceClient(client: client)
        self.projectConfig = Emailauthn_V1_ProjectConfigServiceClient(client: client)
    }
}

final class AuthorizationInterceptor: UnaryInterceptor {
    private let authorization: String

    init(apiKey: String) {
        self.authorization = "Bearer \(apiKey)"
    }

    @Sendable
    func handleUnaryRequest<Message: ProtobufMessage>(
        _ request: HTTPRequest<Message>,
        proceed: @escaping @Sendable (Result<HTTPRequest<Message>, ConnectError>) -> Void
    ) {
        var headers = request.headers
        headers["authorization"] = [self.authorization]
        proceed(
            .success(
                HTTPRequest(
                    url: request.url,
                    headers: headers,
                    message: request.message,
                    method: request.method,
                    trailers: request.trailers,
                    idempotencyLevel: request.idempotencyLevel
                )))
    }
}
