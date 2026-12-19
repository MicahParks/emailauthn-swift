import EmailAuthn
import Foundation
import Testing

final class SequenceHTTPClient: HTTPClientInterface, @unchecked Sendable {
    private let lock = NSLock()
    private var responses: [HTTPResponse]
    private var count = 0

    init(_ responses: [HTTPResponse]) {
        self.responses = responses
    }

    var calls: Int {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self.count
    }

    func unary(
        request: HTTPRequest<Data?>,
        onMetrics: @escaping @Sendable (HTTPMetrics) -> Void,
        onResponse: @escaping @Sendable (HTTPResponse) -> Void
    ) -> Cancelable {
        self.lock.lock()
        self.count += 1
        let response = self.responses.count > 1 ? self.responses.removeFirst() : self.responses[0]
        self.lock.unlock()
        onResponse(response)
        return Cancelable {}
    }

    func stream(
        request: HTTPRequest<Data?>,
        responseCallbacks: ResponseCallbacks
    ) -> RequestCallbacks<Data> {
        return RequestCallbacks(cancel: {}, sendData: { _ in }, sendClose: {})
    }
}

private func detail(_ message: some SwiftProtobuf.Message) throws -> String {
    let value = try message.serializedData().base64EncodedString()
    return #"{"type":"\#(type(of: message).protoMessageName)","value":"\#(value)"}"#
}

private func limited(reason: String = "RATE_LIMITED", delay: TimeInterval? = 0.01) throws -> HTTPResponse {
    var details = [
        try detail(
            Google_Rpc_ErrorInfo.with {
                $0.reason = reason
                $0.domain = "emailauthn.com"
            })
    ]
    if let delay {
        details.append(
            try detail(
                Google_Rpc_RetryInfo.with {
                    $0.retryDelay = .with {
                        $0.seconds = Int64(delay)
                        $0.nanos = Int32((delay - Double(Int64(delay))) * 1_000_000_000)
                    }
                }))
    }
    let body = #"{"code":"resource_exhausted","message":"slow down","details":[\#(details.joined(separator: ","))]}"#
    return HTTPResponse(
        code: .resourceExhausted,
        headers: ["content-type": ["application/json"]],
        message: Data(body.utf8),
        trailers: [:],
        error: nil,
        tracingInfo: .init(httpStatus: 429)
    )
}

struct RetryCase: Sendable, CustomTestStringConvertible {
    let name: String
    let failures: Int
    var reason = "RATE_LIMITED"
    var delay: TimeInterval? = 0.01
    var maxRetries = EmailAuthnClient.defaultMaxRetries
    var maxRetryDelay = EmailAuthnClient.defaultMaxRetryDelay
    let calls: Int
    let succeeds: Bool

    var testDescription: String { self.name }
}

private let retryCases = [
    RetryCase(name: "retried after the delay", failures: 2, calls: 3, succeeds: true),
    RetryCase(name: "gives up after two retries", failures: 3, calls: 3, succeeds: false),
    RetryCase(name: "a delay above the cap", failures: 1, delay: 3600, calls: 1, succeeds: false),
    RetryCase(name: "no RetryInfo", failures: 1, delay: nil, calls: 1, succeeds: false),
    RetryCase(name: "another reason", failures: 1, reason: "PLAN_LIMIT_REACHED", calls: 1, succeeds: false),
    RetryCase(name: "turned off", failures: 1, maxRetries: 0, calls: 1, succeeds: false),
    RetryCase(name: "one retry", failures: 2, maxRetries: 1, calls: 2, succeeds: false),
    RetryCase(name: "a lowered cap", failures: 1, maxRetryDelay: 0.005, calls: 1, succeeds: false),
    RetryCase(name: "a delay equal to the cap", failures: 1, maxRetryDelay: 0.01, calls: 2, succeeds: true),
]

@Test(arguments: retryCases)
func retriesOnlyWhatTheServerAsks(_ testCase: RetryCase) async throws {
    let failure = try limited(reason: testCase.reason, delay: testCase.delay)
    let http = SequenceHTTPClient(Array(repeating: failure, count: testCase.failures) + [okResponse()])
    let client = EmailAuthnClient(
        apiKey: "ea_sk_example",
        baseURL: URL(string: "https://auth.example.com/api")!,
        httpClient: http,
        maxRetries: testCase.maxRetries,
        maxRetryDelay: testCase.maxRetryDelay
    )

    let response = await client.flows.createFlow(request: .with { $0.intent = .signIn })

    #expect(http.calls == testCase.calls)
    if testCase.succeeds {
        #expect(response.error == nil)
    } else {
        #expect(response.error?.code == .resourceExhausted)
    }
}

@Test func stopsWaitingWhenCancelled() async throws {
    let http = SequenceHTTPClient([try limited(delay: 1.5), okResponse()])
    let client = EmailAuthnClient(
        apiKey: "ea_sk_example", baseURL: URL(string: "https://auth.example.com/api")!, httpClient: http)
    let started = Date()

    let task = Task { await client.flows.createFlow(request: .with { $0.intent = .signIn }) }
    try await Task.sleep(nanoseconds: 50_000_000)
    task.cancel()
    let response = await task.value

    #expect(response.error?.code == .resourceExhausted)
    #expect(http.calls == 1)
    #expect(Date().timeIntervalSince(started) < 1)
}
