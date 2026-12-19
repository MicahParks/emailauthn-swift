import EmailAuthn
import Foundation
import Testing

private func refused(_ details: [(reason: String, domain: String)]) throws -> HTTPResponse {
    let encoded = try details.map { detail in
        let info = Google_Rpc_ErrorInfo.with {
            $0.reason = detail.reason
            $0.domain = detail.domain
        }
        return #"{"type":"google.rpc.ErrorInfo","value":"\#(try info.serializedData().base64EncodedString())"}"#
    }
    let body = #"{"code":"invalid_argument","message":"refused","details":[\#(encoded.joined(separator: ","))]}"#
    return HTTPResponse(
        code: .invalidArgument,
        headers: ["content-type": ["application/json"]],
        message: Data(body.utf8),
        trailers: [:],
        error: nil,
        tracingInfo: .init(httpStatus: 400)
    )
}

@Test func readsTheReasonOfAFailedCall() async throws {
    let cases: [String: (details: [(reason: String, domain: String)], want: Emailauthn_V1_ErrorReason)] = [
        "a known reason": ([("CODE_INCORRECT", errorDomain)], .codeIncorrect),
        "a reason with an initialism": ([("PASSKEY_RP_ID_IN_USE", errorDomain)], .passkeyRpIDInUse),
        "after another domain's detail": ([("OTHER", "example.com"), ("FLOW_EXPIRED", errorDomain)], .flowExpired),
        "a reason from a newer server": ([("FROM_THE_FUTURE", errorDomain)], .unspecified),
        "a reason that is not a name": ([(#"" , "#, errorDomain)], .unspecified),
        "another domain": ([("CODE_INCORRECT", "example.com")], .unspecified),
        "no details": ([], .unspecified),
    ]
    for (name, test) in cases {
        let client = EmailAuthnClient(
            apiKey: "ea_sk_example",
            baseURL: URL(string: "https://auth.example.com/api")!,
            httpClient: StubHTTPClient(response: try refused(test.details))
        )
        let error = try #require(await client.flows.getFlow(request: .init()).error)
        #expect(error.code == .invalidArgument, "\(name)")
        #expect(reasonOf(error) == test.want, "\(name)")
    }
}

@Test func hasNoReasonForAnythingElse() {
    #expect(reasonOf(CancellationError()) == .unspecified)
    #expect(reasonOf(nil) == .unspecified)
}
