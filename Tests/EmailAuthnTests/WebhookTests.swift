import Crypto
import Foundation
import Testing

@testable import EmailAuthn

private func sign(secret: String, seconds: Int, body: Data) -> String {
    let mac = HMAC<SHA256>.authenticationCode(
        for: Data("\(seconds).".utf8) + body,
        using: SymmetricKey(data: Data(secret.utf8))
    )
    return "t=\(seconds),v1=\(mac.map { String(format: "%02x", $0) }.joined())"
}

private struct Delivery {
    let vectors: Vectors
    let secret: String
    let header: String
    let body: Data
    let seconds: Int
    let signature: String

    init() throws {
        self.vectors = try Vectors()
        self.secret = self.vectors.string("webhook", "secret")
        self.header = self.vectors.string("webhook", "header")
        self.body = Data(self.vectors.string("webhook", "body").utf8)
        self.seconds = self.vectors.integer("webhook", "timestamp")
        self.signature = String(self.header.split(separator: ",")[1])
    }

    func at(_ offset: TimeInterval) -> Date {
        return Date(timeIntervalSince1970: TimeInterval(self.seconds) + offset)
    }
}

@Test func acceptsWhatTheBackendSigned() throws {
    let delivery = try Delivery()
    let header = delivery.header
    let project = delivery.vectors.string("project")
    let user = delivery.vectors.string("user")
    let session = delivery.vectors.string("session")
    let other = delivery.vectors.string("webhook", "headerFromOtherSecret")
    let accepted: [String: (header: String, offset: TimeInterval, tolerance: TimeInterval)] = [
        "the vector": (header, 0, 300),
        "fields in another order": ("\(delivery.signature), t=\(delivery.seconds)", 0, 300),
        "unknown fields in the header": ("\(header),v2=later", 0, 300),
        "a match before another v1": ("\(header),\(other.split(separator: ",")[1])", 0, 300),
        "a match after another v1": ("\(other),\(delivery.signature)", 0, 300),
        "late within the default": (header, 300, 300),
        "early within the default": (header, -300, 300),
        "late within a wider tolerance": (header, 1800, 3600),
    ]
    for (name, test) in accepted {
        let event = try verifyWebhook(
            secret: delivery.secret, signatureHeader: test.header, body: delivery.body, tolerance: test.tolerance,
            now: delivery.at(test.offset))
        #expect(event.name == "events/0195c2de-7c4a-7000-8000-00000000d001", "\(name)")
        #expect(event.type == .sessionCreated, "\(name)")
        #expect(event.project == "projects/\(project)", "\(name)")
        #expect(event.email == "ada@example.com", "\(name)")
        #expect(event.endUser == userName(project: project, user: user), "\(name)")
        #expect(event.user.name == userName(project: project, user: user), "\(name)")
        #expect(event.user.externalID == "customer-42", "\(name)")
        #expect(event.session.name == sessionName(project: project, user: user, session: session), "\(name)")
    }
}

@Test func rejectsEverythingElse() throws {
    let delivery = try Delivery()
    let (secret, header, body) = (delivery.secret, delivery.header, delivery.body)
    let (seconds, signature) = (delivery.seconds, delivery.signature)
    let other = delivery.vectors.string("webhook", "headerFromOtherSecret")
    let hex = signature.dropFirst(3)
    let rejected:
        [String: (secret: String, header: String?, body: Data, offset: TimeInterval, tolerance: TimeInterval)] = [
            "late beyond the default": (secret, header, body, 301, 300),
            "early beyond the default": (secret, header, body, -301, 300),
            "late beyond a tighter tolerance": (secret, header, body, 120, 60),
            "another secret": ("whsec_other", header, body, 0, 300),
            "signed by another secret": (secret, other, body, 0, 300),
            "two v1, neither matching": (secret, "\(other),v1=\(hex.prefix(32))", body, 0, 300),
            "a tolerance that is not a number": (secret, header, body, 86_400, .nan),
            "a changed body": (secret, header, body + Data(" ".utf8), 0, 300),
            "a changed timestamp": (secret, "t=\(seconds + 1),\(signature)", body, 0, 300),
            "a padded timestamp": (secret, "t=0\(seconds),\(signature)", body, 0, 300),
            "the largest timestamp": (secret, "t=\(UInt64.max),\(signature)", body, 0, 300),
            "an uppercase signature": (secret, "t=\(seconds),v1=\(hex.uppercased())", body, 0, 300),
            "a truncated signature": (secret, "t=\(seconds),v1=\(hex.prefix(32))", body, 0, 300),
            "an odd signature": (secret, String(header.dropLast(1)), body, 0, 300),
            "not hex": (secret, "t=\(seconds),v1=zz", body, 0, 300),
            "no signature": (secret, "t=\(seconds)", body, 0, 300),
            "no timestamp": (secret, signature, body, 0, 300),
            "an empty header": (secret, "", body, 0, 300),
            "no header": (secret, nil, body, 0, 300),
        ]
    for (name, test) in rejected {
        #expect(throws: WebhookSignatureError.self, "\(name)") {
            try verifyWebhook(
                secret: test.secret, signatureHeader: test.header, body: test.body, tolerance: test.tolerance,
                now: delivery.at(test.offset))
        }
    }
}

@Test func refusesAnEmptySecret() throws {
    let body = Data("{}".utf8)
    let header = sign(secret: "", seconds: Int(Date().timeIntervalSince1970), body: body)
    #expect(throws: EmptyWebhookSecretError.self) {
        try verifyWebhook(secret: "", signatureHeader: header, body: body)
    }
}

@Test func signsLikeTheBackend() throws {
    let delivery = try Delivery()
    #expect(sign(secret: delivery.secret, seconds: delivery.seconds, body: delivery.body) == delivery.header)
}

@Test func readsAnEventFromANewerServer() throws {
    let body = Data(#"{"name":"events/1","type":"EVENT_TYPE_FROM_THE_FUTURE","futureField":{"a":1}}"#.utf8)
    let event = try verifyWebhook(
        secret: "whsec_test",
        signatureHeader: sign(secret: "whsec_test", seconds: Int(Date().timeIntervalSince1970), body: body),
        body: body
    )
    #expect(event.name == "events/1")
    #expect(event.type == .unspecified)
}

@Test func tellsASignedBodyThatIsNotAnEventFromABadSignature() throws {
    let body = Data("not json".utf8)
    let header = sign(secret: "whsec_test", seconds: Int(Date().timeIntervalSince1970), body: body)
    let error = #expect(throws: (any Error).self) {
        try verifyWebhook(secret: "whsec_test", signatureHeader: header, body: body)
    }
    #expect(!(error is WebhookSignatureError))
}

@Test func usesTheClock() throws {
    let body = Data("{}".utf8)
    let header = sign(secret: "whsec_test", seconds: Int(Date().timeIntervalSince1970) - 3600, body: body)
    #expect(throws: WebhookSignatureError.self) {
        try verifyWebhook(secret: "whsec_test", signatureHeader: header, body: body)
    }
}
