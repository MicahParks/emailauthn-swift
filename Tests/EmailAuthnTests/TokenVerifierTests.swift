import Foundation
import Testing

@testable import EmailAuthn

final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var current = Date()
    private var elapsed: TimeInterval = 0

    var now: Date {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self.current
    }

    var uptime: TimeInterval {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self.elapsed
    }

    func advance(_ seconds: TimeInterval) {
        self.lock.lock()
        defer { self.lock.unlock() }
        self.current += seconds
        self.elapsed += seconds
    }

    func set(by seconds: TimeInterval) {
        self.lock.lock()
        defer { self.lock.unlock() }
        self.current += seconds
    }
}

private struct Fixture {
    let vectors: Vectors
    let server: KeySetServer
    let clock: TestClock
    let verifier: TokenVerifier

    init(issuerSuffix: String = "", keySet: String? = nil) throws {
        let vectors = try Vectors()
        let issuer = vectors.string("local", "issuer")
        let path = try #require(URL(string: issuer)).path + "/.well-known/jwks.json"
        let server = try KeySetServer(path: path, keySet: try keySet ?? vectors.json("jwks"))
        let clock = TestClock()
        self.vectors = vectors
        self.server = server
        self.clock = clock
        self.verifier = try TokenVerifier(
            issuer: issuer + issuerSuffix,
            session: .shared,
            keySetURL: URL(string: "http://127.0.0.1:\(server.port)\(path)"),
            now: { clock.now },
            uptime: { clock.uptime }
        )
    }

    func token(_ name: String) -> String {
        self.vectors.string("local", "tokens", name)
    }

    func refusal(_ token: String) async -> String? {
        do {
            _ = try await self.verifier.verify(token)
            return nil
        } catch TokenVerifierError.invalidToken(let reason, _) {
            return reason
        } catch {
            return "not an invalid-token error: \(error)"
        }
    }
}

private func payload(_ token: String) throws -> [String: Any] {
    var segment = String(token.split(separator: ".")[1])
        .replacingOccurrences(of: "-", with: "+")
        .replacingOccurrences(of: "_", with: "/")
    segment += String(repeating: "=", count: (4 - segment.count % 4) % 4)
    let data = try #require(Data(base64Encoded: segment))
    return try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
}

private func expected(
    _ fixture: Fixture,
    _ name: String,
    audience: [String]? = nil,
    clientID: String? = nil,
    acr: String = "aal1",
    amr: [String] = ["email"],
    scope: String? = nil,
    emailVerified: Bool = true,
    groups: [String] = [],
    externalID: String? = nil,
    claims: Google_Protobuf_Struct = Google_Protobuf_Struct()
) throws -> AccessTokenClaims {
    let vectors = fixture.vectors
    let times = try payload(fixture.token(name))
    let issued = Date(timeIntervalSince1970: try #require(times["iat"] as? NSNumber).doubleValue)
    return AccessTokenClaims(
        issuer: vectors.string("local", "issuer"),
        subject: vectors.string("user"),
        audience: audience ?? [vectors.string("project")],
        expiresAt: Date(timeIntervalSince1970: try #require(times["exp"] as? NSNumber).doubleValue),
        issuedAt: issued,
        tokenID: "0195c2de-7c4a-7000-8000-00000000d101",
        sessionID: vectors.string("session"),
        clientID: clientID ?? vectors.string("project"),
        authTime: issued,
        acr: acr,
        amr: amr,
        scope: scope,
        email: "ada@example.com",
        emailVerified: emailVerified,
        groups: groups,
        externalID: externalID,
        claims: claims
    )
}

@Test func acceptsEveryKindOfAccessToken() async throws {
    let fixture = try Fixture()
    let vectors = fixture.vectors
    let cases: [String: AccessTokenClaims] = [
        "rs256": try expected(fixture, "rs256"),
        "es256": try expected(fixture, "es256"),
        "eddsa": try expected(fixture, "eddsa"),
        "applicationAtJwt": try expected(fixture, "applicationAtJwt"),
        "customClaims": try expected(
            fixture,
            "customClaims",
            acr: "aal2",
            amr: ["pwd", "otp", "mfa"],
            emailVerified: false,
            groups: vectors.strings("groups"),
            externalID: "customer-42",
            claims: try Google_Protobuf_Struct(jsonString: #"{"role":"admin","plan":{"seats":5}}"#)
        ),
        "arrayAudience": try expected(
            fixture,
            "arrayAudience",
            audience: [vectors.string("project"), vectors.string("client")],
            clientID: vectors.string("client"),
            scope: "openid email"
        ),
    ]
    for (name, want) in cases {
        let got = try await fixture.verifier.verify(fixture.token(name))
        #expect(got == want, "\(name)")
    }
    #expect(fixture.verifier.project == vectors.string("project"))
}

@Test func refusesEverythingElse() async throws {
    let fixture = try Fixture()
    let refused: [String: (token: String, reason: String)] = [
        "expired": (fixture.token("expired"), "expired"),
        "noExpiry": (fixture.token("noExpiry"), "exp is missing"),
        "wrongIssuer": (fixture.token("wrongIssuer"), "iss"),
        "wrongAudience": (fixture.token("wrongAudience"), "aud"),
        "wrongArrayAudience": (fixture.token("wrongArrayAudience"), "aud"),
        "forgedSignature": (fixture.token("forgedSignature"), "signature"),
        "hs256": (fixture.token("hs256"), "alg"),
        "unknownKey": (fixture.token("unknownKey"), "no key"),
        "rotatedKey": (fixture.token("rotatedKey"), "no key"),
        "wrongType": (fixture.token("wrongType"), "typ"),
        "noType": (fixture.token("noType"), "typ"),
        "noKeyId": (fixture.token("noKeyId"), "kid"),
        "idToken": (fixture.token("idToken"), "typ"),
        "not a JWT": ("not-a-jwt", "not a JWT"),
        "not JSON": ("bm90.bm90.bm90", "JSON"),
        "four segments": (fixture.token("rs256") + ".e30", "not a JWT"),
        "empty": ("", "not a JWT"),
    ]
    for (name, test) in refused {
        let reason = await fixture.refusal(test.token)
        #expect(reason?.contains(test.reason) == true, "\(name): \(reason ?? "accepted")")
    }
    #expect(fixture.server.requests == 1)
}

@Test func acceptsAnIssuerWithATrailingSlash() async throws {
    let fixture = try Fixture(issuerSuffix: "/")
    _ = try await fixture.verifier.verify(fixture.token("rs256"))
    #expect(fixture.verifier.project == fixture.vectors.string("project"))
}

@Test func fetchesTheKeySetOnceForManyVerifications() async throws {
    let fixture = try Fixture()
    #expect(fixture.server.requests == 0)
    let verifier = fixture.verifier
    try await withThrowingTaskGroup(of: AccessTokenClaims.self) { group in
        for name in Array(repeating: ["rs256", "es256", "eddsa"], count: 20).joined() {
            let token = fixture.token(name)
            group.addTask { try await verifier.verify(token) }
        }
        for try await claims in group {
            #expect(claims.subject == fixture.vectors.string("user"))
        }
    }
    #expect(fixture.server.requests == 1)
}

@Test func refetchesForAnUnknownKeyAtMostEveryThirtySeconds() async throws {
    let fixture = try Fixture()
    _ = try await fixture.verifier.verify(fixture.token("rs256"))
    fixture.server.serve(body: try fixture.vectors.json("rotatedJwks"))

    #expect(await fixture.refusal(fixture.token("rotatedKey"))?.contains("no key") == true)
    #expect(fixture.server.requests == 1)

    fixture.clock.advance(31)
    _ = try await fixture.verifier.verify(fixture.token("rotatedKey"))
    #expect(fixture.server.requests == 2)

    #expect(await fixture.refusal(fixture.token("unknownKey"))?.contains("no key") == true)
    #expect(fixture.server.requests == 2)

    fixture.clock.advance(31)
    #expect(await fixture.refusal(fixture.token("unknownKey"))?.contains("no key") == true)
    #expect(fixture.server.requests == 3)
}

@Test func waitsForTheFetchUnderWay() async throws {
    let fixture = try Fixture()
    _ = try await fixture.verifier.verify(fixture.token("rs256"))
    fixture.clock.advance(31)
    fixture.server.serve(body: try fixture.vectors.json("rotatedJwks"), after: 0.5)
    let (verifier, server) = (fixture.verifier, fixture.server)
    let (rotated, known) = (fixture.token("rotatedKey"), fixture.token("rs256"))

    let first = Task { try await verifier.verify(rotated) }
    while server.requests < 2 {
        try await Task.sleep(nanoseconds: 5_000_000)
    }
    _ = try await verifier.verify(known)
    _ = try await verifier.verify(rotated)
    _ = try await first.value
    #expect(server.requests == 2)
}

@Test func agesTheKeySetByElapsedTime() async throws {
    let fixture = try Fixture()
    _ = try await fixture.verifier.verify(fixture.token("rs256"))
    fixture.clock.set(by: 86_400)
    _ = try await fixture.verifier.verify(fixture.token("rs256"))
    #expect(fixture.server.requests == 1)
    fixture.clock.set(by: -172_800)
    fixture.clock.advance(600)
    _ = try await fixture.verifier.verify(fixture.token("rs256"))
    #expect(fixture.server.requests == 2)
}

@Test func refreshesAKeySetOlderThanTenMinutes() async throws {
    let fixture = try Fixture()
    _ = try await fixture.verifier.verify(fixture.token("rs256"))
    fixture.clock.advance(599)
    _ = try await fixture.verifier.verify(fixture.token("rs256"))
    #expect(fixture.server.requests == 1)
    fixture.clock.advance(2)
    _ = try await fixture.verifier.verify(fixture.token("rs256"))
    #expect(fixture.server.requests == 2)
}

@Test func keepsTheCachedKeySetWhenARefreshFails() async throws {
    let fixture = try Fixture()
    _ = try await fixture.verifier.verify(fixture.token("rs256"))
    fixture.server.serve(status: 500, body: "")

    fixture.clock.advance(601)
    _ = try await fixture.verifier.verify(fixture.token("rs256"))
    #expect(fixture.server.requests == 2)
    _ = try await fixture.verifier.verify(fixture.token("eddsa"))
    #expect(await fixture.refusal(fixture.token("unknownKey"))?.contains("no key") == true)
    #expect(fixture.server.requests == 2)

    fixture.clock.advance(31)
    _ = try await fixture.verifier.verify(fixture.token("rs256"))
    #expect(fixture.server.requests == 3)

    fixture.server.serve(body: try fixture.vectors.json("rotatedJwks"))
    fixture.clock.advance(31)
    _ = try await fixture.verifier.verify(fixture.token("rotatedKey"))
    #expect(fixture.server.requests == 4)
    fixture.clock.advance(60)
    _ = try await fixture.verifier.verify(fixture.token("rs256"))
    #expect(fixture.server.requests == 4)
}

@Test func refusesEveryTokenUntilAKeySetIsFetched() async throws {
    let fixture = try Fixture()
    for (status, body) in [(500, ""), (200, "not json"), (200, #"{"keys":"none"}"#)] {
        fixture.server.serve(status: status, body: body)
        do {
            _ = try await fixture.verifier.verify(fixture.token("rs256"))
            Issue.record("accepted with a key set of \(status) \(body)")
        } catch TokenVerifierError.invalidToken(let reason, let underlying) {
            #expect(reason.contains("could not be fetched"))
            #expect(underlying != nil)
        }
    }
    #expect(fixture.server.requests == 3)

    fixture.server.serve(body: try fixture.vectors.json("jwks"))
    _ = try await fixture.verifier.verify(fixture.token("rs256"))
    #expect(fixture.server.requests == 4)
}

@Test func refusesAKeyThatDoesNotFitTheToken() async throws {
    let vectors = try Vectors()
    let keySet = try #require(
        try JSONSerialization.jsonObject(with: Data(vectors.json("jwks").utf8)) as? [String: Any])
    let keys = try #require(keySet["keys"] as? [[String: Any]])
    let rsa = try #require(keys.first { $0["kty"] as? String == "RSA" })
    let ec = try #require(keys.first { $0["kty"] as? String == "EC" })
    let kid = try #require(rsa["kid"] as? String)
    let modulus = try #require(rsa["n"] as? String)

    let cases: [String: (key: [String: Any], reason: String)] = [
        "another algorithm declared": (rsa.merging(["alg": "ES256"]) { $1 }, "is for ES256"),
        "an encryption key": (rsa.merging(["use": "enc"]) { $1 }, "not a signing key"),
        "an EC key under the RSA key's ID": (ec.merging(["kid": kid]) { $1 }, "ES256 key, not RS256"),
        "a 1024-bit modulus": (rsa.merging(["n": String(modulus.prefix(172))]) { $1 }, "under 2048"),
        "an unsupported key type": (["kty": "oct", "kid": kid, "k": "c2VjcmV0"], "no key"),
        "an unsupported algorithm": (rsa.merging(["alg": "PS256"]) { $1 }, "no key"),
        "an unsupported curve": (ec.merging(["kid": kid, "crv": "P-384"]) { $1 }, "no key"),
    ]
    for (name, test) in cases {
        let body = String(
            decoding: try JSONSerialization.data(withJSONObject: ["keys": [test.key]]), as: UTF8.self)
        let fixture = try Fixture(keySet: body)
        let reason = await fixture.refusal(fixture.token("rs256"))
        #expect(reason?.contains(test.reason) == true, "\(name): \(reason ?? "accepted")")
    }
}

@Test(arguments: [
    "",
    "not a url",
    "auth.example.com/api/projects/p",
    "ftp://auth.example.com/api/projects/p",
    "https:///api/projects/p",
    "https://auth.example.com/api",
    "https://auth.example.com/api/projects",
    "https://auth.example.com/api/projects/",
    "https://auth.example.com/api/projects//",
    "https://auth.example.com/api/project/p",
    "https://auth.example.com/api/projects/p?x=1",
    "https://auth.example.com/api/projects/p#x",
])
func refusesAnIssuerWithoutAProject(_ issuer: String) {
    let error = #expect(throws: TokenVerifierError.self) {
        try TokenVerifier(issuer: issuer)
    }
    guard case .invalidIssuer? = error else {
        Issue.record("\(issuer): \(String(describing: error))")
        return
    }
}

@Test func readsTheProjectFromTheIssuer() throws {
    let cases = [
        "https://auth.example.com/api/projects/p1": "p1",
        "https://auth.example.com/api/projects/p1/": "p1",
        "https://auth.example.com/api/projects/p1///": "p1",
        "http://127.0.0.1:8080/projects/0195c2de-7c4a-7000-8000-00000000e001":
            "0195c2de-7c4a-7000-8000-00000000e001",
    ]
    for (issuer, project) in cases {
        #expect(try TokenVerifier(issuer: issuer).project == project, "\(issuer)")
    }
}
