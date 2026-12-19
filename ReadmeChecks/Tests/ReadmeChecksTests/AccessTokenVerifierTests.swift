import EmailAuthn
import Foundation
import Testing

@testable import ReadmeChecks

@Test func verifiesWhatTheBackendSignedAndNothingElse() async throws {
    let vectors = try Vectors()
    let issuer = vectors.string("local", "issuer")
    let url = try #require(URL(string: issuer))
    let server = try KeySetServer(
        port: try #require(url.port),
        path: "\(url.path)/.well-known/jwks.json",
        keySet: try vectors.json("jwks")
    )
    defer { server.stop() }
    let project = vectors.string("project")
    let authenticator = try Authenticator(issuer: issuer)

    for name in ["rs256", "es256", "eddsa", "customClaims", "arrayAudience", "applicationAtJwt"] {
        let signedIn = try await authenticator.authenticate(vectors.string("local", "tokens", name))
        #expect(signedIn.claims.issuer == issuer, "\(name)")
        #expect(signedIn.claims.audience.contains(project), "\(name)")
        #expect(signedIn.claims.email == "ada@example.com", "\(name)")
        #expect(signedIn.claims.emailVerified == (name != "customClaims"), "\(name)")
        #expect(signedIn.userName == "projects/\(project)/users/\(vectors.string("user"))", "\(name)")
        #expect(signedIn.sessionName == "\(signedIn.userName)/sessions/\(vectors.string("session"))", "\(name)")
    }

    let refused: [String: String] = [
        "expired": "expired",
        "noExpiry": "exp",
        "wrongIssuer": "iss",
        "wrongAudience": "aud",
        "wrongArrayAudience": "aud",
        "forgedSignature": "signature",
        "hs256": "alg",
        "rotatedKey": "no key",
        "unknownKey": "no key",
        "wrongType": "typ",
        "noType": "typ",
        "idToken": "typ",
    ]
    for (name, reason) in refused {
        let error = await #expect(throws: TokenVerifierError.self, "\(name)") {
            try await authenticator.authenticate(vectors.string("local", "tokens", name))
        }
        guard case .invalidToken(let got, _)? = error else {
            Issue.record("\(name): \(String(describing: error))")
            continue
        }
        #expect(got.contains(reason), "\(name): \(got)")
    }
}
