import Crypto
import CryptoExtras
import Foundation
import SwiftProtobuf

#if canImport(FoundationNetworking)
    import FoundationNetworking
#endif

public enum TokenVerifierError: Error, CustomStringConvertible, LocalizedError {
    case invalidIssuer(reason: String)
    case invalidToken(reason: String, underlying: (any Error)? = nil)

    public var description: String {
        switch self {
        case .invalidIssuer(let reason):
            return "invalid token issuer: \(reason)"
        case .invalidToken(let reason, nil):
            return "invalid access token: \(reason)"
        case .invalidToken(let reason, let underlying?):
            return "invalid access token: \(reason): \(underlying)"
        }
    }

    public var errorDescription: String? {
        return self.description
    }
}

public struct AccessTokenClaims: Sendable, Equatable {
    public let issuer: String
    public let subject: String
    public let audience: [String]
    public let expiresAt: Date
    public let issuedAt: Date?
    public let tokenID: String
    public let sessionID: String
    public let clientID: String
    public let authTime: Date?
    public let acr: String
    public let amr: [String]
    public let scope: String?
    public let email: String
    public let emailVerified: Bool
    public let groups: [String]
    public let externalID: String?
    public let claims: Google_Protobuf_Struct
}

public actor TokenVerifier {
    static let refreshInterval: TimeInterval = 600
    static let refetchCooldown: TimeInterval = 30
    static let requestTimeout: TimeInterval = 10

    public nonisolated let project: String
    private let issuer: String
    private let keySet: URLRequest
    private let session: URLSession
    private let now: @Sendable () -> Date
    private let uptime: @Sendable () -> TimeInterval
    private var keys: [String: VerificationKey] = [:]
    private var fetchedAt: TimeInterval?
    private var attemptedAt: TimeInterval?
    private var fetchError: (any Error)?
    private var fetching: Task<Void, Never>?

    public init(issuer: String, session: URLSession = .shared) throws {
        try self.init(
            issuer: issuer, session: session, keySetURL: nil, now: { Date() },
            uptime: { ProcessInfo.processInfo.systemUptime })
    }

    init(
        issuer: String,
        session: URLSession,
        keySetURL: URL?,
        now: @escaping @Sendable () -> Date,
        uptime: @escaping @Sendable () -> TimeInterval
    ) throws {
        var trimmed = issuer
        while trimmed.hasSuffix("/") {
            trimmed.removeLast()
        }
        guard let url = URL(string: trimmed), let scheme = url.scheme?.lowercased(),
            scheme == "https" || scheme == "http", let host = url.host, !host.isEmpty
        else {
            throw TokenVerifierError.invalidIssuer(reason: "\(issuer) is not an http or https URL")
        }
        guard url.query == nil, url.fragment == nil else {
            throw TokenVerifierError.invalidIssuer(reason: "\(issuer) has a query or fragment")
        }
        let segments = url.path.split(separator: "/", omittingEmptySubsequences: false)
        guard segments.count >= 2, segments[segments.count - 2] == "projects", let project = segments.last,
            !project.isEmpty
        else {
            throw TokenVerifierError.invalidIssuer(reason: "\(issuer) does not end in /projects/{project}")
        }
        self.project = String(project)
        self.issuer = trimmed
        var request = URLRequest(
            url: keySetURL ?? url.appendingPathComponent(".well-known/jwks.json"),
            cachePolicy: .reloadIgnoringLocalCacheData,
            timeoutInterval: Self.requestTimeout
        )
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        self.keySet = request
        self.session = session
        self.now = now
        self.uptime = uptime
    }

    public func verify(_ accessToken: String) async throws -> AccessTokenClaims {
        let token = try CompactJWS(accessToken)
        let key = try await self.key(token.keyID)
        try key.verify(token)
        return try self.claims(token.payload)
    }

    private func key(_ id: String) async throws -> VerificationKey {
        if self.keys[id] == nil, let fetching = self.fetching {
            await fetching.value
        } else if self.shouldFetch(for: id) {
            await self.refresh()
        }
        if let key = self.keys[id] {
            return key
        }
        if self.fetchedAt == nil {
            throw TokenVerifierError.invalidToken(
                reason: "the key set at \(self.keySet.url?.absoluteString ?? "") could not be fetched",
                underlying: self.fetchError
            )
        }
        throw TokenVerifierError.invalidToken(reason: "the key set has no key \(id)")
    }

    private func shouldFetch(for id: String) -> Bool {
        guard let fetchedAt = self.fetchedAt else {
            return true
        }
        let uptime = self.uptime()
        if let attemptedAt = self.attemptedAt, uptime - attemptedAt < Self.refetchCooldown {
            return false
        }
        return self.keys[id] == nil || uptime - fetchedAt >= Self.refreshInterval
    }

    private func refresh() async {
        let fetching = self.fetching ?? Task { await self.load() }
        self.fetching = fetching
        await fetching.value
    }

    private func load() async {
        self.attemptedAt = self.uptime()
        do {
            self.keys = try await fetchKeySet(self.keySet, session: self.session)
            self.fetchedAt = self.uptime()
            self.fetchError = nil
        } catch {
            self.fetchError = error
        }
        self.fetching = nil
    }

    private func claims(_ payload: [String: Google_Protobuf_Value]) throws -> AccessTokenClaims {
        guard let issuer = string(payload["iss"]), issuer == self.issuer else {
            throw TokenVerifierError.invalidToken(reason: "iss is not \(self.issuer)")
        }
        let audience: [String]
        switch payload["aud"]?.kind {
        case .stringValue(let value)?:
            audience = [value]
        case .listValue(let list)?:
            audience = list.values.compactMap { string($0) }
            guard audience.count == list.values.count else {
                throw TokenVerifierError.invalidToken(reason: "aud is not a list of strings")
            }
        default:
            throw TokenVerifierError.invalidToken(reason: "aud is missing")
        }
        guard audience.contains(self.project) else {
            throw TokenVerifierError.invalidToken(reason: "aud does not include the project \(self.project)")
        }
        let now = self.now().timeIntervalSince1970
        guard let expiresAt = number(payload["exp"]) else {
            throw TokenVerifierError.invalidToken(reason: "exp is missing")
        }
        guard now < expiresAt else {
            throw TokenVerifierError.invalidToken(reason: "the token has expired")
        }
        if let notBefore = payload["nbf"] {
            guard let notBefore = number(notBefore), notBefore <= now else {
                throw TokenVerifierError.invalidToken(reason: "the token is not valid yet")
            }
        }
        guard let subject = string(payload["sub"]), !subject.isEmpty,
            let sessionID = string(payload["sid"]), !sessionID.isEmpty
        else {
            throw TokenVerifierError.invalidToken(reason: "sub or sid is missing")
        }
        return AccessTokenClaims(
            issuer: issuer,
            subject: subject,
            audience: audience,
            expiresAt: Date(timeIntervalSince1970: expiresAt),
            issuedAt: number(payload["iat"]).map(Date.init(timeIntervalSince1970:)),
            tokenID: string(payload["jti"]) ?? "",
            sessionID: sessionID,
            clientID: string(payload["client_id"]) ?? "",
            authTime: number(payload["auth_time"]).map(Date.init(timeIntervalSince1970:)),
            acr: string(payload["acr"]) ?? "",
            amr: strings(payload["amr"]),
            scope: string(payload["scope"]),
            email: string(payload["email"]) ?? "",
            emailVerified: bool(payload["email_verified"]) ?? false,
            groups: strings(payload["groups"]),
            externalID: string(payload["external_id"]),
            claims: object(payload["claims"]) ?? Google_Protobuf_Struct()
        )
    }
}

private let algorithms: Set<String> = ["RS256", "ES256", "EdDSA"]

struct CompactJWS {
    let algorithm: String
    let keyID: String
    let payload: [String: Google_Protobuf_Value]
    let signingInput: Data
    let signature: Data

    init(_ token: String) throws {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, let header = base64URLDecoded(parts[0]), let payload = base64URLDecoded(parts[1]),
            let signature = base64URLDecoded(parts[2])
        else {
            throw TokenVerifierError.invalidToken(reason: "not a JWT: three base64url segments")
        }
        let headerFields: [String: Google_Protobuf_Value]
        do {
            headerFields = try Google_Protobuf_Struct(jsonUTF8Data: header).fields
            self.payload = try Google_Protobuf_Struct(jsonUTF8Data: payload).fields
        } catch {
            throw TokenVerifierError.invalidToken(
                reason: "the header or payload is not a JSON object", underlying: error)
        }
        guard let type = string(headerFields["typ"]),
            ["at+jwt", "application/at+jwt"].contains(type.lowercased())
        else {
            throw TokenVerifierError.invalidToken(reason: "typ is not at+jwt")
        }
        guard let algorithm = string(headerFields["alg"]), algorithms.contains(algorithm) else {
            throw TokenVerifierError.invalidToken(reason: "alg is not RS256, ES256, or EdDSA")
        }
        guard let keyID = string(headerFields["kid"]), !keyID.isEmpty else {
            throw TokenVerifierError.invalidToken(reason: "kid is missing")
        }
        self.algorithm = algorithm
        self.keyID = keyID
        self.signingInput = Data("\(parts[0]).\(parts[1])".utf8)
        self.signature = signature
    }
}

struct VerificationKey: Sendable {
    enum Material: Sendable {
        case rsa(_RSA.Signing.PublicKey)
        case p256(P256.Signing.PublicKey)
        case ed25519(Curve25519.Signing.PublicKey)
    }

    let id: String
    let algorithm: String
    let declaredAlgorithm: String?
    let use: String?
    let material: Result<Material, KeyProblem>

    init?(_ jwk: [String: Google_Protobuf_Value]) {
        guard let id = string(jwk["kid"]), !id.isEmpty, let type = string(jwk["kty"]) else {
            return nil
        }
        switch (type, string(jwk["crv"])) {
        case ("RSA", _):
            self.algorithm = "RS256"
        case ("EC", "P-256"):
            self.algorithm = "ES256"
        case ("OKP", "Ed25519"):
            self.algorithm = "EdDSA"
        default:
            return nil
        }
        if let declared = jwk["alg"] {
            guard let declared = string(declared), algorithms.contains(declared) else {
                return nil
            }
            self.declaredAlgorithm = declared
        } else {
            self.declaredAlgorithm = nil
        }
        self.id = id
        self.use = string(jwk["use"])
        self.material = Self.material(self.algorithm, jwk)
    }

    private static func material(_ algorithm: String, _ jwk: [String: Google_Protobuf_Value]) -> Result<
        Material, KeyProblem
    > {
        func field(_ name: String) -> Data? {
            return string(jwk[name]).flatMap { base64URLDecoded(Substring($0)) }
        }
        switch algorithm {
        case "RS256":
            guard let modulus = field("n"), let exponent = field("e") else {
                return .failure(KeyProblem("the RSA key lacks n or e"))
            }
            let bits = modulusBits(modulus)
            guard bits >= 2048 else {
                return .failure(KeyProblem("the RSA modulus is \(bits) bits, under 2048"))
            }
            return Result { .rsa(try _RSA.Signing.PublicKey(n: modulus, e: exponent)) }
                .mapError { KeyProblem("the RSA key is malformed: \($0)") }
        case "ES256":
            guard let x = field("x"), let y = field("y"), x.count == 32, y.count == 32 else {
                return .failure(KeyProblem("the P-256 key lacks a 32-byte x or y"))
            }
            return Result { .p256(try P256.Signing.PublicKey(x963Representation: Data([0x04]) + x + y)) }
                .mapError { KeyProblem("the P-256 key is malformed: \($0)") }
        default:
            guard let x = field("x"), x.count == 32 else {
                return .failure(KeyProblem("the Ed25519 key lacks a 32-byte x"))
            }
            return Result { .ed25519(try Curve25519.Signing.PublicKey(rawRepresentation: x)) }
                .mapError { KeyProblem("the Ed25519 key is malformed: \($0)") }
        }
    }

    func verify(_ token: CompactJWS) throws {
        guard self.algorithm == token.algorithm else {
            throw TokenVerifierError.invalidToken(
                reason: "key \(self.id) is a \(self.algorithm) key, not \(token.algorithm)")
        }
        if let declared = self.declaredAlgorithm, declared != token.algorithm {
            throw TokenVerifierError.invalidToken(reason: "key \(self.id) is for \(declared), not \(token.algorithm)")
        }
        if let use = self.use, use != "sig" {
            throw TokenVerifierError.invalidToken(reason: "key \(self.id) is not a signing key")
        }
        let material: Material
        switch self.material {
        case .success(let value):
            material = value
        case .failure(let problem):
            throw TokenVerifierError.invalidToken(reason: "key \(self.id) is unusable: \(problem.reason)")
        }
        let valid: Bool
        switch material {
        case .rsa(let key):
            valid = key.isValidSignature(
                _RSA.Signing.RSASignature(rawRepresentation: token.signature),
                for: token.signingInput,
                padding: .insecurePKCS1v1_5
            )
        case .p256(let key):
            if let signature = try? P256.Signing.ECDSASignature(rawRepresentation: token.signature) {
                valid = key.isValidSignature(signature, for: token.signingInput)
            } else {
                valid = false
            }
        case .ed25519(let key):
            valid = key.isValidSignature(token.signature, for: token.signingInput)
        }
        guard valid else {
            throw TokenVerifierError.invalidToken(reason: "the signature does not verify")
        }
    }
}

struct KeyProblem: Error, CustomStringConvertible {
    let reason: String

    init(_ reason: String) {
        self.reason = reason
    }

    var description: String {
        return self.reason
    }
}

private func fetchKeySet(_ request: URLRequest, session: URLSession) async throws -> [String: VerificationKey] {
    let (data, status): (Data, Int) = try await withCheckedThrowingContinuation { continuation in
        session.dataTask(with: request) { data, response, error in
            if let error {
                continuation.resume(throwing: error)
            } else {
                continuation.resume(returning: (data ?? Data(), (response as? HTTPURLResponse)?.statusCode ?? 0))
            }
        }.resume()
    }
    guard status == 200 else {
        throw KeyProblem("the key set answered HTTP \(status)")
    }
    guard case .listValue(let list)? = try Google_Protobuf_Struct(jsonUTF8Data: data).fields["keys"]?.kind else {
        throw KeyProblem("the key set has no keys")
    }
    var keys: [String: VerificationKey] = [:]
    for value in list.values {
        if let key = object(value).flatMap({ VerificationKey($0.fields) }) {
            keys[key.id] = key
        }
    }
    return keys
}

private func modulusBits(_ modulus: Data) -> Int {
    guard let first = modulus.firstIndex(where: { $0 != 0 }) else {
        return 0
    }
    return (modulus.endIndex - first - 1) * 8 + (8 - modulus[first].leadingZeroBitCount)
}

private func base64URLDecoded(_ text: Substring) -> Data? {
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".utf8
    guard text.utf8.allSatisfy({ alphabet.contains($0) }) else {
        return nil
    }
    var base64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    base64 += String(repeating: "=", count: (4 - base64.utf8.count % 4) % 4)
    return Data(base64Encoded: base64)
}

private func string(_ value: Google_Protobuf_Value?) -> String? {
    guard case .stringValue(let string)? = value?.kind else {
        return nil
    }
    return string
}

private func number(_ value: Google_Protobuf_Value?) -> Double? {
    guard case .numberValue(let number)? = value?.kind else {
        return nil
    }
    return number
}

private func bool(_ value: Google_Protobuf_Value?) -> Bool? {
    guard case .boolValue(let bool)? = value?.kind else {
        return nil
    }
    return bool
}

private func object(_ value: Google_Protobuf_Value?) -> Google_Protobuf_Struct? {
    guard case .structValue(let object)? = value?.kind else {
        return nil
    }
    return object
}

private func strings(_ value: Google_Protobuf_Value?) -> [String] {
    guard case .listValue(let list)? = value?.kind else {
        return []
    }
    return list.values.compactMap { string($0) }
}
