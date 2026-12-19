import Crypto
import Foundation
import SwiftProtobuf

public let webhookSignatureHeader = "EmailAuthn-Signature"
public let webhookEventHeader = "EmailAuthn-Event"
public let webhookEventIDHeader = "EmailAuthn-Event-Id"
public let webhookDeliveryIDHeader = "EmailAuthn-Delivery-Id"
public let defaultWebhookTolerance: TimeInterval = 300

public struct WebhookSignatureError: Error, CustomStringConvertible, LocalizedError {
    public let reason: String

    public var description: String {
        return "invalid webhook signature: \(self.reason)"
    }

    public var errorDescription: String? {
        return self.description
    }
}

public struct EmptyWebhookSecretError: Error, CustomStringConvertible, LocalizedError {
    public var description: String {
        return "the webhook secret is empty"
    }

    public var errorDescription: String? {
        return self.description
    }
}

public func verifyWebhook(
    secret: String,
    signatureHeader: String?,
    body: Data,
    tolerance: TimeInterval = defaultWebhookTolerance
) throws -> Emailauthn_V1_Event {
    return try verifyWebhook(
        secret: secret, signatureHeader: signatureHeader, body: body, tolerance: tolerance, now: Date())
}

func verifyWebhook(
    secret: String,
    signatureHeader: String?,
    body: Data,
    tolerance: TimeInterval,
    now: Date
) throws -> Emailauthn_V1_Event {
    guard !secret.isEmpty else {
        throw EmptyWebhookSecretError()
    }
    var timestamp = ""
    var signatures: [String] = []
    for part in (signatureHeader ?? "").split(separator: ",") {
        let field = part.trimmingCharacters(in: .whitespaces)
        if field.hasPrefix("t=") {
            timestamp = String(field.dropFirst(2))
        } else if field.hasPrefix("v1=") {
            signatures.append(String(field.dropFirst(3)))
        }
    }
    guard let seconds = UInt64(timestamp), String(seconds) == timestamp else {
        throw WebhookSignatureError(reason: "the header has no timestamp")
    }
    guard abs(now.timeIntervalSince1970 - TimeInterval(seconds)) <= tolerance else {
        throw WebhookSignatureError(reason: "the timestamp is outside the tolerance of \(tolerance) seconds")
    }
    let expected = HMAC<SHA256>.authenticationCode(
        for: Data("\(timestamp).".utf8) + body,
        using: SymmetricKey(data: Data(secret.utf8))
    )
    guard signatures.compactMap(lowercaseHex).contains(where: { expected == $0 }) else {
        throw WebhookSignatureError(reason: "the signature does not match the body")
    }
    var options = JSONDecodingOptions()
    options.ignoreUnknownFields = true
    return try Emailauthn_V1_Event(jsonUTF8Data: body, options: options)
}

private func lowercaseHex(_ text: String) -> [UInt8]? {
    let digits = text.utf8.compactMap { Array("0123456789abcdef".utf8).firstIndex(of: $0) }
    guard digits.count == text.utf8.count, digits.count.isMultiple(of: 2) else {
        return nil
    }
    return stride(from: 0, to: digits.count, by: 2).map { UInt8(digits[$0] << 4 | digits[$0 + 1]) }
}
