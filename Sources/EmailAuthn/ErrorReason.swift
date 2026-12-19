import Connect
import Foundation
import SwiftProtobuf

public let errorDomain = "emailauthn.com"

public func reasonOf(_ error: (any Error)?) -> Emailauthn_V1_ErrorReason {
    guard let error = error as? ConnectError,
        let info = (error.unpackedDetails() as [Google_Rpc_ErrorInfo]).first(where: { $0.domain == errorDomain })
    else {
        return .unspecified
    }
    return errorReason(named: "ERROR_REASON_\(info.reason)")
}

// swift-protobuf looks an enum value up by name only while decoding a message's JSON.
private func errorReason(named name: String) -> Emailauthn_V1_ErrorReason {
    var options = JSONDecodingOptions()
    options.ignoreUnknownFields = true
    guard let json = try? JSONEncoder().encode(["reason": name]),
        let holder = try? Emailauthn_V1_ImportUserResult(jsonUTF8Data: json, options: options)
    else {
        return .unspecified
    }
    return holder.reason
}
