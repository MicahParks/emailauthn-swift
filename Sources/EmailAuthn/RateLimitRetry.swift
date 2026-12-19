import Connect
import Foundation
import SwiftProtobuf

final class RateLimitRetry: ProtocolClientInterface {
    private static let maxJitter: TimeInterval = 0.1

    private let client: ProtocolClientInterface
    private let maxRetries: Int
    private let maxRetryDelay: TimeInterval

    init(client: ProtocolClientInterface, maxRetries: Int, maxRetryDelay: TimeInterval) {
        self.client = client
        self.maxRetries = maxRetries
        self.maxRetryDelay = maxRetryDelay
    }

    @discardableResult
    func unary<Input: ProtobufMessage, Output: ProtobufMessage>(
        path: String,
        idempotencyLevel: IdempotencyLevel,
        request: Input,
        headers: Headers,
        completion: @escaping @Sendable (ResponseMessage<Output>) -> Void
    ) -> Cancelable {
        return self.client.unary(
            path: path, idempotencyLevel: idempotencyLevel, request: request, headers: headers, completion: completion)
    }

    func bidirectionalStream<Input: ProtobufMessage, Output: ProtobufMessage>(
        path: String,
        headers: Headers,
        onResult: @escaping @Sendable (StreamResult<Output>) -> Void
    ) -> any BidirectionalStreamInterface<Input> {
        return self.client.bidirectionalStream(path: path, headers: headers, onResult: onResult)
    }

    func clientOnlyStream<Input: ProtobufMessage, Output: ProtobufMessage>(
        path: String,
        headers: Headers,
        onResult: @escaping @Sendable (StreamResult<Output>) -> Void
    ) -> any ClientOnlyStreamInterface<Input> {
        return self.client.clientOnlyStream(path: path, headers: headers, onResult: onResult)
    }

    func serverOnlyStream<Input: ProtobufMessage, Output: ProtobufMessage>(
        path: String,
        headers: Headers,
        onResult: @escaping @Sendable (StreamResult<Output>) -> Void
    ) -> any ServerOnlyStreamInterface<Input> {
        return self.client.serverOnlyStream(path: path, headers: headers, onResult: onResult)
    }

    @available(iOS 13, *)
    func unary<Input: ProtobufMessage, Output: ProtobufMessage>(
        path: String,
        idempotencyLevel: IdempotencyLevel,
        request: Input,
        headers: Headers
    ) async -> ResponseMessage<Output> {
        var retries = 0
        while true {
            let response: ResponseMessage<Output> = await self.client.unary(
                path: path, idempotencyLevel: idempotencyLevel, request: request, headers: headers)
            guard retries < self.maxRetries,
                let error = response.error,
                let delay = rateLimitDelay(error, maxRetryDelay: self.maxRetryDelay)
            else {
                return response
            }
            let wait = delay + Double.random(in: 0..<Self.maxJitter)
            do {
                try await Task.sleep(nanoseconds: UInt64(wait * 1_000_000_000))
            } catch {
                return response
            }
            retries += 1
        }
    }

    @available(iOS 13, *)
    func bidirectionalStream<Input: ProtobufMessage, Output: ProtobufMessage>(
        path: String,
        headers: Headers
    ) -> any BidirectionalAsyncStreamInterface<Input, Output> {
        return self.client.bidirectionalStream(path: path, headers: headers)
    }

    @available(iOS 13, *)
    func clientOnlyStream<Input: ProtobufMessage, Output: ProtobufMessage>(
        path: String,
        headers: Headers
    ) -> any ClientOnlyAsyncStreamInterface<Input, Output> {
        return self.client.clientOnlyStream(path: path, headers: headers)
    }

    @available(iOS 13, *)
    func serverOnlyStream<Input: ProtobufMessage, Output: ProtobufMessage>(
        path: String,
        headers: Headers
    ) -> any ServerOnlyAsyncStreamInterface<Input, Output> {
        return self.client.serverOnlyStream(path: path, headers: headers)
    }
}

func rateLimitDelay(_ error: ConnectError, maxRetryDelay: TimeInterval) -> TimeInterval? {
    guard error.code == .resourceExhausted, reasonOf(error) == .rateLimited else {
        return nil
    }
    let retries: [Google_Rpc_RetryInfo] = error.unpackedDetails()
    guard let retry = retries.first(where: { $0.hasRetryDelay }) else {
        return nil
    }
    let delay = max(Double(retry.retryDelay.seconds) + Double(retry.retryDelay.nanos) / 1_000_000_000, 0)
    return delay <= maxRetryDelay ? delay : nil
}
