import Foundation

#if canImport(Glibc)
    import Glibc

    private let stream = Int32(SOCK_STREAM.rawValue)
    private let noSignal = Int32(MSG_NOSIGNAL)
#else
    import Darwin

    private let stream = SOCK_STREAM
    private let noSignal: Int32 = 0
#endif

final class KeySetServer: @unchecked Sendable {
    let port: Int
    private let listener: Int32
    private let path: String
    private let lock = NSLock()
    private var status = 200
    private var body: String
    private var delay: TimeInterval = 0
    private var count = 0

    init(port: Int = 0, path: String, keySet: String) throws {
        let listener = socket(AF_INET, stream, 0)
        var reuse: Int32 = 1
        setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = in_port_t(port).bigEndian
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let bound = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(listener, $0, length) == 0 && getsockname(listener, $0, &length) == 0
            }
        }
        guard bound, listen(listener, 64) == 0 else {
            close(listener)
            throw POSIXError(.EADDRINUSE)
        }
        self.port = Int(in_port_t(bigEndian: address.sin_port))
        self.listener = listener
        self.path = path
        self.body = keySet
        Thread.detachNewThread { [self] in
            while true {
                let connection = accept(listener, nil, nil)
                guard connection >= 0 else {
                    return
                }
                self.answer(connection)
            }
        }
    }

    var requests: Int {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self.count
    }

    func serve(status: Int = 200, body: String, after delay: TimeInterval = 0) {
        self.lock.lock()
        defer { self.lock.unlock() }
        self.status = status
        self.body = body
        self.delay = delay
    }

    func stop() {
        shutdown(self.listener, Int32(SHUT_RDWR))
        close(self.listener)
    }

    private func answer(_ connection: Int32) {
        var request = [UInt8](repeating: 0, count: 4096)
        let read = recv(connection, &request, request.count, 0)
        let found = String(decoding: request.prefix(max(read, 0)), as: UTF8.self).hasPrefix("GET \(self.path) ")
        self.lock.lock()
        if found {
            self.count += 1
        }
        let status = found ? self.status : 404
        let body = found ? self.body : ""
        let delay = self.delay
        self.lock.unlock()
        Thread.sleep(forTimeInterval: delay)
        let response = Array(
            """
            HTTP/1.1 \(status) \(status == 200 ? "OK" : "Error")\r
            Content-Type: application/json\r
            Content-Length: \(body.utf8.count)\r
            Connection: close\r
            \r
            \(body)
            """.utf8)
        _ = send(connection, response, response.count, noSignal)
        close(connection)
    }
}
