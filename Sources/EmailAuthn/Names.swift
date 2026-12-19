public func userName(project: String, user: String) -> String {
    return "projects/\(project)/users/\(user)"
}

public func sessionName(project: String, user: String, session: String) -> String {
    return "\(userName(project: project, user: user))/sessions/\(session)"
}

public func parseUserName(_ name: String) -> (project: String, user: String)? {
    guard let ids = parseName("projects/{project}/users/{user}", name) else {
        return nil
    }
    return (ids[0], ids[1])
}

public func parseSessionName(_ name: String) -> (project: String, user: String, session: String)? {
    guard let ids = parseName("projects/{project}/users/{user}/sessions/{session}", name) else {
        return nil
    }
    return (ids[0], ids[1], ids[2])
}

private func parseName(_ pattern: String, _ name: String) -> [String]? {
    let want = pattern.split(separator: "/", omittingEmptySubsequences: false)
    let got = name.split(separator: "/", omittingEmptySubsequences: false)
    guard want.count == got.count else {
        return nil
    }
    var ids: [String] = []
    for (segment, value) in zip(want, got) {
        if segment.hasPrefix("{") {
            guard isUUID(value) else {
                return nil
            }
            ids.append(String(value))
        } else if segment != value {
            return nil
        }
    }
    return ids
}

private func isUUID(_ value: Substring) -> Bool {
    let bytes = value.utf8
    return bytes.count == 36
        && bytes.enumerated().allSatisfy { offset, byte in
            switch offset {
            case 8, 13, 18, 23:
                return byte == UInt8(ascii: "-")
            default:
                return "0123456789abcdef".utf8.contains(byte)
            }
        }
}
