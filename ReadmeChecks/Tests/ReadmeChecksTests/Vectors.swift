import Foundation

struct Vectors {
    private let object: [String: Any]

    init() throws {
        guard let url = Bundle.module.url(forResource: "vectors", withExtension: "json"),
            let object = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any]
        else {
            throw CocoaError(.fileReadCorruptFile)
        }
        self.object = object
    }

    func string(_ path: String...) -> String {
        self.value(path) as? String ?? ""
    }

    func json(_ path: String...) throws -> String {
        String(decoding: try JSONSerialization.data(withJSONObject: self.value(path) ?? [:]), as: UTF8.self)
    }

    private func value(_ path: [String]) -> Any? {
        path.reduce(self.object as Any?) { value, key in (value as? [String: Any])?[key] }
    }
}
