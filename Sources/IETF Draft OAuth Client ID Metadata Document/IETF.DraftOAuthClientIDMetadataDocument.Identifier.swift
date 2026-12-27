extension IETF.DraftOAuthClientIDMetadataDocument {
    public struct Identifier: Hashable, Sendable {
        public let uri: IETF.RFC.`3986`.URI

        public init(_ text: some StringProtocol) throws(Error) {
            let uri: IETF.RFC.`3986`.URI
            do throws(IETF.RFC.`3986`.Error) {
                uri = try IETF.RFC.`3986`.URI(text)
            } catch {
                throw .syntax
            }
            guard uri.scheme?.value.lowercased() == "https" else { throw .scheme }
            guard let host = uri.writtenHost, !host.text.isEmpty else { throw .host }
            guard uri.userinfo == nil else { throw .userinfo }
            guard !uri.value.contains("#") else { throw .fragment }
            let segments = uri.path.segments
            guard !segments.isEmpty else { throw .path }
            let dotted = segments.contains { segment in
                let written = IETF.RFC.`3986`.normalizePercentEncoding(segment)
                return written == "." || written == ".."
            }
            guard !dotted else { throw .dots }
            self.uri = uri
        }
    }
}

extension IETF.DraftOAuthClientIDMetadataDocument.Identifier: CustomStringConvertible {
    public var description: String { uri.value }
}
