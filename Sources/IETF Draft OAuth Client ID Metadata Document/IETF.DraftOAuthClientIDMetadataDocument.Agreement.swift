extension IETF.DraftOAuthClientIDMetadataDocument {
    public struct Agreement: Hashable, Sendable {
        public let method: String
        public let grants: [String]
        public let responses: [String]
    }
}
