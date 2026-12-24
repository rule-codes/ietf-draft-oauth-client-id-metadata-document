public import IETF
internal import IETF_RFC_8259

extension IETF {
    public struct DraftOAuthClientIDMetadataDocument: Hashable, Sendable {
        public let identifier: Identifier
        public let metadata: IETF.RFC.`7591`.Metadata
        public let methods: [String]

        public init(decoding bytes: some Swift::Sequence<UInt8>, at identifier: Identifier) throws(Error) {
            let bytes = Array(bytes)
            let value: IETF.RFC.`8259`.Value
            do throws(IETF.RFC.`8259`.Error) {
                value = try IETF.RFC.`8259`.Decode.parse(bytes.map { Byte(bitPattern: $0) })
            } catch {
                throw .metadata(.invalidJSON(error))
            }
            guard let object = value.object else { throw .metadata(.notAnObject) }
            guard object["client_id"]?.string == identifier.description else { throw .mismatch }
            for member in ["client_secret", "client_secret_expires_at"] {
                if let used = object[member], !used.isNull { throw .forbidden(member) }
            }
            let metadata: IETF.RFC.`7591`.Metadata
            do throws(IETF.RFC.`7591`.Error) {
                metadata = try IETF.RFC.`7591`.Metadata(decoding: bytes)
            } catch {
                throw .metadata(error)
            }
            let listed = try Self.listed(object["token_endpoint_auth_methods_supported"])
            if let listed, let method = metadata.tokenEndpointAuthMethod, !listed.contains(method) { throw .inconsistent(method) }
            let methods = listed ?? metadata.tokenEndpointAuthMethod.map { [$0] } ?? ["none"]
            if let shared = methods.first(where: { $0.hasPrefix("client_secret") }) { throw .shared(shared) }
            if Self.discloses(metadata.keys) { throw .private }
            if methods.contains("private_key_jwt"), metadata.jwks == nil, metadata.keys == nil { throw .keyless }
            self.identifier = identifier
            self.metadata = metadata
            self.methods = methods
        }
    }
}

extension IETF.DraftOAuthClientIDMetadataDocument {
    public static var limit: Index<Byte>.Count { 5_120 }

    public func agreement(
        grants: [String],
        responses: [String],
        methods: [String]
    ) throws(Error) -> Agreement {
        guard let method = self.methods.first(where: methods.contains) else {
            throw .unsupported("token_endpoint_auth_methods_supported")
        }
        let effective = metadata.effective
        let agreed = Agreement(
            method: method,
            grants: effective.grants.filter(grants.contains),
            responses: effective.responses.filter(responses.contains)
        )
        guard !agreed.grants.isEmpty else { throw .unsupported("grant_types") }
        guard !agreed.responses.isEmpty else { throw .unsupported("response_types") }
        return agreed
    }

    static func listed(_ value: IETF.RFC.`8259`.Value?) throws(Error) -> [String]? {
        guard let value, !value.isNull else { return nil }
        let refusal = Error.metadata(.invalidParameter("token_endpoint_auth_methods_supported", reason: "must be a JSON array of strings"))
        guard let array = value.array else { throw refusal }
        return try array.map { element throws(Error) in
            guard let string = element.string else { throw refusal }
            return string
        }
    }

    static func discloses(_ set: IETF.RFC.`7517`.Key.Set?) -> Bool {
        guard let keys = set?.json["keys"]?.array else { return false }
        return keys.contains { element in
            guard let key = element.object else { return false }
            return key["kty"]?.string == "oct" || ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"].contains { key[$0] != nil }
        }
    }
}
