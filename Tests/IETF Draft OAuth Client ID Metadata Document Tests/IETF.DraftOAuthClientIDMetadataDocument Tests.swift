import IETF_Draft_OAuth_Client_ID_Metadata_Document
import Testing

@Suite
struct `IETF.DraftOAuthClientIDMetadataDocument Tests` {
    static let address = "https://client.example.com/client.json"

    static func read(_ members: String, id: String = address) throws -> IETF.DraftOAuthClientIDMetadataDocument {
        try IETF.DraftOAuthClientIDMetadataDocument(decoding: Array(#"{"client_id":"\#(id)"\#(members)}"#.utf8), at: .init(address))
    }
}

extension `IETF.DraftOAuthClientIDMetadataDocument Tests` {
    @Test(arguments: [
        "https://client.example.com/client.json",
        "https://client.example.com:8443/a/b",
        "https://client.example.com/client?v=1",
        "HTTPS://client.example.com/client",
    ])
    func `3 a client identifier URL is kept as written`(_ text: String) throws {
        #expect(try IETF.DraftOAuthClientIDMetadataDocument.Identifier(text).description == text)
    }

    @Test(arguments: [
        ("http://client.example.com/client", IETF.DraftOAuthClientIDMetadataDocument.Identifier.Error.scheme),
        ("https:/client", .host),
        ("https://user@client.example.com/client", .userinfo),
        ("https://client.example.com", .path),
        ("https://client.example.com/", .path),
        ("https://client.example.com/a/../client", .dots),
        ("https://client.example.com/./client", .dots),
        ("https://client.example.com/%2E%2e/client", .dots),
        ("https://client.example.com/client#a", .fragment),
        ("https://client.example.com/client#", .fragment),
    ])
    func `3 a URL that cannot identify a client is refused`(_ text: String, _ error: IETF.DraftOAuthClientIDMetadataDocument.Identifier.Error) {
        #expect(throws: error) { try IETF.DraftOAuthClientIDMetadataDocument.Identifier(text) }
    }

    @Test
    func `4 the client_id is the URL by simple string comparison`() throws {
        #expect(throws: IETF.DraftOAuthClientIDMetadataDocument.Error.mismatch) { try Self.read("", id: "https://client.example.com:443/client.json") }
        #expect(throws: IETF.DraftOAuthClientIDMetadataDocument.Error.mismatch) {
            try IETF.DraftOAuthClientIDMetadataDocument(decoding: Array("{}".utf8), at: .init(Self.address))
        }
    }

    @Test(arguments: ["client_secret", "client_secret_expires_at"])
    func `4.1 a secret is not used`(_ member: String) {
        #expect(throws: IETF.DraftOAuthClientIDMetadataDocument.Error.forbidden(member)) { try Self.read(#","\#(member)":0"#) }
    }

    @Test(arguments: ["client_secret_post", "client_secret_basic", "client_secret_jwt"])
    func `4.1 a method with a shared secret is refused`(_ method: String) {
        #expect(throws: IETF.DraftOAuthClientIDMetadataDocument.Error.shared(method)) { try Self.read(#","token_endpoint_auth_method":"\#(method)""#) }
        #expect(throws: IETF.DraftOAuthClientIDMetadataDocument.Error.shared(method)) {
            try Self.read(#","token_endpoint_auth_methods_supported":["none","\#(method)"]"#)
        }
    }

    @Test(arguments: [#"{"kty":"RSA","d":"AQAB"}"#, #"{"kty":"oct","k":"AQAB"}"#, #"{"kty":"EC","d":"AQAB"}"#])
    func `4.1 private key material is refused`(_ key: String) {
        #expect(throws: IETF.DraftOAuthClientIDMetadataDocument.Error.private) { try Self.read(#","jwks":{"keys":[\#(key)]}"#) }
    }

    @Test
    func `4.1 jwks_uri and jwks are not both present`() {
        #expect(throws: IETF.DraftOAuthClientIDMetadataDocument.Error.self) {
            try Self.read(#","jwks_uri":"https://client.example.com/jwks.json","jwks":{"keys":[]}"#)
        }
    }

    @Test
    func `5 a document that states no method has the method none`() throws {
        #expect(try Self.read("").methods == ["none"])
    }

    @Test
    func `5 a stated method is among the supported ones it states`() {
        #expect(throws: IETF.DraftOAuthClientIDMetadataDocument.Error.inconsistent("private_key_jwt")) {
            try Self.read(#","token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_methods_supported":["none"]"#)
        }
    }

    @Test
    func `5 private_key_jwt states its keys`() throws {
        #expect(throws: IETF.DraftOAuthClientIDMetadataDocument.Error.keyless) { try Self.read(#","token_endpoint_auth_methods_supported":["private_key_jwt"]"#) }
        let keyed = try Self.read(
            #","token_endpoint_auth_methods_supported":["private_key_jwt","none"],"jwks_uri":"https://client.example.com/jwks.json""#
        )
        #expect(try keyed.agreement(grants: ["authorization_code"], responses: ["code"], methods: ["none"]).method == "none")
    }

    @Test
    func `5 a client with no method the server supports is refused`() throws {
        let document = try Self.read(#","token_endpoint_auth_methods_supported":["tls_client_auth"]"#)
        #expect(throws: IETF.DraftOAuthClientIDMetadataDocument.Error.unsupported("token_endpoint_auth_methods_supported")) {
            try document.agreement(grants: ["authorization_code"], responses: ["code"], methods: ["none"])
        }
    }

    @Test
    func `6 grant and response types are the ones both hold, and one of each`() throws {
        let document = try Self.read(#","grant_types":["authorization_code","client_credentials"]"#)
        let agreed = try document.agreement(grants: ["authorization_code", "refresh_token"], responses: ["code"], methods: ["none"])
        #expect(agreed.grants == ["authorization_code"] && agreed.responses == ["code"])
        #expect(throws: IETF.DraftOAuthClientIDMetadataDocument.Error.unsupported("grant_types")) {
            try document.agreement(grants: ["refresh_token"], responses: ["code"], methods: ["none"])
        }
        #expect(throws: IETF.DraftOAuthClientIDMetadataDocument.Error.unsupported("response_types")) {
            try document.agreement(grants: ["authorization_code"], responses: ["token"], methods: ["none"])
        }
    }

    @Test
    func `8 the recommended maximum to read is 5 kilobytes`() {
        #expect(IETF.DraftOAuthClientIDMetadataDocument.limit == 5_120)
    }
}
