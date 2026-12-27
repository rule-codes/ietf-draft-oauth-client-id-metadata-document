#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import IETF_Draft_OAuth_Client_ID_Metadata_Document
    import Testing

    extension Allocations {
        typealias Identifier = IETF.DraftOAuthClientIDMetadataDocument.Identifier

        @Test
        func `IETF.DraftOAuthClientIDMetadataDocument.Identifier.init(_:) reads a URL once`() {
            let text = "https://client.example.com/a-client-of-this-server/client.json"
            // CEILING: the URI keeps a copy of its text, a cache object and its path segments.
            Self.record("IETF.DraftOAuthClientIDMetadataDocument.Identifier.init(_:)", expected: 4) {
                Benchmark.consume(Result { () throws(Identifier.Error) in try Identifier(text) })
            }
        }
    }
#endif
