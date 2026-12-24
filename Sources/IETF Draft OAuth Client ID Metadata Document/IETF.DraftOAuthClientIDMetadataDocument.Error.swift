extension IETF.DraftOAuthClientIDMetadataDocument {
    // UNFROZEN: a later edition of the draft adds rules, each with its case
    public enum Error: Swift::Error, Hashable {
        case metadata(IETF.RFC.`7591`.Error)
        case mismatch
        case forbidden(String)
        case inconsistent(String)
        case shared(String)
        case `private`
        case keyless
        case unsupported(String)
    }
}
