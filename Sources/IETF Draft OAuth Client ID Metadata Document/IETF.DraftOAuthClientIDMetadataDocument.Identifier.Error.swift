extension IETF.DraftOAuthClientIDMetadataDocument.Identifier {
    // UNFROZEN: a later edition of the draft adds rules, each with its case
    public enum Error: Swift::Error, Hashable {
        case syntax
        case scheme
        case host
        case userinfo
        case fragment
        case path
        case dots
    }
}
