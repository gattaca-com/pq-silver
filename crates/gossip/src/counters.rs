silver_common::declare_counters! {
    /// SEACAST's traffic as this node sends and receives it: chunks by why
    /// they were sent, and the indices its offers and asks name.
    pub SeacastCounters => "seacast" {
        ChunksPushed,
        ChunksAnswered,
        // Chunks held back until their group was let go, then sent.
        ChunksDeferredSent,
        OfferIndicesSent,
        AskIndicesSent,
        ChunksReceived,
        // Of those, from a peer the node had asked for that chunk.
        ChunksReceivedAsked,
        OfferIndicesReceived,
        AskIndicesReceived,
        // What EIP-8529 rejects of a sender, dropped and not penalised: a
        // chunk it sent before, a `have` that lost a chunk or a `request`
        // of a chunk it sent.
        WoofChunksRefused,
        WoofMetadataRefused,
    }
}
