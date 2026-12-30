//! Storage abstraction for the federated catalog cache.
//!
//! Named `rdf-store` because a crawled catalog is expected to eventually be
//! represented as an RDF named graph (one graph per participant), but the
//! [`CatalogCache`] trait itself is backend-agnostic. Which RDF store (or
//! whether RDF at all, vs. e.g. a plain document store) backs this is a
//! decision being made iteratively - see the `dataspace` study repo's
//! `docs/spikes/` for the exploration behind that choice - so this crate
//! fixes the shape of the trait, implemented by
//! [`oxdb_backend::OxdbCatalogCache`].
//!
//! The trait mirrors Eclipse EDC's `FederatedCatalogCache` SPI
//! (`save`/`query`/`deleteExpired`/`expireAll`) but adapted to a
//! from-scratch design: EDC's mark-then-sweep expiry (`deleteExpired` +
//! `expireAll` called every crawl tick) is replaced here by an explicit
//! `delete(node)`, since the tick/expiry policy belongs to a future
//! crawler crate, not to the storage trait itself. Like EDC, each
//! participant's crawled catalog is upserted as a whole unit keyed by
//! origin node - not decomposed into per-dataset rows - mirroring EDC's
//! choice to key the whole `Catalog` object graph by origin node URL.
//!
//! ## Implemented backend: `oxdb_backend`
//!
//! [`oxdb_backend::OxdbCatalogCache`] keeps the catalogs in an in-memory
//! `contreforts-oxdb` store, the RDF store that the other products use. The
//! shape is a named-graph quad store: one graph per crawled source node,
//! replaced as a whole on each crawl and removed by an explicit delete.
//! `contreforts-oxdb` shares its RDF terms and its SPARQL evaluator with the
//! crates of the Oxigraph project (`oxrdf`, `spareval`, `sparesults`), so
//! "oxigraph" in this crate's comments on evaluation means those.
//!
//! The quad mapping has moved past the original "first cut" blob-JSON
//! bridge (one opaque `catalogJson` literal per graph) to a real RDF
//! decomposition: `Catalog`/`Dataset`/`Distribution`/`DataService` each
//! become their own resource, related by real DCAT object properties, per
//! gap analysis §3.2 (`docs/gap-analysis-2026-08-27.md`). See
//! [`oxdb_backend`]'s module doc for the exact subject/predicate/object
//! mapping - the ADR-equivalent record this doc comment previously
//! deferred to. `catalog-core::Dataset` now carries a real ODRL `Policy`
//! model (`Dataset.policies`, gap analysis §3.4), harvested from a crawled
//! participant's `odrl:hasPolicy` triples rather than invented, and
//! `oxdb_backend` preserves it faithfully as real `odrl:` triples too -
//! see that module's own doc comment for the exact mapping, including the
//! deliberate atomic-constraints-only scope cut it inherits from
//! `catalog_core::Constraint`.

mod cache;
pub mod oxdb_backend;

pub use cache::{CatalogCache, CatalogQuery, StoreError, StoreResult};
