//! Runtime configuration, read from a Turtle file through `contreforts-config`'s
//! [`ConfigStore`] - see `docs/configuration.md` for the operator-facing reference and
//! `docs/examples/config_graph.ttl` for a complete example.
//!
//! # Where the settings live
//!
//! Every setting is one property on a single `broker:BrokerConfig` resource in the config
//! graph ([`CONFIG_GRAPH`]). `CONFIG_STORE_PATH` - the only environment variable in the
//! configuration path, since something has to say where the Turtle is - names it as one of:
//!
//! - **a plain path or a `file:///` URL to a directory**: a `contreforts-config` datadir, of
//!   which the store is read, or `<dir>/config_graph.ttl` if it has none yet;
//! - **a plain path or a `file:///` URL to a file**: that Turtle document itself;
//! - **an `https://` URL**: a Turtle document fetched once at startup. A non-2xx
//!   answer is an error, not an empty config. Relative IRIs in it resolve against the URL.
//!   Plain `http://` is accepted only for a loopback IP address (`127.0.0.0/8`, `::1`); the
//!   host name `localhost` is rejected, since the config decides where the crawler sends its
//!   credential and a name is not trusted as loopback.
//!
//! Unset, the location is `contreforts-config`'s per-user default, `<os-data-dir>/config_store`.
//! No setting is read from the environment.
//!
//! # The crawler's participants and holder
//!
//! The participant registry and the crawler's holder identity are separate resources in the
//! same graph, linked from `broker:BrokerConfig` with `broker:participant` (any number) and
//! `broker:holder` (at most one); see [`BrokerSettings::crawler`]. They are read strictly: a
//! missing required property, a value that doesn't parse, or a link to a resource of the wrong
//! type stops the broker.
//!
//! # Every value is checked when it is read
//!
//! Each [`Setting`] has a [`SettingKind`]. A value that does not fit it (a non-positive
//! integer, an unknown enum value, a boolean spelled `yes`) is a
//! [`BrokerConfigError::InvalidValue`], and a `broker:` property the broker does not know, on
//! any resource, is a [`BrokerConfigError::UnknownProperty`]: the broker refuses to start
//! rather than run with a default the operator did not ask for.
//!
//! # No config store at all is not an error
//!
//! When `CONFIG_STORE_PATH` is unset and the per-user default datadir holds no
//! `config_graph.ttl`, the broker starts with every setting unset (built-in defaults) - without
//! creating that directory. An explicit `CONFIG_STORE_PATH` that cannot be read *is* an error:
//! the operator asked for that file.
//!
//! # Read-only
//!
//! The broker never writes to its configuration. A datadir is read directly rather than
//! through [`ConfigStore::open`], which would create a missing directory and repair a corrupt
//! `config_graph.ttl` from its `.bak.N` backups - both writes - see
//! [`BrokerSettings::from_location`].

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use contreforts_config::{ConfigStore, ConfigStoreConfig, ConfigStoreError};
use contreforts_core::namespaces::CONFIG_GRAPH;
use contreforts_oxdb::Store;
use contreforts_oxdb::io::{RdfFormat, RdfParser};
use contreforts_oxdb::model::vocab::rdf;
use contreforts_oxdb::model::{GraphName, GraphNameRef, NamedNode, NamedOrBlankNode, Term};
use crawler::{CredentialProtocol, HolderConfig, ParticipantEntry, ParticipantsConfig};
use reqwest::Url;

/// This broker's configuration vocabulary. Every [`Setting::property`] is a local name in it.
pub const BROKER_NS: &str = "https://catalog-broker.ds-labs.org/ontologies/config#";

/// The file a `contreforts-config` datadir keeps its config graph in.
pub const CONFIG_GRAPH_FILE: &str = "config_graph.ttl";
/// The store of a `contreforts-config` datadir.
const CONFIG_STORE_DIR: &str = "store";

/// `contreforts-config`'s own datadir override (private to that crate, so spelled again here).
pub const CONFIG_STORE_PATH_ENV: &str = "CONFIG_STORE_PATH";

/// What a [`Setting`]'s value must look like. Checked when the config is read, so a value
/// that does not parse stops the broker instead of silently becoming the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingKind {
    /// Any string.
    Text,
    /// An integer greater than zero.
    PositiveInteger,
    /// `true`, `false`, `1` or `0` (the `xsd:boolean` lexical forms).
    Boolean,
    /// One of the listed strings, exactly.
    OneOf(&'static [&'static str]),
}

/// One configuration setting: a property in [`BROKER_NS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setting {
    pub property: &'static str,
    pub kind: SettingKind,
}

impl Setting {
    const fn new(property: &'static str, kind: SettingKind) -> Self {
        Self { property, kind }
    }

    /// The property's full IRI.
    pub fn iri(&self) -> String {
        format!("{BROKER_NS}{}", self.property)
    }

    /// Check `value` against [`Self::kind`]; the error is the reason it does not fit.
    pub fn check(&self, value: &str) -> Result<(), String> {
        match self.kind {
            SettingKind::Text => Ok(()),
            SettingKind::PositiveInteger => parse_positive_integer(value)
                .map(drop)
                .ok_or_else(|| "expected a positive integer".to_string()),
            SettingKind::Boolean => parse_boolean(value)
                .map(drop)
                .ok_or_else(|| BOOLEAN_REASON.to_string()),
            SettingKind::OneOf(allowed) if allowed.contains(&value) => Ok(()),
            SettingKind::OneOf(allowed) => Err(format!("expected one of {}", allowed.join(", "))),
        }
    }
}

fn parse_positive_integer(value: &str) -> Option<usize> {
    value.trim().parse::<usize>().ok().filter(|n| *n > 0)
}

/// The `xsd:boolean` lexical forms.
fn parse_boolean(value: &str) -> Option<bool> {
    match value.trim() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

/// The values of `broker:policyFilterUnmappableConstraintAction`.
pub const UNMAPPABLE_CONSTRAINT_ACTIONS: &[&str] = &["skip", "drop_policy", "hide_dataset"];
/// The values of `broker:policyFilterNoPolicyVisibility`.
pub const NO_POLICY_VISIBILITIES: &[&str] = &["open", "closed"];

pub const HTTP_API_ADDR: Setting = Setting::new("httpApiAddr", SettingKind::Text);
pub const CRAWL_INTERVAL_SECS: Setting =
    Setting::new("crawlIntervalSecs", SettingKind::PositiveInteger);
pub const CRAWL_TIMEOUT_MS: Setting = Setting::new("crawlTimeoutMs", SettingKind::PositiveInteger);
pub const CRAWL_CONCURRENCY: Setting =
    Setting::new("crawlConcurrency", SettingKind::PositiveInteger);
pub const CRAWL_MAX_RESPONSE_BYTES: Setting =
    Setting::new("crawlMaxResponseBytes", SettingKind::PositiveInteger);
pub const CATALOG_MAX_AGE_SECS: Setting =
    Setting::new("catalogMaxAgeSecs", SettingKind::PositiveInteger);
pub const OAUTH2_JWKS_URI: Setting = Setting::new("oauth2JwksUri", SettingKind::Text);
pub const OAUTH2_ISSUER: Setting = Setting::new("oauth2Issuer", SettingKind::Text);
pub const OAUTH2_AUDIENCE: Setting = Setting::new("oauth2Audience", SettingKind::Text);
pub const OAUTH2_REQUIRED_SCOPE: Setting = Setting::new("oauth2RequiredScope", SettingKind::Text);
pub const SPARQL_QUERY_TIMEOUT_MS: Setting =
    Setting::new("sparqlQueryTimeoutMs", SettingKind::PositiveInteger);
pub const SPARQL_MAX_ROWS: Setting = Setting::new("sparqlMaxRows", SettingKind::PositiveInteger);
pub const SPARQL_MAX_CONCURRENT: Setting =
    Setting::new("sparqlMaxConcurrent", SettingKind::PositiveInteger);
pub const SHUTDOWN_DELAY_SECS: Setting =
    Setting::new("shutdownDelaySecs", SettingKind::PositiveInteger);
pub const POLICY_FILTER_UNMAPPABLE_CONSTRAINT_ACTION: Setting = Setting::new(
    "policyFilterUnmappableConstraintAction",
    SettingKind::OneOf(UNMAPPABLE_CONSTRAINT_ACTIONS),
);
pub const POLICY_FILTER_NO_POLICY_VISIBILITY: Setting = Setting::new(
    "policyFilterNoPolicyVisibility",
    SettingKind::OneOf(NO_POLICY_VISIBILITIES),
);
pub const POLICY_FILTER_RUN_WHEN_OAUTH2_DISABLED: Setting =
    Setting::new("policyFilterRunWhenOauth2Disabled", SettingKind::Boolean);

/// Every setting this broker reads, in `docs/configuration.md`'s order.
pub const ALL_SETTINGS: &[Setting] = &[
    HTTP_API_ADDR,
    CRAWL_INTERVAL_SECS,
    CRAWL_TIMEOUT_MS,
    CRAWL_CONCURRENCY,
    CRAWL_MAX_RESPONSE_BYTES,
    CATALOG_MAX_AGE_SECS,
    OAUTH2_JWKS_URI,
    OAUTH2_ISSUER,
    OAUTH2_AUDIENCE,
    OAUTH2_REQUIRED_SCOPE,
    SPARQL_QUERY_TIMEOUT_MS,
    SPARQL_MAX_ROWS,
    SPARQL_MAX_CONCURRENT,
    POLICY_FILTER_UNMAPPABLE_CONSTRAINT_ACTION,
    POLICY_FILTER_NO_POLICY_VISIBILITY,
    POLICY_FILTER_RUN_WHEN_OAUTH2_DISABLED,
    SHUTDOWN_DELAY_SECS,
];

/// The settings that only matter when there is a participant to crawl.
const CRAWLER_SETTINGS: &[Setting] = &[
    CRAWL_INTERVAL_SECS,
    CRAWL_TIMEOUT_MS,
    CRAWL_CONCURRENCY,
    CRAWL_MAX_RESPONSE_BYTES,
    CATALOG_MAX_AGE_SECS,
];

/// The `broker:` classes this broker reads.
const KNOWN_CLASSES: &[&str] = &["BrokerConfig", "Participant", "Holder"];

/// Why a value is not a boolean.
const BOOLEAN_REASON: &str = "expected true, false, 1 or 0";

/// How error messages name the `broker:BrokerConfig` resource.
const CONFIG_RESOURCE: &str = "the broker:BrokerConfig resource";

/// The crawl interval when `broker:crawlIntervalSecs` is unset.
pub const DEFAULT_CRAWL_INTERVAL_SECS: u64 = 300;

/// `broker:BrokerConfig` -> `broker:Participant`, any number of times.
pub const PARTICIPANT_LINK: &str = "participant";
/// `broker:BrokerConfig` -> `broker:Holder`, at most once.
pub const HOLDER_LINK: &str = "holder";

/// The properties of a `broker:Participant`.
pub const PARTICIPANT_ID: &str = "participantId";
pub const PARTICIPANT_NAME: &str = "participantName";
pub const CATALOG_REQUEST_URL: &str = "catalogRequestUrl";
pub const CREDENTIAL_PROTOCOL: &str = "credentialProtocol";
pub const PROVIDER_DID: &str = "providerDid";
pub const OID4VP_RESPONSE_URI: &str = "oid4vpResponseUri";
const PARTICIPANT_PROPERTIES: &[&str] = &[
    PARTICIPANT_ID,
    PARTICIPANT_NAME,
    CATALOG_REQUEST_URL,
    CREDENTIAL_PROTOCOL,
    PROVIDER_DID,
    OID4VP_RESPONSE_URI,
];

/// The properties of the `broker:Holder`.
pub const OWN_DID_HOST: &str = "ownDidHost";
pub const INSECURE_HTTP: &str = "insecureHttp";
pub const CREDENTIAL_JWS_FILE: &str = "credentialJwsFile";
pub const REQUIRED_SCOPE: &str = "requiredScope";
const HOLDER_PROPERTIES: &[&str] = &[
    OWN_DID_HOST,
    INSECURE_HTTP,
    CREDENTIAL_JWS_FILE,
    REQUIRED_SCOPE,
];

#[derive(Debug, thiserror::Error)]
pub enum BrokerConfigError {
    #[error(transparent)]
    Store(#[from] ConfigStoreError),
    #[error("the config graph holds {0} broker:BrokerConfig resources; expected at most one")]
    MultipleConfigResources(usize),
    #[error("broker:{property} has {count} values on {resource}; expected one")]
    MultipleValues {
        resource: String,
        property: String,
        count: usize,
    },
    #[error("{resource} has broker:{property}, which this broker does not know")]
    UnknownProperty { resource: String, property: String },
    #[error(
        "{resource} uses broker:{term}, but is neither the broker:BrokerConfig resource nor a \
         participant or holder linked from it"
    )]
    Unattached { resource: String, term: String },
    #[error("{resource} is typed broker:{class}, which this broker does not know")]
    UnknownClass { resource: String, class: String },
    #[error("{resource} has no broker:{property}, which is required")]
    MissingProperty { resource: String, property: String },
    #[error("broker:{property} on {resource} is {value:?}: {reason}")]
    InvalidValue {
        resource: String,
        property: String,
        value: String,
        reason: String,
    },
    #[error("broker:{property} must point to a resource (an IRI or a blank node), not {value}")]
    NotAResource { property: String, value: String },
    #[error("{resource}, linked with broker:{property}, is not a broker:{expected}")]
    WrongType {
        resource: String,
        property: String,
        expected: String,
    },
    #[error("{resource} is a broker:{class}, but no broker:{property} links to it")]
    UnlinkedResource {
        resource: String,
        class: String,
        property: String,
    },
    #[error("invalid crawler configuration: {0}")]
    Crawler(#[from] crawler::ConfigError),
    #[error("{CONFIG_STORE_PATH_ENV}={0:?} is not a valid URL: {1}")]
    InvalidUrl(String, String),
    #[error(
        "{CONFIG_STORE_PATH_ENV}={0:?} uses an unsupported URL scheme (expected file or https)"
    )]
    UnsupportedScheme(String),
    #[error(
        "{CONFIG_STORE_PATH_ENV}={0:?} is plain http to something other than a loopback address; \
         the config decides where the crawler sends its credential, so fetch it over https"
    )]
    InsecureRemote(String),
    #[error("failed to read {location}: {source}")]
    Read {
        location: String,
        source: std::io::Error,
    },
    #[error("failed to fetch {location}: {source}")]
    Fetch {
        location: String,
        source: reqwest::Error,
    },
    #[error("failed to parse the Turtle at {location}: {reason}")]
    Parse { location: String, reason: String },
    #[error("failed to query the config graph: {0}")]
    Query(String),
}

/// Where `CONFIG_STORE_PATH` points - see the module doc.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigLocation {
    /// A local directory (a `contreforts-config` datadir) or Turtle file.
    Local(PathBuf),
    /// An `http(s)://` Turtle document.
    Remote(Url),
}

impl ConfigLocation {
    /// Parse a `CONFIG_STORE_PATH` value. Anything without `://` is a plain path; `file://`
    /// URLs become paths; `https` URLs, and `http` ones to a loopback host, stay URLs; any other
    /// URL is rejected.
    pub fn parse(raw: &str) -> Result<Self, BrokerConfigError> {
        if !raw.contains("://") {
            return Ok(Self::Local(PathBuf::from(raw)));
        }
        let url = Url::parse(raw)
            .map_err(|err| BrokerConfigError::InvalidUrl(raw.to_string(), err.to_string()))?;
        match url.scheme() {
            // Plain http could be rewritten in transit, and the config
            // decides where the crawler sends its credential: only this
            // machine is trusted over it.
            "http" | "https" if remote_allowed(&url) => Ok(Self::Remote(url)),
            "http" => Err(BrokerConfigError::InsecureRemote(redacted(&url))),
            "file" => url.to_file_path().map(Self::Local).map_err(|()| {
                BrokerConfigError::InvalidUrl(raw.to_string(), "not a local file path".to_string())
            }),
            _ => Err(BrokerConfigError::UnsupportedScheme(raw.to_string())),
        }
    }
}

/// Whether a config may be fetched from, or a credential sent to, `url`:
/// over https, or over plain http to a loopback address. A host name, even
/// `localhost`, is not trusted as loopback: where it goes is up to the
/// resolver.
fn remote_allowed(url: &Url) -> bool {
    crawler::remote_allowed(url)
}

/// The client that fetches a remote config: it follows a redirect only to a
/// location `CONFIG_STORE_PATH` could name itself, and reaches a loopback
/// address directly rather than through a proxy from the environment.
fn config_client(url: &Url) -> reqwest::Result<reqwest::Client> {
    let redirects = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 10 {
            attempt.error("too many redirects")
        } else if remote_allowed(attempt.url()) {
            attempt.follow()
        } else {
            let target = redacted(attempt.url());
            attempt.error(format!(
                "refused a redirect to {target}: a config is fetched over https, or plain http \
                 to a loopback address"
            ))
        }
    });
    let builder = reqwest::Client::builder().redirect(redirects);
    if url.scheme() == "http" {
        builder.no_proxy().build()
    } else {
        builder.build()
    }
}

/// `url` without any user name or password, for messages and logs.
fn redacted(url: &Url) -> String {
    let mut url = url.clone();
    let _ = url.set_password(None);
    let _ = url.set_username("");
    url.to_string()
}

impl std::fmt::Display for ConfigLocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Local(path) => write!(f, "{}", path.display()),
            Self::Remote(url) => write!(f, "{}", redacted(url)),
        }
    }
}

/// The settings read from the Turtle file, keyed by [`Setting::property`].
#[derive(Debug, Clone, Default)]
pub struct BrokerSettings {
    values: BTreeMap<String, String>,
    /// The participant registry and holder; `None` when the config lists no participant.
    crawler: Option<ParticipantsConfig>,
    /// Where the values came from. `None` when no config was read.
    source: Option<ConfigLocation>,
}

impl BrokerSettings {
    /// Resolve `CONFIG_STORE_PATH` (see the module doc) and read the config it names, if
    /// there is one. `http` is used only for an `http(s)://` location.
    pub async fn load() -> Result<Self, BrokerConfigError> {
        let raw = std::env::var(CONFIG_STORE_PATH_ENV)
            .ok()
            .filter(|v| !v.is_empty());

        let location = match raw {
            Some(raw) => ConfigLocation::parse(&raw)?,
            None => match ConfigStoreConfig::per_user_default() {
                Ok(path)
                    if path.join(CONFIG_STORE_DIR).is_dir()
                        || path.join(CONFIG_GRAPH_FILE).is_file() =>
                {
                    ConfigLocation::Local(path)
                }
                Ok(path) => {
                    tracing::info!(
                        path = %path.display(),
                        "nothing in the default config store and \
                         {CONFIG_STORE_PATH_ENV} is unset; using built-in defaults"
                    );
                    return Ok(Self::default());
                }
                Err(err) => {
                    tracing::info!(
                        error = %err,
                        "no default config store location and {CONFIG_STORE_PATH_ENV} is unset; \
                         using built-in defaults"
                    );
                    return Ok(Self::default());
                }
            },
        };

        let mut settings = Self::from_location(&location).await?;
        tracing::info!(
            location = %location,
            settings = settings.values.len(),
            "loaded broker configuration"
        );
        settings.source = Some(location);
        Ok(settings)
    }

    /// Read the config at `location`: a datadir, a local Turtle file, or a remote Turtle
    /// document. A datadir with a `store/` is opened with [`ConfigStore::open`]. Without one, its
    /// `config_graph.ttl` is read as a Turtle file: opening it would import the file in a store
    /// that nobody asked for. A missing or unparsable file is an error.
    pub async fn from_location(location: &ConfigLocation) -> Result<Self, BrokerConfigError> {
        match location {
            ConfigLocation::Local(path) => {
                if path.join(CONFIG_STORE_DIR).is_dir() {
                    return Self::from_datadir(path);
                }
                let file = if path.is_dir() {
                    path.join(CONFIG_GRAPH_FILE)
                } else {
                    path.clone()
                };
                let turtle = std::fs::read(&file).map_err(|source| BrokerConfigError::Read {
                    location: file.display().to_string(),
                    source,
                })?;
                let base = std::path::absolute(&file)
                    .ok()
                    .and_then(|abs| Url::from_file_path(abs).ok());
                Self::from_turtle(
                    &turtle,
                    base.as_ref().map(Url::as_str),
                    &file.display().to_string(),
                )
            }
            ConfigLocation::Remote(url) => {
                let fetch = |source| BrokerConfigError::Fetch {
                    location: location.to_string(),
                    source,
                };
                if !remote_allowed(url) {
                    return Err(BrokerConfigError::InsecureRemote(redacted(url)));
                }
                let turtle = config_client(url)
                    .map_err(fetch)?
                    .get(url.clone())
                    .header(reqwest::header::ACCEPT, "text/turtle")
                    .send()
                    .await
                    .and_then(reqwest::Response::error_for_status)
                    .map_err(fetch)?
                    .bytes()
                    .await
                    .map_err(fetch)?;
                Self::from_turtle(&turtle, Some(url.as_str()), &location.to_string())
            }
        }
    }

    /// Read the store of a `contreforts-config` datadir. It is closed again at once: one program
    /// at a time can have it open.
    fn from_datadir(path: &Path) -> Result<Self, BrokerConfigError> {
        Self::from_store(&ConfigStore::open(path)?)
    }

    /// Read a standalone Turtle document as the config graph.
    pub fn from_turtle(
        turtle: &[u8],
        base_iri: Option<&str>,
        location: &str,
    ) -> Result<Self, BrokerConfigError> {
        let parse = |reason: String| BrokerConfigError::Parse {
            location: location.to_string(),
            reason,
        };
        let store = Store::new();
        let graph = NamedNode::new(CONFIG_GRAPH).expect("CONFIG_GRAPH is a valid IRI");
        let mut parser = RdfParser::from_format(RdfFormat::Turtle)
            .with_default_graph(GraphName::NamedNode(graph));
        if let Some(base) = base_iri {
            parser = parser
                .with_base_iri(base)
                .map_err(|err| parse(err.to_string()))?;
        }
        store
            .load_from_reader(parser, turtle)
            .map_err(|err| parse(err.to_string()))?;
        Self::from_graph(&store)
    }

    /// Read the `broker:BrokerConfig` resource from a `contreforts-config` store.
    pub fn from_store(store: &ConfigStore) -> Result<Self, BrokerConfigError> {
        Self::from_graph(store.inner())
    }

    /// Read the `broker:BrokerConfig` resource, and the participants and holder it links to,
    /// from `store`'s [`CONFIG_GRAPH`]. For a program that embeds the broker and has the
    /// configuration open itself.
    pub fn from_graph(store: &Store) -> Result<Self, BrokerConfigError> {
        let graph = ConfigGraph::new(store);
        graph.reject_unknown_classes()?;
        let mut configs = graph.subjects_of_type("BrokerConfig")?;
        if configs.len() > 1 {
            return Err(BrokerConfigError::MultipleConfigResources(configs.len()));
        }
        let Some(config) = configs.pop() else {
            graph.reject_unattached(&[])?;
            return Ok(Self::default());
        };

        let resource = CONFIG_RESOURCE.to_string();
        let mut properties = graph.properties(&config)?;
        let participants = properties.remove(PARTICIPANT_LINK).unwrap_or_default();
        let holders = properties.remove(HOLDER_LINK).unwrap_or_default();
        let known: Vec<&str> = ALL_SETTINGS.iter().map(|s| s.property).collect();
        let values = single_values(&resource, properties, &known)?
            .into_iter()
            .map(|(property, term)| match term {
                Term::BlankNode(node) => Err(BrokerConfigError::InvalidValue {
                    resource: resource.clone(),
                    property,
                    value: node.to_string(),
                    reason: "expected a literal or an IRI".to_string(),
                }),
                term => Ok((property, term_value(&term))),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut settings = Self::from_values(values)?;
        settings.crawler =
            settings.read_crawler(&graph, &resource, participants.clone(), holders.clone())?;

        // Every `broker:` triple must have been read above; one on any other subject would
        // otherwise be ignored without a word.
        let mut attached = vec![Term::from(config)];
        attached.extend(participants);
        attached.extend(holders);
        graph.reject_unattached(&attached)?;
        Ok(settings)
    }

    /// Build the crawler config from the resources `broker:BrokerConfig` links to. `None` when
    /// it lists no participant: there is nothing to crawl.
    fn read_crawler(
        &self,
        graph: &ConfigGraph<'_>,
        resource: &str,
        participants: Vec<Term>,
        holders: Vec<Term>,
    ) -> Result<Option<ParticipantsConfig>, BrokerConfigError> {
        reject_unlinked(graph, &participants, "Participant", PARTICIPANT_LINK)?;
        reject_unlinked(graph, &holders, "Holder", HOLDER_LINK)?;
        if holders.len() > 1 {
            return Err(BrokerConfigError::MultipleValues {
                resource: resource.to_string(),
                property: HOLDER_LINK.to_string(),
                count: holders.len(),
            });
        }
        // Read the holder even when there is no participant, so a bad one is still an error.
        let holder = match holders.into_iter().next() {
            Some(term) => Some(read_holder(
                graph,
                &linked(graph, term, HOLDER_LINK, "Holder")?,
            )?),
            None => None,
        };
        if participants.is_empty() {
            let inert: Vec<&str> = CRAWLER_SETTINGS
                .iter()
                .filter(|setting| self.get(**setting).is_some())
                .map(|setting| setting.property)
                .chain(holder.as_ref().map(|_| HOLDER_LINK))
                .collect();
            if !inert.is_empty() {
                tracing::warn!(
                    properties = ?inert,
                    "crawler properties are set but no broker:participant is; the crawler \
                     stays off and they have no effect"
                );
            }
            return Ok(None);
        }

        let mut entries = participants
            .into_iter()
            .map(|term| {
                let node = linked(graph, term, PARTICIPANT_LINK, "Participant")?;
                read_participant(graph, &node)
            })
            .collect::<Result<Vec<_>, _>>()?;
        // The graph has no order; sort so logs and crawl order are stable.
        entries.sort_by(|a, b| a.id.cmp(&b.id));

        let interval_secs = self
            .positive_integer(CRAWL_INTERVAL_SECS)
            .map_or(DEFAULT_CRAWL_INTERVAL_SECS, |secs| secs as u64);
        Ok(Some(ParticipantsConfig::new(
            interval_secs,
            entries,
            holder,
        )?))
    }

    /// Build from already-read values, keyed by [`Setting::property`]. A property this broker
    /// doesn't know, or a value that doesn't fit its [`SettingKind`], is an error.
    pub fn from_values(
        values: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Self, BrokerConfigError> {
        let values: BTreeMap<String, String> = values.into_iter().collect();
        // A `BTreeMap`, so that with several bad values the same one is reported every time.
        for (property, value) in &values {
            let resource = || CONFIG_RESOURCE.to_string();
            let setting = ALL_SETTINGS
                .iter()
                .find(|s| s.property == property)
                .ok_or_else(|| BrokerConfigError::UnknownProperty {
                    resource: resource(),
                    property: property.clone(),
                })?;
            setting
                .check(value)
                .map_err(|reason| BrokerConfigError::InvalidValue {
                    resource: resource(),
                    property: property.clone(),
                    value: value.clone(),
                    reason,
                })?;
        }
        Ok(Self {
            values,
            crawler: None,
            source: None,
        })
    }

    /// The participant registry and holder identity, or `None` when the config lists no
    /// `broker:participant` - see the module doc.
    pub fn crawler(&self) -> Option<&ParticipantsConfig> {
        self.crawler.as_ref()
    }

    /// `setting`'s value, or `None` when the config graph doesn't set it.
    pub fn get(&self, setting: Setting) -> Option<String> {
        self.values.get(setting.property).cloned()
    }

    /// `setting` as a positive integer; `None` when unset. The value was checked when it was
    /// read, so `None` also covers asking for a setting of another [`SettingKind`].
    pub fn positive_integer(&self, setting: Setting) -> Option<usize> {
        parse_positive_integer(self.values.get(setting.property)?)
    }

    /// `setting` as a boolean; `None` when unset. The value was checked when it was read, so
    /// `None` also covers asking for a setting of another [`SettingKind`].
    pub fn boolean(&self, setting: Setting) -> Option<bool> {
        parse_boolean(self.values.get(setting.property)?)
    }

    /// Where the values were read from, if anywhere.
    pub fn source(&self) -> Option<&ConfigLocation> {
        self.source.as_ref()
    }
}

/// Read access to the triples of the config graph.
struct ConfigGraph<'a> {
    store: &'a Store,
    graph: NamedNode,
}

impl<'a> ConfigGraph<'a> {
    fn new(store: &'a Store) -> Self {
        Self {
            store,
            graph: NamedNode::new(CONFIG_GRAPH).expect("CONFIG_GRAPH is a valid IRI"),
        }
    }

    fn graph_name(&self) -> GraphNameRef<'_> {
        GraphNameRef::NamedNode(self.graph.as_ref())
    }

    /// Every subject typed `broker:<class>`.
    fn subjects_of_type(&self, class: &str) -> Result<Vec<NamedOrBlankNode>, BrokerConfigError> {
        let class = broker_node(class);
        self.store
            .quads_for_pattern(
                None,
                Some(rdf::TYPE),
                Some(class.as_ref().into()),
                Some(self.graph_name()),
            )
            .map(|quad| {
                quad.map(|quad| quad.subject)
                    .map_err(|err| BrokerConfigError::Query(err.to_string()))
            })
            .collect()
    }

    fn has_type(&self, subject: &NamedOrBlankNode, class: &str) -> Result<bool, BrokerConfigError> {
        let class = broker_node(class);
        match self
            .store
            .quads_for_pattern(
                Some(subject.as_ref()),
                Some(rdf::TYPE),
                Some(class.as_ref().into()),
                Some(self.graph_name()),
            )
            .next()
        {
            Some(Err(err)) => Err(BrokerConfigError::Query(err.to_string())),
            found => Ok(found.is_some()),
        }
    }

    /// Fail on an `rdf:type broker:<class>` this broker does not read.
    fn reject_unknown_classes(&self) -> Result<(), BrokerConfigError> {
        for quad in
            self.store
                .quads_for_pattern(None, Some(rdf::TYPE), None, Some(self.graph_name()))
        {
            let quad = quad.map_err(|err| BrokerConfigError::Query(err.to_string()))?;
            let Term::NamedNode(class) = &quad.object else {
                continue;
            };
            if let Some(local) = class.as_str().strip_prefix(BROKER_NS)
                && !KNOWN_CLASSES.contains(&local)
            {
                return Err(BrokerConfigError::UnknownClass {
                    resource: describe(self, &quad.subject),
                    class: local.to_string(),
                });
            }
        }
        Ok(())
    }

    /// Fail on a subject outside `attached` that has a `broker:` property or class.
    fn reject_unattached(&self, attached: &[Term]) -> Result<(), BrokerConfigError> {
        for quad in self
            .store
            .quads_for_pattern(None, None, None, Some(self.graph_name()))
        {
            let quad = quad.map_err(|err| BrokerConfigError::Query(err.to_string()))?;
            let term = match (
                quad.predicate.as_str().strip_prefix(BROKER_NS),
                &quad.object,
            ) {
                (Some(local), _) => local.to_string(),
                (None, Term::NamedNode(class)) if quad.predicate == rdf::TYPE => {
                    match class.as_str().strip_prefix(BROKER_NS) {
                        Some(local) => local.to_string(),
                        None => continue,
                    }
                }
                _ => continue,
            };
            if !attached.contains(&Term::from(quad.subject.clone())) {
                return Err(BrokerConfigError::Unattached {
                    resource: describe(self, &quad.subject),
                    term,
                });
            }
        }
        Ok(())
    }

    /// `subject`'s `broker:` properties, keyed by local name, with every value of each.
    fn properties(
        &self,
        subject: &NamedOrBlankNode,
    ) -> Result<BTreeMap<String, Vec<Term>>, BrokerConfigError> {
        let mut found: BTreeMap<String, Vec<Term>> = BTreeMap::new();
        for quad in self.store.quads_for_pattern(
            Some(subject.as_ref()),
            None,
            None,
            Some(self.graph_name()),
        ) {
            let quad = quad.map_err(|err| BrokerConfigError::Query(err.to_string()))?;
            if let Some(local) = quad.predicate.as_str().strip_prefix(BROKER_NS) {
                found
                    .entry(local.to_string())
                    .or_default()
                    .push(quad.object);
            }
        }
        Ok(found)
    }
}

fn broker_node(local: &str) -> NamedNode {
    NamedNode::new(format!("{BROKER_NS}{local}")).expect("broker: IRIs are valid")
}

/// A term's value as a setting string: a literal's lexical form, an IRI's text.
fn term_value(term: &Term) -> String {
    match term {
        Term::Literal(literal) => literal.value().to_string(),
        Term::NamedNode(node) => node.as_str().to_string(),
        other => other.to_string(),
    }
}

/// How a resource is named in an error message: its IRI, or for a blank node its
/// `broker:participantId` when it has one.
fn describe(graph: &ConfigGraph<'_>, node: &NamedOrBlankNode) -> String {
    match node {
        NamedOrBlankNode::NamedNode(node) => format!("<{}>", node.as_str()),
        NamedOrBlankNode::BlankNode(_) => {
            let id = graph.properties(node).ok().and_then(|mut properties| {
                match properties.remove(PARTICIPANT_ID)?.as_slice() {
                    [Term::Literal(literal)] => Some(literal.value().to_string()),
                    _ => None,
                }
            });
            match id {
                Some(id) => format!("(blank node with broker:{PARTICIPANT_ID} {id:?})"),
                None => "(blank node)".to_string(),
            }
        }
    }
}

/// Fail on a `broker:<class>` resource that no `broker:<property>` link in `linked` points to:
/// it was meant to be configured, but would be silently ignored.
fn reject_unlinked(
    graph: &ConfigGraph<'_>,
    linked: &[Term],
    class: &str,
    property: &str,
) -> Result<(), BrokerConfigError> {
    for subject in graph.subjects_of_type(class)? {
        if !linked.contains(&Term::from(subject.clone())) {
            return Err(BrokerConfigError::UnlinkedResource {
                resource: describe(graph, &subject),
                class: class.to_string(),
                property: property.to_string(),
            });
        }
    }
    Ok(())
}

/// Reject a property not in `known`, and a known one with more than one value.
fn single_values(
    resource: &str,
    properties: BTreeMap<String, Vec<Term>>,
    known: &[&str],
) -> Result<BTreeMap<String, Term>, BrokerConfigError> {
    properties
        .into_iter()
        .map(|(property, mut terms)| {
            if !known.contains(&property.as_str()) {
                return Err(BrokerConfigError::UnknownProperty {
                    resource: resource.to_string(),
                    property,
                });
            }
            if terms.len() > 1 {
                return Err(BrokerConfigError::MultipleValues {
                    resource: resource.to_string(),
                    property,
                    count: terms.len(),
                });
            }
            Ok((property, terms.pop().expect("one value")))
        })
        .collect()
}

/// The resource a `broker:<property>` link points to, checked to be a `broker:<class>`.
fn linked(
    graph: &ConfigGraph<'_>,
    term: Term,
    property: &str,
    class: &str,
) -> Result<NamedOrBlankNode, BrokerConfigError> {
    let node = match term {
        Term::NamedNode(node) => NamedOrBlankNode::NamedNode(node),
        Term::BlankNode(node) => NamedOrBlankNode::BlankNode(node),
        other => {
            return Err(BrokerConfigError::NotAResource {
                property: property.to_string(),
                value: other.to_string(),
            });
        }
    };
    if !graph.has_type(&node, class)? {
        return Err(BrokerConfigError::WrongType {
            resource: describe(graph, &node),
            property: property.to_string(),
            expected: class.to_string(),
        });
    }
    Ok(node)
}

/// A resource's known, single-valued `broker:` properties.
struct Properties {
    resource: String,
    values: BTreeMap<String, Term>,
}

/// Properties whose value may be an IRI as well as a string literal.
const IRI_VALUED: &[&str] = &[CATALOG_REQUEST_URL, OID4VP_RESPONSE_URI];

impl Properties {
    fn read(
        graph: &ConfigGraph<'_>,
        node: &NamedOrBlankNode,
        class: &str,
        known: &[&str],
    ) -> Result<Self, BrokerConfigError> {
        let resource = format!("broker:{class} {}", describe(graph, node));
        let values = single_values(&resource, graph.properties(node)?, known)?;
        Ok(Self { resource, values })
    }

    /// `property` as a string: a literal's lexical form, or an IRI for [`IRI_VALUED`]
    /// properties. Anything else (a blank node, an IRI elsewhere) is an error.
    fn optional(&self, property: &str) -> Result<Option<String>, BrokerConfigError> {
        match self.values.get(property) {
            None => Ok(None),
            Some(Term::Literal(literal)) => Ok(Some(literal.value().to_string())),
            Some(Term::NamedNode(node)) if IRI_VALUED.contains(&property) => {
                Ok(Some(node.as_str().to_string()))
            }
            Some(other) => Err(self.invalid(
                property,
                other.to_string(),
                "expected a string literal".to_string(),
            )),
        }
    }

    /// `property` as a non-blank string.
    fn non_empty(&self, property: &str) -> Result<String, BrokerConfigError> {
        let value = self.required(property)?;
        if value.trim().is_empty() {
            return Err(self.invalid(property, value, "empty".to_string()));
        }
        Ok(value)
    }

    /// `property` as an absolute `http(s)` URL, if set. When the endpoint
    /// carries the crawler's credential (`gated`), plain http is accepted
    /// only to a loopback address, as for a remote config.
    fn optional_endpoint_url(
        &self,
        property: &str,
        gated: bool,
    ) -> Result<Option<String>, BrokerConfigError> {
        let Some(value) = self.optional(property)? else {
            return Ok(None);
        };
        match Url::parse(&value) {
            Ok(url) if gated && !remote_allowed(&url) && url.scheme() == "http" => Err(self
                .invalid(
                    property,
                    value,
                    "this endpoint receives the crawler's credential: expected https, or plain \
                     http to a loopback address"
                        .to_string(),
                )),
            Ok(url) if matches!(url.scheme(), "http" | "https") => Ok(Some(value)),
            _ => Err(self.invalid(
                property,
                value,
                "expected an absolute http or https URL".to_string(),
            )),
        }
    }

    /// `property` as a DID (`did:<method>:<method-specific id>`), if set.
    fn optional_did(&self, property: &str) -> Result<Option<String>, BrokerConfigError> {
        let Some(value) = self.optional(property)? else {
            return Ok(None);
        };
        let is_did = value
            .strip_prefix("did:")
            .and_then(|rest| rest.split_once(':'))
            .is_some_and(|(method, id)| {
                !method.is_empty()
                    && method
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                    && !id.is_empty()
            });
        if !is_did {
            return Err(self.invalid(
                property,
                value,
                "expected a DID (did:<method>:<id>)".to_string(),
            ));
        }
        Ok(Some(value))
    }

    /// Fail when `property` is set but `protocol` is not the one that reads it.
    fn only_for(
        &self,
        property: &str,
        value: &Option<String>,
        protocol: &CredentialProtocol,
        wanted: CredentialProtocol,
        wanted_name: &str,
    ) -> Result<(), BrokerConfigError> {
        match value {
            Some(value) if *protocol != wanted => Err(self.invalid(
                property,
                value.clone(),
                format!("only read when broker:{CREDENTIAL_PROTOCOL} is \"{wanted_name}\""),
            )),
            _ => Ok(()),
        }
    }

    fn required(&self, property: &str) -> Result<String, BrokerConfigError> {
        self.optional(property)?
            .ok_or_else(|| BrokerConfigError::MissingProperty {
                resource: self.resource.clone(),
                property: property.to_string(),
            })
    }

    fn invalid(&self, property: &str, value: String, reason: String) -> BrokerConfigError {
        BrokerConfigError::InvalidValue {
            resource: self.resource.clone(),
            property: property.to_string(),
            value,
            reason,
        }
    }

    /// `broker:credentialJwsFile` as a local path: a path string, or a `file:` URL written as
    /// a string or an IRI (a relative `<holder.jws>` resolves against the config's own
    /// location).
    fn credential_file(&self) -> Result<PathBuf, BrokerConfigError> {
        let property = CREDENTIAL_JWS_FILE;
        let invalid =
            |value: String, reason: &str| self.invalid(property, value, reason.to_string());
        let from_url = |raw: &str| match Url::parse(raw) {
            Ok(url) if url.scheme() == "file" => url
                .to_file_path()
                .map(Some)
                .map_err(|()| invalid(raw.to_string(), "not a local file path")),
            Ok(_) => Err(invalid(
                raw.to_string(),
                "the credential must be a local file",
            )),
            Err(_) => Ok(None),
        };
        match self.values.get(property) {
            None => Err(BrokerConfigError::MissingProperty {
                resource: self.resource.clone(),
                property: property.to_string(),
            }),
            Some(Term::Literal(literal)) => {
                let raw = literal.value();
                if raw.trim().is_empty() {
                    return Err(invalid(raw.to_string(), "empty path"));
                }
                // Only a value that says `file:` or has an authority is a URL; a plain path
                // such as `C:\holder.jws` would otherwise parse as one with scheme `c`.
                let looks_like_url = raw
                    .get(..5)
                    .is_some_and(|p| p.eq_ignore_ascii_case("file:"))
                    || raw.contains("://");
                let url_path = if looks_like_url { from_url(raw)? } else { None };
                Ok(url_path.unwrap_or_else(|| PathBuf::from(raw)))
            }
            Some(Term::NamedNode(node)) => from_url(node.as_str())?
                .ok_or_else(|| invalid(node.as_str().to_string(), "not a local file path")),
            Some(other) => Err(invalid(other.to_string(), "expected a path or a file: IRI")),
        }
    }
}

fn read_participant(
    graph: &ConfigGraph<'_>,
    node: &NamedOrBlankNode,
) -> Result<ParticipantEntry, BrokerConfigError> {
    let props = Properties::read(graph, node, "Participant", PARTICIPANT_PROPERTIES)?;
    let credential_protocol = match props.optional(CREDENTIAL_PROTOCOL)? {
        Some(raw) => raw
            .parse::<CredentialProtocol>()
            .map_err(|err| props.invalid(CREDENTIAL_PROTOCOL, raw, err.to_string()))?,
        None => CredentialProtocol::None,
    };
    let id = props.non_empty(PARTICIPANT_ID)?;
    let name = props.non_empty(PARTICIPANT_NAME)?;
    let gated = credential_protocol != CredentialProtocol::None;
    let catalog_request_url = props
        .optional_endpoint_url(CATALOG_REQUEST_URL, gated)?
        .ok_or_else(|| BrokerConfigError::MissingProperty {
            resource: props.resource.clone(),
            property: CATALOG_REQUEST_URL.to_string(),
        })?;
    let provider_did = props.optional_did(PROVIDER_DID)?;
    props.only_for(
        PROVIDER_DID,
        &provider_did,
        &credential_protocol,
        CredentialProtocol::Dcp,
        "dcp",
    )?;
    let oid4vp_response_uri = props.optional_endpoint_url(OID4VP_RESPONSE_URI, true)?;
    props.only_for(
        OID4VP_RESPONSE_URI,
        &oid4vp_response_uri,
        &credential_protocol,
        CredentialProtocol::Oid4Vp,
        "oid4vp",
    )?;
    Ok(ParticipantEntry {
        id,
        name,
        catalog_request_url,
        credential_protocol,
        provider_did,
        oid4vp_response_uri,
    })
}

fn read_holder(
    graph: &ConfigGraph<'_>,
    node: &NamedOrBlankNode,
) -> Result<HolderConfig, BrokerConfigError> {
    let props = Properties::read(graph, node, "Holder", HOLDER_PROPERTIES)?;
    let insecure_http = match props.optional(INSECURE_HTTP)? {
        None => false,
        Some(raw) => parse_boolean(&raw)
            .ok_or_else(|| props.invalid(INSECURE_HTTP, raw, BOOLEAN_REASON.to_string()))?,
    };
    let credential_jws_file = props.credential_file()?;
    Ok(HolderConfig {
        own_did_host: props.required(OWN_DID_HOST)?,
        insecure_http,
        credential_jws_file,
        required_scope: props.required(REQUIRED_SCOPE)?,
    })
}

#[cfg(test)]
mod tests {
    use contreforts_oxdb::model::{Literal, Quad};

    use super::*;

    fn store_with(ttl: &str) -> (tempfile::TempDir, ConfigStore) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config_graph.ttl"), ttl).unwrap();
        let store = ConfigStore::open(dir.path()).unwrap();
        (dir, store)
    }

    #[test]
    fn reads_every_setting_from_the_example_ttl() {
        let example = include_str!("../../../docs/examples/config_graph.ttl");
        let (_dir, store) = store_with(example);
        let settings = BrokerSettings::from_store(&store).unwrap();
        for setting in ALL_SETTINGS {
            assert!(
                settings.get(*setting).is_some(),
                "docs/examples/config_graph.ttl is missing broker:{}",
                setting.property
            );
        }
        assert_eq!(
            settings.get(HTTP_API_ADDR).as_deref(),
            Some("127.0.0.1:8080")
        );
        assert_eq!(settings.positive_integer(SPARQL_MAX_ROWS), Some(10_000));
        assert_eq!(settings.positive_integer(CRAWL_CONCURRENCY), Some(8));
        assert_eq!(
            settings
                .get(POLICY_FILTER_RUN_WHEN_OAUTH2_DISABLED)
                .as_deref(),
            Some("true")
        );

        let crawler = settings.crawler().expect("the example lists participants");
        assert_eq!(crawler.interval_secs, 300);
        let ids: Vec<_> = crawler.participants.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "gated-participant",
                "oid4vp-gated-participant",
                "participant-a"
            ]
        );
        let dcp = &crawler.participants[0];
        assert_eq!(dcp.credential_protocol, CredentialProtocol::Dcp);
        assert_eq!(
            dcp.provider_did.as_deref(),
            Some("did:web:localhost%3A19002:dsp")
        );
        let oid4vp = &crawler.participants[1];
        assert_eq!(oid4vp.credential_protocol, CredentialProtocol::Oid4Vp);
        assert_eq!(
            oid4vp.oid4vp_response_uri.as_deref(),
            Some("http://127.0.0.1:19003/oid4vp/response")
        );
        let open = &crawler.participants[2];
        assert_eq!(open.name, "Participant A");
        assert_eq!(open.credential_protocol, CredentialProtocol::None);
        let holder = crawler.holder.as_ref().expect("the example has a holder");
        assert_eq!(holder.own_did_host, "localhost:19100");
        assert!(holder.insecure_http);
        assert_eq!(
            holder.credential_jws_file,
            PathBuf::from("/etc/ds-catalog-broker/holder-credential.jws")
        );
    }

    const PREFIX: &str =
        "@prefix broker: <https://catalog-broker.ds-labs.org/ontologies/config#> .\n";

    fn crawler_from(ttl: &str) -> Result<Option<ParticipantsConfig>, BrokerConfigError> {
        BrokerSettings::from_turtle(format!("{PREFIX}{ttl}").as_bytes(), None, "test")
            .map(|settings| settings.crawler().cloned())
    }

    const OPEN_PARTICIPANT: &str = "<urn:p> a broker:Participant ; broker:participantId \"p\" ; \
         broker:participantName \"P\" ; broker:catalogRequestUrl \"http://127.0.0.1:1/c\" .\n";

    #[test]
    fn no_participant_means_no_crawler() {
        let crawler =
            crawler_from("<urn:c> a broker:BrokerConfig ; broker:crawlIntervalSecs 5 .\n").unwrap();
        assert!(crawler.is_none());
    }

    #[test]
    fn reads_a_participant_with_the_default_interval_and_no_holder() {
        let crawler = crawler_from(&format!(
            "<urn:c> a broker:BrokerConfig ; broker:participant <urn:p> .\n{OPEN_PARTICIPANT}"
        ))
        .unwrap()
        .unwrap();
        assert_eq!(crawler.interval_secs, DEFAULT_CRAWL_INTERVAL_SECS);
        assert_eq!(crawler.participants.len(), 1);
        assert_eq!(crawler.participants[0].id, "p");
        assert!(crawler.holder.is_none());
    }

    #[test]
    fn reads_blank_node_participants_and_holder() {
        let crawler = crawler_from(
            "<urn:c> a broker:BrokerConfig ; broker:crawlIntervalSecs 5 ;\n\
             broker:participant [ a broker:Participant ; broker:participantId \"p\" ;\n\
               broker:participantName \"P\" ; broker:catalogRequestUrl \"https://h/c\" ;\n\
               broker:credentialProtocol \"dcp\" ; broker:providerDid \"did:web:h\" ] ;\n\
             broker:holder [ a broker:Holder ; broker:ownDidHost \"h\" ;\n\
               broker:credentialJwsFile <file:///run/secrets/holder.jws> ;\n\
               broker:requiredScope \"s\" ] .\n",
        )
        .unwrap()
        .unwrap();
        assert_eq!(crawler.interval_secs, 5);
        assert_eq!(
            crawler.participants[0].credential_protocol,
            CredentialProtocol::Dcp
        );
        let holder = crawler.holder.unwrap();
        assert!(!holder.insecure_http);
        assert_eq!(
            holder.credential_jws_file,
            PathBuf::from("/run/secrets/holder.jws")
        );
    }

    #[test]
    fn a_missing_required_participant_property_is_an_error() {
        let err = crawler_from(
            "<urn:c> a broker:BrokerConfig ; broker:participant <urn:p> .\n\
             <urn:p> a broker:Participant ; broker:participantId \"p\" ;\n\
               broker:participantName \"P\" .\n",
        )
        .unwrap_err();
        assert!(
            matches!(&err, BrokerConfigError::MissingProperty { property, .. } if property == CATALOG_REQUEST_URL),
            "{err}"
        );
    }

    #[test]
    fn a_link_to_an_untyped_resource_is_an_error() {
        let err = crawler_from(
            "<urn:c> a broker:BrokerConfig ; broker:participant <urn:p> .\n\
             <urn:p> broker:participantId \"p\" .\n",
        )
        .unwrap_err();
        assert!(matches!(err, BrokerConfigError::WrongType { .. }), "{err}");
    }

    #[test]
    fn a_literal_participant_link_is_an_error() {
        let err = crawler_from("<urn:c> a broker:BrokerConfig ; broker:participant \"p\" .\n")
            .unwrap_err();
        assert!(
            matches!(err, BrokerConfigError::NotAResource { .. }),
            "{err}"
        );
    }

    #[test]
    fn an_unknown_credential_protocol_is_an_error() {
        let err = crawler_from(
            "<urn:c> a broker:BrokerConfig ; broker:participant <urn:p> .\n\
             <urn:p> a broker:Participant ; broker:participantId \"p\" ;\n\
               broker:participantName \"P\" ; broker:catalogRequestUrl \"http://h/c\" ;\n\
               broker:credentialProtocol \"oauth\" .\n",
        )
        .unwrap_err();
        assert!(
            matches!(&err, BrokerConfigError::InvalidValue { property, .. } if property == CREDENTIAL_PROTOCOL),
            "{err}"
        );
    }

    #[test]
    fn a_gated_participant_without_a_holder_is_an_error() {
        let err = crawler_from(
            "<urn:c> a broker:BrokerConfig ; broker:participant <urn:p> .\n\
             <urn:p> a broker:Participant ; broker:participantId \"p\" ;\n\
               broker:participantName \"P\" ; broker:catalogRequestUrl \"https://h/c\" ;\n\
               broker:credentialProtocol \"dcp\" ; broker:providerDid \"did:web:h\" .\n",
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                BrokerConfigError::Crawler(crawler::ConfigError::MissingHolder { .. })
            ),
            "{err}"
        );
    }

    #[test]
    fn two_holders_are_an_error() {
        let err = crawler_from(&format!(
            "<urn:c> a broker:BrokerConfig ; broker:participant <urn:p> ;\n\
               broker:holder <urn:h1>, <urn:h2> .\n{OPEN_PARTICIPANT}"
        ))
        .unwrap_err();
        assert!(
            matches!(&err, BrokerConfigError::MultipleValues { property, .. } if property == HOLDER_LINK),
            "{err}"
        );
    }

    #[test]
    fn a_remote_credential_file_is_an_error() {
        let err = crawler_from(&format!(
            "<urn:c> a broker:BrokerConfig ; broker:participant <urn:p> ; broker:holder <urn:h> .\n\
             <urn:h> a broker:Holder ; broker:ownDidHost \"h\" ; broker:requiredScope \"s\" ;\n\
               broker:credentialJwsFile <https://example.org/holder.jws> .\n{OPEN_PARTICIPANT}"
        ))
        .unwrap_err();
        assert!(
            matches!(&err, BrokerConfigError::InvalidValue { property, .. } if property == CREDENTIAL_JWS_FILE),
            "{err}"
        );
    }

    #[test]
    fn a_relative_credential_file_iri_resolves_against_the_config_location() {
        let ttl = format!(
            "{PREFIX}<urn:c> a broker:BrokerConfig ; broker:participant <urn:p> ; broker:holder <urn:h> .\n\
             <urn:h> a broker:Holder ; broker:ownDidHost \"h\" ; broker:requiredScope \"s\" ;\n\
               broker:credentialJwsFile <holder.jws> .\n{OPEN_PARTICIPANT}"
        );
        let settings = BrokerSettings::from_turtle(
            ttl.as_bytes(),
            Some("file:///etc/broker/broker.ttl"),
            "test",
        )
        .unwrap();
        let holder = settings.crawler().unwrap().holder.as_ref().unwrap();
        assert_eq!(
            holder.credential_jws_file,
            PathBuf::from("/etc/broker/holder.jws")
        );
    }

    fn holder_with_file(file: &str) -> String {
        format!(
            "<urn:c> a broker:BrokerConfig ; broker:participant <urn:p> ; broker:holder <urn:h> .\n\
             <urn:h> a broker:Holder ; broker:ownDidHost \"h\" ; broker:requiredScope \"s\" ;\n\
               broker:credentialJwsFile {file} .\n{OPEN_PARTICIPANT}"
        )
    }

    #[test]
    fn an_unlinked_participant_is_an_error() {
        let err = crawler_from(&format!(
            "<urn:c> a broker:BrokerConfig ; broker:httpApiAddr \"x\" .\n{OPEN_PARTICIPANT}"
        ))
        .unwrap_err();
        assert!(
            matches!(&err, BrokerConfigError::UnlinkedResource { class, .. } if class == "Participant"),
            "{err}"
        );
    }

    #[test]
    fn an_unlinked_holder_is_an_error() {
        let err = crawler_from(&format!(
            "<urn:c> a broker:BrokerConfig ; broker:participant <urn:p> .\n\
             <urn:h> a broker:Holder ; broker:ownDidHost \"h\" .\n{OPEN_PARTICIPANT}"
        ))
        .unwrap_err();
        assert!(
            matches!(&err, BrokerConfigError::UnlinkedResource { class, .. } if class == "Holder"),
            "{err}"
        );
    }

    #[test]
    fn errors_on_a_blank_node_participant_name_its_id() {
        let err = crawler_from(
            "<urn:c> a broker:BrokerConfig ; broker:participant [ a broker:Participant ;\n\
               broker:participantId \"second\" ; broker:participantName \"P\" ] .\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("\"second\""), "{err}");
    }

    #[test]
    fn a_credential_file_that_is_not_a_path_is_an_error() {
        for file in ["<urn:secret>", "[]", "\"\""] {
            let ttl = holder_with_file(file);
            let err = crawler_from(&ttl).unwrap_err();
            assert!(
                matches!(&err, BrokerConfigError::InvalidValue { property, .. } if property == CREDENTIAL_JWS_FILE),
                "{file}: {err}"
            );
        }
    }

    #[test]
    fn a_credential_file_url_literal_is_read_whatever_its_case() {
        let crawler = crawler_from(&holder_with_file("\"FILE:///etc/h.jws\""))
            .unwrap()
            .unwrap();
        assert_eq!(
            crawler.holder.unwrap().credential_jws_file,
            PathBuf::from("/etc/h.jws")
        );
    }

    #[test]
    fn a_non_literal_string_property_is_an_error() {
        let err = crawler_from(
            "<urn:c> a broker:BrokerConfig ; broker:participant <urn:p> .\n\
             <urn:p> a broker:Participant ; broker:participantId [] ;\n\
               broker:participantName \"P\" ; broker:catalogRequestUrl \"http://h/c\" .\n",
        )
        .unwrap_err();
        assert!(
            matches!(&err, BrokerConfigError::InvalidValue { property, .. } if property == PARTICIPANT_ID),
            "{err}"
        );
    }

    #[test]
    fn endpoint_urls_may_be_iris() {
        let crawler = crawler_from(
            "<urn:c> a broker:BrokerConfig ; broker:participant <urn:p> .\n\
             <urn:p> a broker:Participant ; broker:participantId \"p\" ;\n\
               broker:participantName \"P\" ; broker:catalogRequestUrl <http://h/c> .\n",
        )
        .unwrap()
        .unwrap();
        assert_eq!(crawler.participants[0].catalog_request_url, "http://h/c");
    }

    #[test]
    fn an_unknown_config_property_is_an_error() {
        let err =
            crawler_from("<urn:c> a broker:BrokerConfig ; broker:sparqlMaxRow 5 .\n").unwrap_err();
        assert!(
            matches!(&err, BrokerConfigError::UnknownProperty { property, .. } if property == "sparqlMaxRow"),
            "{err}"
        );
    }

    #[test]
    fn an_unknown_participant_property_is_an_error() {
        let err = crawler_from(
            "<urn:c> a broker:BrokerConfig ; broker:participant <urn:p> .\n\
             <urn:p> a broker:Participant ; broker:participantId \"p\" ; broker:tag \"a\", \"b\" ;\n\
               broker:participantName \"P\" ; broker:catalogRequestUrl \"http://h/c\" .\n",
        )
        .unwrap_err();
        assert!(
            matches!(&err, BrokerConfigError::UnknownProperty { property, resource } if property == "tag" && resource.contains("urn:p")),
            "{err}"
        );
    }

    #[test]
    fn an_unknown_holder_property_is_an_error() {
        let err =
            crawler_from(&holder_with_file("\"/h.jws\" ; broker:ownDidHots \"h\"")).unwrap_err();
        assert!(
            matches!(&err, BrokerConfigError::UnknownProperty { property, .. } if property == "ownDidHots"),
            "{err}"
        );
    }

    #[test]
    fn an_unknown_value_passed_directly_is_an_error() {
        let err = BrokerSettings::from_values([("nope".to_string(), "1".to_string())]).unwrap_err();
        assert!(
            matches!(&err, BrokerConfigError::UnknownProperty { property, .. } if property == "nope"),
            "{err}"
        );
    }

    #[test]
    fn unset_properties_are_none() {
        let (_dir, store) = store_with(&format!(
            "@prefix broker: <{BROKER_NS}> .\n\
             <urn:broker> a broker:BrokerConfig ; broker:httpApiAddr \"0.0.0.0:9000\" .\n"
        ));
        let settings = BrokerSettings::from_store(&store).unwrap();
        assert_eq!(settings.get(HTTP_API_ADDR).as_deref(), Some("0.0.0.0:9000"));
        assert_eq!(settings.get(OAUTH2_JWKS_URI), None);
    }

    #[test]
    fn an_empty_store_sets_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConfigStore::open(dir.path()).unwrap();
        let settings = BrokerSettings::from_store(&store).unwrap();
        assert!(ALL_SETTINGS.iter().all(|s| settings.get(*s).is_none()));
    }

    #[test]
    fn two_config_resources_are_rejected() {
        let (_dir, store) = store_with(&format!(
            "@prefix broker: <{BROKER_NS}> .\n\
             <urn:a> a broker:BrokerConfig ; broker:httpApiAddr \"a\" .\n\
             <urn:b> a broker:BrokerConfig ; broker:httpApiAddr \"b\" .\n"
        ));
        assert!(matches!(
            BrokerSettings::from_store(&store),
            Err(BrokerConfigError::MultipleConfigResources(2))
        ));
    }

    #[test]
    fn two_values_for_one_property_are_rejected() {
        let (_dir, store) = store_with(&format!(
            "@prefix broker: <{BROKER_NS}> .\n\
             <urn:a> a broker:BrokerConfig ; broker:sparqlMaxRows 1, 2 .\n"
        ));
        assert!(matches!(
            BrokerSettings::from_store(&store),
            Err(BrokerConfigError::MultipleValues { .. })
        ));
    }

    fn invalid_property(values: &[(&str, &str)]) -> String {
        let err = BrokerSettings::from_values(
            values
                .iter()
                .map(|(property, value)| (property.to_string(), value.to_string())),
        )
        .unwrap_err();
        match err {
            BrokerConfigError::InvalidValue { property, .. } => property,
            other => panic!("expected InvalidValue, got {other}"),
        }
    }

    #[test]
    fn a_value_that_is_not_a_positive_integer_is_an_error() {
        for setting in ALL_SETTINGS
            .iter()
            .filter(|s| s.kind == SettingKind::PositiveInteger)
        {
            for bad in ["0", "-3", "soon", "1.5", ""] {
                assert_eq!(
                    invalid_property(&[(setting.property, bad)]),
                    setting.property,
                    "broker:{} {bad:?}",
                    setting.property
                );
            }
        }
    }

    #[test]
    fn an_unknown_enum_value_is_an_error() {
        assert_eq!(
            invalid_property(&[("policyFilterUnmappableConstraintAction", "nope")]),
            "policyFilterUnmappableConstraintAction"
        );
        assert_eq!(
            invalid_property(&[("policyFilterNoPolicyVisibility", "Open")]),
            "policyFilterNoPolicyVisibility"
        );
    }

    #[test]
    fn a_value_that_is_not_a_boolean_is_an_error() {
        for bad in ["yes", "no", "TRUE", ""] {
            assert_eq!(
                invalid_property(&[("policyFilterRunWhenOauth2Disabled", bad)]),
                "policyFilterRunWhenOauth2Disabled",
                "{bad:?}"
            );
        }
    }

    #[test]
    fn an_invalid_value_in_the_turtle_stops_the_read() {
        let err = crawler_from("<urn:c> a broker:BrokerConfig ; broker:crawlConcurrency 0 .\n")
            .unwrap_err();
        assert!(
            matches!(&err, BrokerConfigError::InvalidValue { property, value, .. } if property == "crawlConcurrency" && value == "0"),
            "{err}"
        );
    }

    #[test]
    fn valid_values_of_every_kind_are_read() {
        let settings = BrokerSettings::from_values(
            [
                ("sparqlMaxRows", " 42 "),
                ("policyFilterNoPolicyVisibility", "closed"),
                ("policyFilterRunWhenOauth2Disabled", "0"),
                ("httpApiAddr", "anything"),
            ]
            .map(|(p, v)| (p.to_string(), v.to_string())),
        )
        .unwrap();
        assert_eq!(settings.positive_integer(SPARQL_MAX_ROWS), Some(42));
        assert_eq!(
            settings.boolean(POLICY_FILTER_RUN_WHEN_OAUTH2_DISABLED),
            Some(false)
        );
        assert_eq!(settings.positive_integer(CRAWL_CONCURRENCY), None);
        for (value, expected) in [("true", true), ("1", true), ("false", false)] {
            let settings = BrokerSettings::from_values([(
                "policyFilterRunWhenOauth2Disabled".to_string(),
                value.to_string(),
            )])
            .unwrap();
            assert_eq!(
                settings.boolean(POLICY_FILTER_RUN_WHEN_OAUTH2_DISABLED),
                Some(expected)
            );
        }
    }

    const ONE_SETTING: &str = "@prefix broker: <https://catalog-broker.ds-labs.org/ontologies/config#> .\n\
         <urn:broker> a broker:BrokerConfig ; broker:httpApiAddr \"0.0.0.0:9000\" .\n";

    #[test]
    fn parses_paths_and_urls() {
        assert_eq!(
            ConfigLocation::parse("/etc/broker").unwrap(),
            ConfigLocation::Local(PathBuf::from("/etc/broker"))
        );
        assert_eq!(
            ConfigLocation::parse("file:///etc/broker/config.ttl").unwrap(),
            ConfigLocation::Local(PathBuf::from("/etc/broker/config.ttl"))
        );
        assert!(matches!(
            ConfigLocation::parse("https://config.example.org/broker.ttl").unwrap(),
            ConfigLocation::Remote(url) if url.as_str() == "https://config.example.org/broker.ttl"
        ));
        assert!(matches!(
            ConfigLocation::parse("ftp://config.example.org/broker.ttl"),
            Err(BrokerConfigError::UnsupportedScheme(_))
        ));
        assert!(matches!(
            ConfigLocation::parse("file://remote-host/broker.ttl"),
            Err(BrokerConfigError::InvalidUrl(..))
        ));
    }

    /// The config names where the crawler sends its credential, so a
    /// remote config must come over https; plain http only reaches this
    /// machine.
    #[test]
    fn plain_http_config_is_refused_except_on_loopback() {
        for raw in [
            "http://config.example.org/broker.ttl",
            "http://10.0.0.5:8080/broker.ttl",
            "http://127.0.0.1.example.org/broker.ttl",
            "HTTP://config.example.org/broker.ttl",
            // A name is only as local as the resolver makes it.
            "http://localhost:8000/broker.ttl",
        ] {
            assert!(
                matches!(
                    ConfigLocation::parse(raw),
                    Err(BrokerConfigError::InsecureRemote(_))
                ),
                "{raw} was accepted"
            );
        }
        for raw in [
            "http://127.0.0.1:8000/broker.ttl",
            "http://127.1.2.3/broker.ttl",
            "http://[::1]:8000/broker.ttl",
            "https://config.example.org/broker.ttl",
        ] {
            assert!(
                matches!(ConfigLocation::parse(raw), Ok(ConfigLocation::Remote(_))),
                "{raw} was refused"
            );
        }
    }

    /// Once a datadir has a store, its Turtle file is only what the store was made from.
    #[tokio::test]
    async fn the_store_of_a_datadir_counts_and_not_the_turtle_it_came_from() {
        let (dir, store) = store_with(ONE_SETTING);
        let of = |addr: &str| {
            Quad::new(
                NamedNode::new("urn:broker").unwrap(),
                broker_node("httpApiAddr"),
                Literal::from(addr),
                NamedNode::new(CONFIG_GRAPH).unwrap(),
            )
        };
        store.inner().remove(&of("0.0.0.0:9000")).unwrap();
        store.inner().insert(&of("0.0.0.0:9001")).unwrap();
        let location = ConfigLocation::Local(dir.path().to_path_buf());

        // Open in another program: said, and not replaced by the old file.
        let used = BrokerSettings::from_location(&location).await;
        assert!(matches!(used, Err(BrokerConfigError::Store(_))));
        drop(store);

        let settings = BrokerSettings::from_location(&location).await.unwrap();
        assert_eq!(settings.get(HTTP_API_ADDR).as_deref(), Some("0.0.0.0:9001"));
        // It doesn't stay open.
        ConfigStore::open(dir.path()).unwrap();
    }

    /// The broker only reads its configuration: it makes no store next to a Turtle file.
    #[tokio::test]
    async fn a_datadir_with_a_turtle_file_alone_stays_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(CONFIG_GRAPH_FILE), ONE_SETTING).unwrap();
        let location = ConfigLocation::Local(dir.path().to_path_buf());
        let settings = BrokerSettings::from_location(&location).await.unwrap();
        assert_eq!(settings.get(HTTP_API_ADDR).as_deref(), Some("0.0.0.0:9000"));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn reads_a_datadir_via_a_file_url() {
        let (dir, store) = store_with(ONE_SETTING);
        drop(store);
        let url = Url::from_directory_path(dir.path()).unwrap();
        let location = ConfigLocation::parse(url.as_str()).unwrap();
        let settings = BrokerSettings::from_location(&location).await.unwrap();
        assert_eq!(settings.get(HTTP_API_ADDR).as_deref(), Some("0.0.0.0:9000"));
    }

    #[tokio::test]
    async fn reads_a_standalone_turtle_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("broker.ttl");
        std::fs::write(&file, ONE_SETTING).unwrap();
        for raw in [
            file.to_str().unwrap().to_string(),
            Url::from_file_path(&file).unwrap().to_string(),
        ] {
            let location = ConfigLocation::parse(&raw).unwrap();
            let settings = BrokerSettings::from_location(&location).await.unwrap();
            assert_eq!(settings.get(HTTP_API_ADDR).as_deref(), Some("0.0.0.0:9000"));
        }
    }

    #[test]
    fn malformed_turtle_is_an_error() {
        assert!(matches!(
            BrokerSettings::from_turtle(b"this is not turtle", None, "test"),
            Err(BrokerConfigError::Parse { .. })
        ));
    }

    /// Serves `ONE_SETTING` at `/broker.ttl` and 404 everywhere else.
    async fn serve_turtle() -> String {
        use axum::{Router, routing::get};
        let app = Router::new().route("/broker.ttl", get(|| async { ONE_SETTING }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    #[test]
    fn the_refusal_does_not_echo_a_password_in_the_url() {
        let err = ConfigLocation::parse("http://svc:s3cr3t@config.example.org/broker.ttl")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("s3cr3t"), "{err}");
        let location = ConfigLocation::Remote(
            Url::parse("https://svc:s3cr3t@config.example.org/broker.ttl").unwrap(),
        );
        assert!(!location.to_string().contains("s3cr3t"), "{location}");
    }

    /// The rule holds however the location was built, not only through
    /// `ConfigLocation::parse`.
    #[tokio::test]
    async fn a_remote_plain_http_location_is_refused_before_any_request() {
        let location =
            ConfigLocation::Remote(Url::parse("http://config.invalid/broker.ttl").unwrap());
        assert!(matches!(
            BrokerSettings::from_location(&location).await,
            Err(BrokerConfigError::InsecureRemote(_))
        ));
    }

    /// A redirect must not lead the fetch somewhere `CONFIG_STORE_PATH`
    /// itself could not point.
    #[tokio::test]
    async fn a_redirect_to_a_location_that_would_be_refused_is_not_followed() {
        use axum::{Router, response::Redirect, routing::get};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = Router::new()
            .route(
                "/start.ttl",
                get(move || async move {
                    Redirect::temporary(&format!("http://localhost:{port}/broker.ttl"))
                }),
            )
            .route("/broker.ttl", get(|| async { ONE_SETTING }));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let location =
            ConfigLocation::parse(&format!("http://127.0.0.1:{port}/start.ttl")).unwrap();
        assert!(
            BrokerSettings::from_location(&location).await.is_err(),
            "followed a redirect to plain http on a non-loopback-literal host"
        );
    }

    /// A gated participant's endpoints carry the crawler's credential, so
    /// they need https too (or a loopback address); an open one does not.
    #[test]
    fn a_gated_participant_needs_https_endpoints() {
        assert_eq!(
            participant_error(
                "broker:participantId \"p\" ; broker:participantName \"P\" ; \
                 broker:catalogRequestUrl \"http://h/c\" ; \
                 broker:credentialProtocol \"dcp\" ; broker:providerDid \"did:web:h\""
            ),
            CATALOG_REQUEST_URL
        );
        assert_eq!(
            participant_error(&format!(
                "{ID_NAME_URL} ; broker:credentialProtocol \"oid4vp\" ; \
                 broker:oid4vpResponseUri \"http://h/response\""
            )),
            OID4VP_RESPONSE_URI
        );
        let open = "<urn:c> a broker:BrokerConfig ; broker:participant <urn:p> .\n\
             <urn:p> a broker:Participant ; broker:participantId \"p\" ; \
             broker:participantName \"P\" ; broker:catalogRequestUrl \"http://h/c\" .\n";
        assert!(
            crawler_from(open).is_ok(),
            "an open participant may use http"
        );
    }

    #[tokio::test]
    async fn fetches_turtle_over_http() {
        let base = serve_turtle().await;
        let location = ConfigLocation::parse(&format!("{base}/broker.ttl")).unwrap();
        let settings = BrokerSettings::from_location(&location).await.unwrap();
        assert_eq!(settings.get(HTTP_API_ADDR).as_deref(), Some("0.0.0.0:9000"));
    }

    #[tokio::test]
    async fn an_http_error_status_is_an_error() {
        let base = serve_turtle().await;
        let location = ConfigLocation::parse(&format!("{base}/missing.ttl")).unwrap();
        assert!(matches!(
            BrokerSettings::from_location(&location).await,
            Err(BrokerConfigError::Fetch { .. })
        ));
    }

    #[tokio::test]
    async fn a_missing_datadir_is_an_error_and_is_not_created() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope");
        let location = ConfigLocation::Local(missing.clone());
        assert!(matches!(
            BrokerSettings::from_location(&location).await,
            Err(BrokerConfigError::Read { .. })
        ));
        assert!(!missing.exists());
    }

    #[tokio::test]
    async fn a_corrupt_datadir_file_is_an_error_and_is_left_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(CONFIG_GRAPH_FILE);
        std::fs::write(&file, "not turtle").unwrap();
        std::fs::write(dir.path().join("config_graph.ttl.bak.1"), ONE_SETTING).unwrap();
        let location = ConfigLocation::Local(dir.path().to_path_buf());
        assert!(matches!(
            BrokerSettings::from_location(&location).await,
            Err(BrokerConfigError::Parse { .. })
        ));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "not turtle");
    }

    #[test]
    fn a_misspelled_config_class_is_an_error() {
        let err =
            crawler_from("<urn:c> a broker:BrokerConfg ; broker:oauth2JwksUri \"http://j\" .\n")
                .unwrap_err();
        assert!(
            matches!(&err, BrokerConfigError::UnknownClass { class, .. } if class == "BrokerConfg"),
            "{err}"
        );
    }

    #[test]
    fn a_misspelled_participant_class_is_an_error() {
        let err = crawler_from(
            "<urn:c> a broker:BrokerConfig .\n<urn:q> a broker:Particpant ; broker:participantId \"q\" .\n",
        )
        .unwrap_err();
        assert!(
            matches!(&err, BrokerConfigError::UnknownClass { class, .. } if class == "Particpant"),
            "{err}"
        );
    }

    #[test]
    fn broker_triples_on_an_unattached_subject_are_an_error() {
        let err = crawler_from(
            "<urn:c> a broker:BrokerConfig .\n<urn:x> broker:oauth2JwksUri \"http://j\" .\n",
        )
        .unwrap_err();
        assert!(
            matches!(&err, BrokerConfigError::Unattached { resource, term } if resource.contains("urn:x") && term == "oauth2JwksUri"),
            "{err}"
        );
    }

    #[test]
    fn broker_triples_without_any_config_resource_are_an_error() {
        let err = crawler_from(OPEN_PARTICIPANT).unwrap_err();
        assert!(
            matches!(&err, BrokerConfigError::Unattached { resource, .. } if resource.contains("urn:p")),
            "{err}"
        );
    }

    #[test]
    fn other_vocabularies_are_left_alone() {
        let settings = BrokerSettings::from_turtle(
            format!(
                "{PREFIX}@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n\
                 <urn:c> a broker:BrokerConfig ; rdfs:label \"broker\" .\n\
                 <urn:other> rdfs:label \"unrelated\" .\n"
            )
            .as_bytes(),
            None,
            "test",
        );
        assert!(settings.is_ok(), "{:?}", settings.err());
    }

    #[test]
    fn a_holder_is_checked_even_without_participants() {
        let err =
            crawler_from("<urn:c> a broker:BrokerConfig ; broker:holder \"x\" .\n").unwrap_err();
        assert!(
            matches!(err, BrokerConfigError::NotAResource { .. }),
            "{err}"
        );
        let err = crawler_from(
            "<urn:c> a broker:BrokerConfig ; broker:holder <urn:h> .\n\
             <urn:h> a broker:Holder ; broker:ownDidHost \"h\" ; broker:requiredScope \"s\" ;\n\
               broker:credentialJwsFile \"/h.jws\" ; broker:bogus 1 .\n",
        )
        .unwrap_err();
        assert!(
            matches!(&err, BrokerConfigError::UnknownProperty { property, .. } if property == "bogus"),
            "{err}"
        );
    }

    fn participant_error(properties: &str) -> String {
        let err = crawler_from(&format!(
            "<urn:c> a broker:BrokerConfig ; broker:participant <urn:p> .\n\
             <urn:p> a broker:Participant ; {properties} .\n"
        ))
        .unwrap_err();
        match err {
            BrokerConfigError::InvalidValue { property, .. } => property,
            other => panic!("expected InvalidValue for {properties}, got {other}"),
        }
    }

    const ID_NAME_URL: &str = "broker:participantId \"p\" ; broker:participantName \"P\" ; \
         broker:catalogRequestUrl \"https://h/c\"";

    #[test]
    fn participant_values_that_do_not_parse_are_errors() {
        let url = "broker:catalogRequestUrl \"http://h/c\"";
        assert_eq!(
            participant_error(&format!(
                "broker:participantId \" \" ; broker:participantName \"P\" ; {url}"
            )),
            PARTICIPANT_ID
        );
        assert_eq!(
            participant_error(&format!(
                "broker:participantId \"p\" ; broker:participantName \"\" ; {url}"
            )),
            PARTICIPANT_NAME
        );
        for bad in ["\"not a url\"", "\"ftp://h/c\"", "<file:///etc/c>"] {
            assert_eq!(
                participant_error(&format!(
                    "broker:participantId \"p\" ; broker:participantName \"P\" ; \
                     broker:catalogRequestUrl {bad}"
                )),
                CATALOG_REQUEST_URL,
                "{bad}"
            );
        }
        assert_eq!(
            participant_error(&format!(
                "{ID_NAME_URL} ; broker:credentialProtocol \"dcp\" ; broker:providerDid \"gated\""
            )),
            PROVIDER_DID
        );
        assert_eq!(
            participant_error(&format!(
                "{ID_NAME_URL} ; broker:credentialProtocol \"oid4vp\" ; \
                 broker:oid4vpResponseUri \"/response\""
            )),
            OID4VP_RESPONSE_URI
        );
    }

    #[test]
    fn credential_properties_for_another_protocol_are_errors() {
        assert_eq!(
            participant_error(&format!("{ID_NAME_URL} ; broker:providerDid \"did:web:h\"")),
            PROVIDER_DID
        );
        assert_eq!(
            participant_error(&format!(
                "{ID_NAME_URL} ; broker:credentialProtocol \"dcp\" ; \
                 broker:providerDid \"did:web:h\" ; broker:oid4vpResponseUri \"http://h/r\""
            )),
            OID4VP_RESPONSE_URI
        );
    }

    #[test]
    fn a_blank_node_setting_is_an_error() {
        let err =
            crawler_from("<urn:c> a broker:BrokerConfig ; broker:oauth2Issuer [] .\n").unwrap_err();
        assert!(
            matches!(&err, BrokerConfigError::InvalidValue { property, .. } if property == "oauth2Issuer"),
            "{err}"
        );
    }

    #[test]
    fn the_first_invalid_setting_in_name_order_is_reported() {
        for _ in 0..32 {
            assert_eq!(
                invalid_property(&[("sparqlMaxRows", "-1"), ("crawlConcurrency", "0")]),
                "crawlConcurrency"
            );
        }
    }
}
