# Configuration

The broker reads its runtime configuration from a store of the vendored
[`contreforts-config`](../vendor/contreforts-config) crate, or from one Turtle
file. No setting is read from environment variables.

## Where the file lives

`CONFIG_STORE_PATH` names the config, in one of these forms:

| Value | Read as |
|---|---|
| `/etc/broker` or `file:///etc/broker` (a directory) | A `contreforts-config` datadir: its store (`<dir>/store`) is read, or `<dir>/config_graph.ttl` if there is no store yet. |
| `/etc/broker/broker.ttl` or `file:///etc/broker/broker.ttl` (a file) | That Turtle document. |
| `https://config.example.org/broker.ttl` | A Turtle document fetched once at startup with `Accept: text/turtle`. Relative IRIs in it resolve against the URL. Plain `http://` is accepted only to a loopback address such as `127.0.0.1` or `[::1]` (not `localhost`, which is only as local as the resolver makes it): the config decides where the crawler sends its credential, so it must not be open to tampering in transit. Redirects are followed only to locations that pass the same rule, and a plain-http fetch ignores proxy settings. |

The broker never changes its settings. Of a datadir, it reads:

- **the store, if there is one.** `config_graph.ttl` then no longer counts.
  The broker opens the store at startup, reads it and closes it. One program
  at a time can have a store open, so the broker stops with an error if
  another one has it. Opening it needs write access to the directory. The
  broker has no key for encrypted secrets.
- **otherwise `config_graph.ttl`,** as a plain Turtle file. No store is made
  from it, a missing directory is not created, and a corrupt file is not
  repaired; both stop the broker instead.

Any other URL scheme, a `file://` URL with a host, a path that can't be
read, a non-2xx HTTP answer, or Turtle that doesn't parse stops the broker
at startup. The config is read once at startup; restart the broker to pick
up a change. Fetches go through the standard `HTTP(S)_PROXY` variables, as
reqwest does by default.

With `CONFIG_STORE_PATH` unset, the location is `contreforts-config`'s
per-user default, `<os-data-dir>/config_store` (for example
`~/.local/share/config_store` on Linux). It is used only when it already
holds a store or a `config_graph.ttl`. Otherwise the broker starts with every setting
at its default and does not create the directory.

Whichever form you use, the document's triples are read as the config
graph (`https://contreforts.ds-labs.org/data/graph/config`).

`CONFIG_STORE_PATH` is the only environment variable in the configuration
path. `RUST_LOG` still controls log filtering.

## Shape

All settings are properties of a single `broker:BrokerConfig` resource, in
the `https://catalog-broker.ds-labs.org/ontologies/config#` namespace. The
subject IRI is up to you. Two `broker:BrokerConfig` resources, or two values
for one setting (anything but `broker:participant`, which repeats), stop the
broker at startup. So does anything in the `broker:` namespace that the
broker would otherwise skip without a word, since a typo there would leave
a setting at its default without anyone noticing:

- an unknown `broker:` property, on this resource or on a participant or
  the holder;
- an `rdf:type` in the `broker:` namespace other than `broker:BrokerConfig`,
  `broker:Participant` or `broker:Holder` (a misspelled class);
- a `broker:` property or class on any subject that is neither the
  `broker:BrokerConfig` resource nor a participant or holder linked from
  it, including a file with `broker:` triples but no `broker:BrokerConfig`;
- a blank node as a setting's value.

Triples in other vocabularies (`rdfs:label`, comments as data) are ignored.

The crawler's participants and its holder identity are separate resources,
linked from `broker:BrokerConfig`; see [Participants and holder](#participants-and-holder).

[`examples/config_graph.ttl`](examples/config_graph.ttl) sets every
property; a test (`config::tests::reads_every_setting_from_the_example_ttl`)
keeps it in step with the code.

## Settings

Every setting is optional.

| Property | Default | Meaning |
|---|---|---|
| `broker:httpApiAddr` | `127.0.0.1:8080` | Address the HTTP API listens on. In a container, set a non-loopback address such as `0.0.0.0:8080` (see [operations.md](operations.md#container-image)). |
| `broker:participant` | none | A `broker:Participant` to crawl; repeat for each. With none, no crawler runs and every route, `/sparql` included, answers from an empty store. |
| `broker:holder` | unset | The crawler's `broker:Holder` identity. Required when a participant uses the `dcp` or `oid4vp` credential protocol. |
| `broker:crawlIntervalSecs` | `300` | Seconds between the starts of two crawl cycles. Positive integer. |
| `broker:crawlTimeoutMs` | `30000` | How long one participant's crawl may take, credential presentation and response body included, before it counts as failed. Positive integer. |
| `broker:crawlConcurrency` | `8` | How many participants are crawled at the same time. Positive integer. |
| `broker:crawlMaxResponseBytes` | `16777216` | The most bytes the crawler reads from one response: a participant's catalog response and the reply to the OID4VP presentation at `broker:oid4vpResponseUri`. The body is read in chunks, and the crawl of that participant fails once it exceeds this (a larger `Content-Length` fails before any byte is read). Positive integer. |
| `broker:catalogMaxAgeSecs` | `86400` | A participant's cached catalog is removed once its last successful crawl is older than this, so a participant that stays down stops being served. A failed crawl keeps the previous catalog until then. Positive integer. |
| `broker:oauth2JwksUri` | unset | JWKS endpoint for OAuth2 Bearer gating of `/catalog` and `/sparql`. Unset leaves both unauthenticated. Must be https, or plain http to a loopback IP address, or the broker does not start; the response is capped at 1 MiB. See [oauth2-bearer-gating-2026-08-28.md](oauth2-bearer-gating-2026-08-28.md). |
| `broker:oauth2Issuer` | unset | Expected `iss` claim; checked only if set. |
| `broker:oauth2Audience` | unset | Expected `aud` claim; checked only if set. |
| `broker:oauth2RequiredScope` | unset | One scope the token's `scope` claim must contain; checked only if set. |
| `broker:sparqlQueryTimeoutMs` | `10000` | A `/sparql` request whose work (the policy allow-list, then the evaluation) runs longer gets `503` and its evaluation is cancelled; building the allow-list stops at the next catalog or dataset once cancelled, and the next request from the same caller resumes from the catalogs already decided (30 seconds; see [operations.md](operations.md)). The resume does not skip the store scan, which every attempt repeats. A policy-filtered query also gets `503` when crawler writes keep landing during it: it is re-run up to 5 times on a changed store (see the README), so a query longer than the usual interval between crawl commits may never finish. Narrow the query or add a `LIMIT`. Positive integer. |
| `broker:sparqlMaxRows` | `10000` | A `/sparql` `SELECT` result with more rows is rejected with `400`. Positive integer. |
| `broker:sparqlMaxConcurrent` | `4` | How many `/sparql` evaluations may run at once; another query gets `503` straight away. Concurrent allow-list builds, which are not shared between requests, are bounded by this number. A query past its timeout keeps its slot until it really stops, since some in-memory work cannot be interrupted. Positive integer. |
| `broker:policyFilterUnmappableConstraintAction` | `hide_dataset` | `skip`, `drop_policy` or `hide_dataset`: what ODRL filtering does with a constraint it cannot evaluate, including policy content the crawler could not parse (see [Unparseable policy content](#unparseable-policy-content)). |
| `broker:policyFilterNoPolicyVisibility` | `open` | `open` or `closed`: whether a dataset with no permissions is visible. |
| `broker:shutdownDelaySecs` | unset (no delay) | Seconds between a shutdown signal and closing the listener, while `/ready` already answers `503`. See [operations.md](operations.md#shutdown). Positive integer. |
| `broker:policyFilterRunWhenOauth2Disabled` | `true` | Boolean. `false` turns ODRL filtering off when OAuth2 gating is off. |

A value that does not parse stops the broker at startup, with an error that
names the property and the value; the default is used only when a setting
is absent. "Positive integer" means a whole number greater than zero.
Booleans are `true`, `false`, `1` or `0`. The enum values above are matched
exactly, case included. Integers and booleans can be written as plain
Turtle literals (`10000`, `true`) or as strings.

## Participants and holder

Each participant is a resource typed `broker:Participant`, and the holder a
resource typed `broker:Holder`. Either can be an IRI or a blank node:

```turtle
<urn:ds-catalog-broker:config> a broker:BrokerConfig ;
    broker:participant <urn:participant:a>, [
        a broker:Participant ;
        broker:participantId "gated" ;
        broker:participantName "DCP-gated participant" ;
        broker:catalogRequestUrl "https://gated.example.org/dsp/catalog/request" ;
        broker:credentialProtocol "dcp" ;
        broker:providerDid "did:web:gated.example.org:dsp"
    ] ;
    broker:holder <urn:holder> .

<urn:participant:a> a broker:Participant ;
    broker:participantId "a" ;
    broker:participantName "Participant A" ;
    broker:catalogRequestUrl <https://a.example.org/dsp/catalog/request> .

<urn:holder> a broker:Holder ;
    broker:ownDidHost "broker.example.org" ;
    broker:credentialJwsFile "/run/secrets/holder.jws" ;
    broker:requiredScope "org.eclipse.dspace.dcp.vc.type:FederatedCatalogAccessCredential:read" .
```

The broker's outbound HTTP client (catalog requests, OID4VP presentations and
the JWKS fetch) follows a redirect only to the same origin (scheme, host and
port) as the request that was redirected, and at most ten redirects. Any
other redirect fails that request, so a redirect cannot carry a bearer token
or a `vp_token` to another host, another port or down to plain http. The
first request of each chain goes to a URL checked when the config is read:
a participant with a credential protocol must use https, or plain http to a
loopback address, for `broker:catalogRequestUrl` and
`broker:oid4vpResponseUri`.

Every value is a string literal, except that `broker:catalogRequestUrl` and
`broker:oid4vpResponseUri` may also be IRIs and `broker:credentialJwsFile`
may be a `file:` IRI.

| `broker:Participant` property | Required | Meaning |
|---|---|---|
| `broker:participantId` | yes | Unique id; it identifies the participant on its harvested catalog and in logs. |
| `broker:participantName` | yes | Display name. |
| `broker:catalogRequestUrl` | yes | The participant's DSP catalog request endpoint. |
| `broker:credentialProtocol` | no | `none` (default), `dcp` or `oid4vp`: what the crawler presents to this participant. |
| `broker:providerDid` | for `dcp` | The participant's DID, the audience of the self-issued token. It is also the `participantId`/`originator` the management API serves for this participant's catalog. Without it the offer carries the local `broker:participantId`, so real EDC consumers see that local id for such a participant, not the connector's own DID. The `participantId` in the crawled response is ignored; a mismatch with a configured `providerDid` is logged as a warning, and nothing is logged above debug level when no `providerDid` is set. Catalogs already cached keep their previous identity until the participant's next successful crawl. |
| `broker:oid4vpResponseUri` | for `oid4vp` | The OID4VP `direct_post` endpoint the presentation is sent to. |

| `broker:Holder` property | Required | Meaning |
|---|---|---|
| `broker:ownDidHost` | yes | The crawler's own `did:web` host[:port]; its DID is `did:web:<host>:dsp:holder`. |
| `broker:insecureHttp` | no | `true` resolves `did:web` DIDs over `http://`, for local tests. Only a loopback IP literal (`127.0.0.1`, `[::1]`) is then fetched over `http://`; any other host is refused. Default `false`. |
| `broker:credentialJwsFile` | yes | A local file holding the crawler's Verifiable Credential (a JWS compact string). See below. |
| `broker:requiredScope` | yes | The DCP scope the credential is expected to satisfy. |

`POST /dsp/holder/presentations/query` answers only a participant this
broker sent a `dcp` token to: the call must carry the presentation-access
token (its `jti`) the broker minted for that participant, and the caller's
DID must be that participant's `broker:providerDid`. The presentation it
returns has the caller's DID as `aud` and that `jti` as `nonce`. The
caller's DID document is fetched with a 5 second timeout, a 64 KiB cap and
no redirects, and only after the token check. The binding is held in
memory, so a restart ends any call in flight.

The credential is a bearer secret, so it is read from a file rather than
written in the config, which may be fetched over HTTP. The value is a path
string (relative paths resolve against the broker's working directory), a
`file:` URL string, or a `file:` IRI. A relative IRI such as `<holder.jws>`
resolves against the config's own location, so it works for a local config
but not for one fetched over HTTP, where it becomes an `https` IRI. Any IRI
that isn't `file:`, a blank node, or an empty string is rejected. The file is read
once at startup, with surrounding whitespace trimmed. A missing or empty
file stops the broker, and so does one that is not a Verifiable Credential
in compact JWS form: three base64url segments, a JSON header naming an
`alg` other than `none`, and a JSON payload whose `vc` claim (or the
payload itself) has the type `VerifiableCredential`. The error names the file but never shows what it holds. Protect
it with file permissions.

Like the settings above, these resources are read strictly. Each of the
following stops the broker at startup:

- a missing required property, two values for one property, or a value of
  the wrong kind (see above);
- a `broker:participant` or `broker:holder` value that is a literal, or a
  resource without the matching `rdf:type`;
- a `broker:Participant` or `broker:Holder` resource that no
  `broker:participant` or `broker:holder` links to;
- more than one `broker:holder`;
- an unknown `broker:credentialProtocol` or a non-boolean
  `broker:insecureHttp`;
- a blank `broker:participantId` or `broker:participantName`;
- a `broker:catalogRequestUrl` or `broker:oid4vpResponseUri` that is not an
  absolute `http` or `https` URL (a relative IRI resolves against the
  config's location, so it usually becomes a `file:` IRI and is rejected);
- on a `dcp` or `oid4vp` participant, a `broker:catalogRequestUrl` or
  `broker:oid4vpResponseUri` over plain `http` to anything but a loopback
  address: these endpoints receive the crawler's credential;
- a `broker:providerDid` that is not a DID (`did:<method>:<id>`);
- `broker:providerDid` on a participant whose protocol is not `dcp`, or
  `broker:oid4vpResponseUri` on one whose protocol is not `oid4vp`;
- two participants with the same `broker:participantId`;
- a `dcp` participant without `broker:providerDid`, an `oid4vp` participant
  without `broker:oid4vpResponseUri`, or either one without a
  `broker:holder`.

The holder is checked the same way even when there is no participant.
Errors name a blank-node participant by its `broker:participantId`. With no
participant the crawler stays off, and a `broker:holder` or any `broker:crawl*`
or `broker:catalogMaxAgeSecs` setting is logged as a warning, since it has no
effect.

These replace the participant registry TOML file that
`broker:crawlerConfigPath` used to name. That property is no longer read.

## Unparseable policy content

The crawler does not drop ODRL content it cannot read, because dropping a
restriction loosens the policy before the broker sees it. It stores the
content as an unmappable constraint (operator `urn:ds42:broker:unmappable`,
with a truncated copy of the raw JSON in `rightOperand`), and
`broker:policyFilterUnmappableConstraintAction` decides what happens, the
same as for an unknown operator. With the default `hide_dataset` the dataset
is hidden.

Content that becomes an unmappable constraint:

- an atomic constraint with a missing or unreadable `leftOperand`,
  `operator` or `rightOperand`, a constraint of unknown shape, or a
  non-object constraint entry, at top level or inside a group;
- a logical group whose children would nest past 64 levels (the group is
  replaced by the marker);
- a rule with a missing or unreadable `action` (kept under the action
  `urn:ds42:broker:unmappable-action`);
- a rule or policy entry that is not a JSON-LD node;
- an unreadable policy-level `assignee` (a marker rule is added to the
  policy);
- a rule-level `assignee`, `target` or `duty`, which the policy model cannot
  hold (the rule keeps its action and gains a marker);
- an action node with keys beyond `@id` and `@type`, such as a `refinement`
  (the rule is kept under the unmappable action plus a marker);
- a policy node with none of `permission`, `prohibition` or `obligation`
  (a marker rule is added; an explicitly empty list is a real empty policy).

Under `skip` the marker is dropped like any unmappable constraint, so a
participant's unreadable restriction is ignored. Use `skip` only for
participants you trust.

The crawler reads every ODRL key in its bare, `odrl:`-prefixed or full IRI
form (`permission`, `odrl:permission`,
`http://www.w3.org/ns/odrl/2/permission`), including `hasPolicy`, the logical
keys `and`/`or`/`xone`/`andSequence`, and the constraint fields. Scalar
values may be plain strings, numbers, booleans, `{"@value": ...}` value
objects or `{"@id": ...}` references. `{"@list": [...]}` and `{"@set": [...]}`
wrappers around `hasPolicy` and the rule lists are unwrapped. A number with
an integral value renders without a fraction (`10.0` and `1e3` become `10`
and `1000`); other floats render as JSON prints them. The marker logs and
stores at most 256 characters of the raw value. A `rightOperand` array with more than
one element has no single string reading and becomes an unmappable
constraint.

A rule `action` is stored as `odrl:<name>` whether it was harvested as a bare
term (`use`), `odrl:use` or the full IRI `http://www.w3.org/ns/odrl/2/use`;
an action IRI outside the ODRL namespace is kept as written. The visibility
filter applies the same normalization to rule actions and to the requested
action (`odrl:use`) when it evaluates, so catalogs stored by an earlier
version still match. Before this, a bare `use` never matched `odrl:use`: a
prohibition on it did not apply and an unconstrained permission did not grant
visibility.

One case is not handled per entry: a catalog response nested deeper than
serde_json's 128-level recursion limit fails the whole fetch. The previous
cache entry for that participant stays until it expires.

## Served constraint depth

The management API (`POST /api/management/v4/catalogs/request`) serves
logical constraint groups (`and`, `or`, `xone`; `andSequence` as `and`) as
nested JSON. The crawler stores groups nested up to 64 levels, but serde_json
refuses documents nested past 128 levels and each group costs two JSON
levels, so a 64-level group would make the whole response unparseable for
every consumer. The management API therefore serves at most 56 nested groups.
A group nested deeper is served as the unmappable marker constraint
(operator `urn:ds42:broker:unmappable`), so the rule stays constrained and
the consumer's own handling of unknown operators applies. The cap applies to
the served form only. Stored policies and the broker's own policy filtering
use the full tree.
