# Vendored dependencies

Two git submodules, each its own repository, public on GitHub under
`ds-labs-org` and owned by the `contreforts` project:

- `contreforts-config` holds the broker's settings (`ConfigStore`).
- `contreforts-core` is its dependency: shared error types, a
  `ContrefortsConnector` trait, namespaces, configuration helpers. It
  contains the crate `contreforts-declaration` (SHACL-based validation) in
  `contreforts-core/declaration`, which needs its own workspace member entry.

The RDF store itself, `contreforts-oxdb`, isn't vendored: it is a git
dependency pinned to one commit in the root `Cargo.toml`, the same commit as
in the other products. `contreforts-kg`, which used to wrap Oxigraph here,
is gone.

## Why real workspace members

`contreforts-config` inherits fields and dependency versions from its
workspace, so Cargo can't use it as a plain git dependency. As a member of
this workspace, it takes them from this repo's root `Cargo.toml`, which also
fixes one version of `contreforts-oxdb` for everybody. Vendoring the whole
`contreforts-workspace` instead would bring in all its submodules, none of
which is needed here.

## Known metadata caveat

`contreforts-core` and `contreforts-config`'s own (unvendored) `Cargo.toml`
files declare `edition.workspace = true` (and, for `contreforts-config`,
`license.workspace = true` / `authors.workspace = true`) expecting to
inherit from *their own* superproject's `[workspace.package]` — real
values `edition = "2024"`, `license = "MIT"`,
`authors = ["Deepthought Solutions"]`. Making them members of this
workspace instead means they inherit **this** repo's `[workspace.package]`
values. `edition` and `authors` were matched deliberately (see the root
`Cargo.toml`'s comments) so nothing actually changes for them. So was
`license`: the root `[workspace.package]` declares `license = "MIT"` only
for `contreforts-config`'s benefit, while this project's own crates
(`crates/*`, GPL-3.0-or-later) set their `license` field directly instead
of inheriting it. `contreforts-core` declares no
`license` field at all in its vendored `Cargo.toml`, so `cargo metadata`
reports none for it; its real, upstream license is MIT. Cargo has no
per-member override for a `{ workspace = true }` field short of editing
the vendored `Cargo.toml` itself, which isn't something this repo should
do to someone else's upstream file.

## Pin status

Both are pinned to the tip of `develop` of their GitHub repository on
2026-12-30. Move them together, and `contreforts-oxdb` with them: the three
must agree on one `contreforts-oxdb` commit, or the build has two store types.
