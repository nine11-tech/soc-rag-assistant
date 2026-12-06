# Durable experimental source snapshots

`manifest.json` lists four gzip-compressed Git source archives and their SHA-256
digests. These tracked files survive squash merging and source-branch deletion;
historical Git object availability is no longer the only source-code mechanism.
These are snapshots of the historically declared commits. Their recorded
four-file source fingerprints match the archives, but unrecorded historical
imports, dependencies and loaded-model identity cannot be retroactively
attested. The new runner's stronger checks do not upgrade those older claims.
Verify the archive digest, unpack into a fresh directory, create an isolated
environment and install its pinned dependency declarations before invoking its
manual runner. Never unpack over an existing checkout or evidence directory.

The archives contain all `src/` and `scripts/` code, package assets, required
case/context JSON, the historical corpus manifest, README and dependency/build
declarations. They do not contain weights, installed environments, historical
corpus bytes or generated index data. Package downloads and historical source
URLs may cease to be available; dependency declarations are not a bundled
environment or a guarantee of bit-for-bit runtime reproduction.

The historical corpus must independently match digest
`81113ba98afa2928f3dcff62022539f7ce30c315c32e14422f11ff95ce534352`.
The currently adopted `2339a3c...b4278` artifact cannot substitute for it.
The original archives' runner behavior, including its old cooldown policy,
is preserved for audit; use an isolated dedicated runtime when replaying it.
These source snapshots do not retroactively supply missing runtime attestation
or turn recorded model failures into successful quality results.
