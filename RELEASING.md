# Releasing

1. **Version-bump PR first.** Bump `version` in `rchat/Cargo.toml` and `rchat/shared/rchat-core/Cargo.toml` to the new release version, regenerate both `Cargo.lock` files, and add a `CHANGELOG.md` entry. Open this as its own PR and get it reviewed and gated like any other change. The bump PR comes before the tag — never the other way around, because the server binary reports its version from `Cargo.toml`, so the tag and the manifest must match.
2. **Tag the merge commit.** After the bump PR merges, tag the merge commit as `vX.Y.Z` (annotated) and push the tag. Post the tag object hash and the commit it points to in the review thread.
