### Changed

- `logging deploy --yes` no longer gives a digest for an application receiver's GitHub token or signing key: their entries under `data.delivered` keep `server`, `name`, `path` and `replaces` but carry no `sha256`, since the digest of a short key is enough to find it. Since #778 no other stored secret's entry carries one either; only a certificate's keeps its `sha256` (#709)

### Added

- `secrets input <name> --owner` also takes `<Kind>/<id>`, such as `--owner Application/crm`. A bare id that resources of more than one kind share, each requiring a secret of that name, is refused with `PRECONDITION` and `secrets_owner_ambiguous`, naming the `<Kind>/<id>` forms to choose from; a bare id one kind holds works as before (#709)
