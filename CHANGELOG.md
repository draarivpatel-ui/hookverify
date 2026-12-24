# Changelog

## 1.1.0 (2026-12-24)

### Security

- A replay store remembers a delivery for as long as its signed timestamp is accepted. Before, it forgot after `ttlSeconds`, 10 minutes by default, even with a longer `toleranceSeconds`.
- Stores get a third argument, `expiresAtMs`. If you wrote your own store, keep the key at least until then.
- Replay keys no longer depend on the position of a secret in `secrets`, so a rotation does not make an old delivery new. `replayKey` changes for deliveries that match a secret after the first one, so a store that outlives the update does not know those older deliveries.
- `createVerifier`: a `secret` or `secrets` given for one call replaces the stored secrets and a stored `publicKey`. Before, `secret` was ignored when the stored options used `secrets`. Passing `secret`, `secrets` or `publicKey` as `undefined` is still refused, as in 1.0.1. Other options left `undefined` now keep their default.

### Added

- The `svix` and `standard-webhooks` providers read the `svix-id`, `svix-timestamp` and `svix-signature` headers, which Svix sends by default, as well as `webhook-*`.
- `require('@aarivbuildz/hookverify/providers/github')` and the other providers work in CommonJS.

### Fixed

- The README shows the published package name for provider imports.
- The TypeScript definitions work with `require` under `module: node16`, and a provider import has the type of a provider.

## 1.0.1

- Package metadata for npm.

## 1.0.0

- First release.
