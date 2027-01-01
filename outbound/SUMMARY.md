# outbound/ — Credentials for calling third-party APIs

The app calling someone else's API, as itself or for one of its users. Each source is an `oauth2.TokenSource`. Design and threat notes: [docs/OUTBOUND_CREDENTIALS.md](../docs/OUTBOUND_CREDENTIALS.md) (issue #467).

## Contents
- **installation.go** — `GitHubAppInstallation`: signs the App JWT (RS256, 9-minute life), trades it for an installation token, caches it until 5 minutes before expiry, one fetch for concurrent callers. `ParseRSAPrivateKeyPEM` reads GitHub's PKCS#1 keys. `GitHubAPIError` carries GitHub's message only.
- **usertoken.go** — `UserTokens` (per provider: `Save`, `Delete`, `TokenSource`) and `StoredUserToken`: sealed with `keys.Sealer`, refreshed and written back with compare-and-swap, waits `RaceWait` for another replica's refresh before `ErrReconnect`.
- **usertoken_store.go** — `UserTokenStore` interface (gRPC shape, CAS on `Version`), `ErrUserTokenNotFound`, `ErrVersionConflict`, `MemoryUserTokenStore`. Backends: `stores/fs.FSUserTokenStore` (one process), `stores/gorm.UserTokenStore` and `stores/gae.GAEUserTokenStore` (replicas). Contract suite: `usertokentest.RunAll`.
- **revoke.go** — `TokenRevoker`, `UserTokens.Revoke` (revoke at the provider, then delete; keeps the record on any failure), `GitHubRevoker` (`/token` or, with `RevokeGrant`, `/grant`; only 204 succeeds), `ErrNoRevoker`.
- **secretref.go** — `SecretRef` (`env:NAME`, `file:PATH`, with PATH absolute for the host OS); a bare value is refused. Package doc.
- **static.go** — `Static`: a fixed secret from a `SecretRef`, read on every call.
- **accesstoken.go** — `AccessTokenSource`: any source as `Token() (string, error)`, for `client.TokenSource` and mcpkit's `core.TokenSource`. It passes `Invalidate` on to the source.
- **entra/** — `entra.Source`: Microsoft Entra ID tokens for any resource, by client secret, certificate assertion, managed identity (IMDS or App Service) or workload identity's token file. Managed identity URLs come only from `Option`s. `entra/entratest` is a fake Entra (issue 613).
- **cached.go** — `CachedSource`: caches what a fetch function returns until shortly before expiry, one fetch for concurrent callers.
- **exchange/** — `exchange.Source`: RFC 8693 exchange of a user's token for one server's, cached. Refuses a JWT without the `aud` asked for (issue 619).
- **githubtest/** — fake GitHub: checks App JWTs, issues installation tokens and single-use-refresh user tokens, revokes tokens and grants, and serves `/user` and `/installation/repositories` for live tokens.

## Dependencies
`client/` (`exchange/` only), `keys/` (Sealer), `utils/` (RSA key size), `golang.org/x/oauth2`, `golang-jwt/v5`.
