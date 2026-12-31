# Spring Authorization Server Demo

[![CI](https://github.com/pazuuuuu/auth-server-demo/actions/workflows/ci.yml/badge.svg)](https://github.com/pazuuuuu/auth-server-demo/actions/workflows/ci.yml)

A secure, customizable Authentication Server built with **Spring Boot 3** and **Spring Authorization Server**.
This project demonstrates a production-ready OIDC provider implementation with advanced security features.

## Features

- **OpenID Connect (OIDC) Provider**
  - Authorization Code Flow with PKCE
  - Custom Consent Page support (extensible)
- **Custom Login UI**
  - Styled with Thymeleaf and CSS
  - Responsive design
- **Advanced Security**
  - **Scope-based Refresh Token Expiration**: Tokens with `mobile_access` scope last 30 days; others follow default policy.
  - **NIST SP 800-63B-style Password Validation**: Checks length and a bundled list of common passwords (no composition rules). The minimum is 8 characters, below the 15 that SP 800-63B-4 requires for password-only sign-in. The list comes from Django; see `src/main/resources/common-passwords.LICENSE.txt`.
- **Forgot Password Flow**
  - Secure email-based password reset simulation (in the `dev` profile the reset link is written to the log; other profiles send nothing until a mail notifier is configured).
  - Token-based verification.
- **Passkey (WebAuthn) Support**
  - Passwordless login using Touch ID, Face ID, or YubiKey.
  - Seamless integration with Spring Security WebAuthn.

## Prerequisites

- **Java 17** or higher
- **Maven** (Wrapper included)

## Getting Started

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd auth-server
   ```

2. **Set the environment variables** (see `.env.example`)
   | Variable | Required | Notes |
   |---|---|---|
   | `DB_URL` / `DB_USERNAME` / `DB_PASSWORD` | yes | PostgreSQL (Supabase). A non-local `DB_URL` must use `sslmode=verify-full` (`docs/deploy.md` §4) |
   | `OIDC_CLIENT_SECRET` | yes | secret of the demo client `oidc-client`; at least 32 random characters (the app refuses to start otherwise) |
   | `JWT_SIGNING_KEY` | yes (outside `dev`) | RSA private key (PKCS#8 PEM, 2048 bits or more) that signs ID and access tokens, e.g. `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048`. The app refuses to start without it; the `dev` profile falls back to a per-process key |
   | `JWT_PREVIOUS_PUBLIC_KEYS` | during key rotation | public key(s) (PEM) of the previous signing key, published in the JWKS so tokens it signed stay verifiable |
   | `MANAGEMENT_PORT` | no | port for `/actuator/prometheus` and `/actuator/health` (default `8081`). Keep it private: expose it only to Prometheus, never through the public load balancer |
   | `APP_BASE_URL` | yes (outside `dev`) | public https base URL used in password reset links (defaults to `http://localhost:8080`, so set it in production even when `APP_ISSUER` is set). Outside `dev`, it is also the issuer unless `APP_ISSUER` is set; then it must be https with no path or trailing slash, or startup fails |
   | `APP_ISSUER` | no | issuer URL (`iss` of tokens, metadata and authorization responses). Defaults to `APP_BASE_URL` (`dev`: `http://localhost:8080`). Startup fails if neither is set, or if it is not https, or has a path, a trailing slash, a query, a fragment, or an uppercase scheme or host. http is allowed only for `localhost`, `127.0.0.1` or `[::1]`, and only when `app.issuer-allow-http-loopback=true`: the `dev` profile and the tests set it; production sets it to `false` (it can be overridden by the environment variable `APP_ISSUER_ALLOW_HTTP_LOOPBACK`, so never set that in production). Clients compare it exactly, so keep the URL they already use. Its host is also the passkey RP ID, and the issuer is the allowed passkey origin |
   | `SPA_ORIGIN` | no | origin of the browser-only test RP (`test-spa/`); it becomes that client's redirect URI, post-logout redirect URI and the only CORS origin. Defaults to `http://127.0.0.1:9100`. Must be https, or http on `127.0.0.1` / `[::1]`, with no path or trailing slash, or startup fails |
   | `SIGNUP_ENABLED` | no | whether anyone can create an account at `/signup` (default `true`). `false` returns 404 and hides the link |
   | `SIGNUP_MAX_USERS` | no | the most accounts `/signup` may create (default `100`); others are not counted. Lowering it below the current count refuses sign-ups until accounts are deleted |
   | `CLIENT_IP_HEADER` | behind Cloudflare | header Tomcat reads the client address from, only for requests from a trusted (internal) proxy. Leave it unset unless `FORWARD_HEADERS_STRATEGY=native` (a non-empty value makes Tomcat trust proxy headers even with `none`); unset means `X-Forwarded-For`. On Render set to `CF-Connecting-IP`: the right-most `X-Forwarded-For` entry there is a Cloudflare edge, so sign-up limits would be per edge, not per client |
   | `LOGIN_MAX_FAILURES_PER_USER_AND_CLIENT` / `LOGIN_MAX_FAILURES_PER_CLIENT` / `LOGIN_MAX_FAILURES_PER_USER` | no | failed password sign-ins allowed per hour for one username from one client address / per client address / per username (defaults `10` / `30` / `100`). When any is reached, sign-in is refused before the password is checked, even with the right password. Each must be 1 or more, or startup fails. Counts are in memory and reset on restart |
   | `SIGNUP_ATTEMPTS_PER_HOUR` | no | sign-up submissions allowed per client address per hour (default `10`; IPv6 is counted per /64). Must be 1 or more, or startup fails. Counts are in memory and reset on restart |
   | `PORT` | no | HTTP port (default `8080`; hosting platforms such as Render set it) |
   | `FORWARD_HEADERS_STRATEGY` | behind a TLS-terminating proxy | set to `native` so the server trusts `X-Forwarded-Proto` from the proxy and builds https redirects (without it, signing in with a passkey does not return to the RP). Default `none` |
   | `SPRING_PROFILES_ACTIVE=dev` | development only | DEBUG logs, the demo user, and reset links written to the log |
   | `DEMO_USER_PASSWORD` | development only | password of the demo user `user` (dev profile) |

3. **Run the application**
   ```bash
   ./mvnw spring-boot:run
   ```
   The server will start at `http://localhost:8080` (use `localhost`, not `127.0.0.1`: in `dev` it is the issuer, and its host is the passkey RP ID; browsers reject an IP address as an RP ID).

4. **Verify Installation**
   - **Discovery Endpoint**: [http://localhost:8080/.well-known/openid-configuration](http://localhost:8080/.well-known/openid-configuration)
   - **Login Page**: [http://localhost:8080/login](http://localhost:8080/login)

## Testing

### Automated tests / CI
```bash
./mvnw verify
```
Tests use an in-memory H2 database (`src/test/resources/application.properties`), so no Supabase credentials are needed.
GitHub Actions (`.github/workflows/ci.yml`) runs the same command on every pull request and every push to `main`.

### OIDC Flow
You can use [OIDC Debugger](https://oidcdebugger.com/) to test the authentication flow:
- **Authorize URI**: `http://localhost:8080/oauth2/authorize`
- **Client ID**: `oidc-client`
- **Scope**: `openid profile mobile_access` (Add `mobile_access` to test long-lived tokens)
- **PKCE**: `S256` (required — the client is registered with `requireProofKey(true)`)
- **Client secret**: the value of `OIDC_CLIENT_SECRET`

### Test RP (browser)
To deploy to Render (the server as a Docker web service and `test-spa/` as a static site, with Supabase as the database), see [`docs/deploy.md`](docs/deploy.md) (in Japanese) and [`render.yaml`](render.yaml).

A small relying party in [`test-rp/`](test-rp/) lets you try the login flow from the RP side in your browser: start this server, then `OIDC_CLIENT_SECRET=… ./mvnw -f test-rp/pom.xml spring-boot:run`, and open `http://127.0.0.1:9000`. If this server's issuer is not `http://localhost:8080`, pass it to the test RP as `AUTH_ISSUER` (not `APP_ISSUER`, which is this server's own setting). A browser-only single-page app in [`test-spa/`](test-spa/) (a public client with PKCE; tokens are kept in memory only) does the same without a server of its own: `cd test-spa && npm ci && npm run dev`, then open `http://127.0.0.1:9100` (set `VITE_AUTH_ISSUER` if the issuer differs). To run this server without PostgreSQL (in-memory H2), use `DEMO_USER_PASSWORD=… OIDC_CLIENT_SECRET=… scripts/run-local.sh`. An end-to-end test in [`e2e/`](e2e/) starts all three and drives both test RPs in Chromium with Playwright, including passkey registration and sign-in with a virtual authenticator (`./mvnw -DskipTests test-compile`, `(cd test-spa && npm ci)`, then `cd e2e && npm ci && npx playwright install chromium && npx playwright test`); CI runs it on every pull request and push to main. See [`docs/test-rp.md`](docs/test-rp.md) (in Japanese).

### Passkey (WebAuthn)
1. Run with the `dev` profile and log in as `user` with the password you set in `DEMO_USER_PASSWORD` (see `.env.example`; the demo user is created only in the `dev` profile).
2. On the Welcome page, click **Register Passkey**.
3. Log out and use **Sign in with Passkey** on the login screen.

A challenge is valid for 5 minutes and only once. User verification (a fingerprint, face or PIN) is preferred but not required. Before registering a passkey, you confirm your password again unless you signed in within the last 5 minutes.

The RP ID (the domain a passkey is bound to) is taken from the issuer's host. Changing the issuer's host later makes passkeys already registered unusable; users must register them again.

## Monitoring (SLOs)

SLIs, SLOs and the error budget policy are defined in [`docs/SLO.md`](docs/SLO.md).

- Metrics: `http://localhost:8081/actuator/prometheus` (management port only; not served on 8080). The SLI metric is `authserver_http_requests_seconds{endpoint,status_class}`.
- Alerts: load [`monitoring/prometheus/slo-rules.yml`](monitoring/prometheus/slo-rules.yml) into Prometheus. It is generated by [Sloth](https://sloth.dev) from [`monitoring/sloth/authserver.yml`](monitoring/sloth/authserver.yml); edit the definition and run `monitoring/generate.sh` (needs `sloth` v0.11.0 and `promtool` on `PATH`). CI fails if the generated file is out of date.

## Troubleshooting

### Passkey Issues
- **Registration Failed**: Check server logs. Ensure the JSON payload matches the server's `RelyingPartyPublicKey` structure.
- **Login 404**: Ensure the client is using `/webauthn/authenticate/options` (not `/login/webauthn/options`).
- **Login 403**: Ensure the "Sign in with Passkey" button is `type="button"` to prevent form submission.
- **Bad Origin / RP ID mismatch**: the passkey RP ID is the host of the issuer and the allowed origin is the issuer itself (`APP_ISSUER`, or `APP_BASE_URL`). Open the login page at exactly that URL (in `dev`, `http://localhost:8080`, not `127.0.0.1`). The host must be a domain name: browsers reject an IP address as an RP ID (the server logs a warning). Passkeys require HTTPS outside `localhost`.

## License
MIT
