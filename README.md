# FPC WebAuthn RP Core

A standalone WebAuthn Relying Party core written in Free Pascal. The core has no
HTTP server or database dependency: applications provide an `IWebAuthnStore`
implementation and pass WebAuthn JSON responses to `TWebAuthn`.

This repository also includes a working demo server built on the mORMot2
asynchronous HTTP server with SQLite persistence and a mobile-friendly browser
front end.

## Features

- Registration and authentication option generation with 32-byte OpenSSL random challenges.
- Base64URL encoding/decoding with canonical trailing-bit checks.
- Bounded CBOR decoding with depth, item-count and length limits.
- ES256/P-256 COSE public key parsing and Authenticator Data parsing.
- Registration verification for `fmt: none`, including one-time challenge
  consumption, exact Origin matching, RP ID hash, UP/UV checks, and credential
  public-key extraction.
- Authentication verification with ES256 signatures over
  `authenticatorData || SHA256(original clientDataJSON bytes)`.
- Both DER-encoded WebAuthn signatures and raw P1363 signatures are accepted.
- Credential ownership, revocation, and Sign Count checks.
- `IWebAuthnStore` boundary for challenge and credential persistence.
- Framework-independent public facade in `U_WebAuthn.pas`.
- Browser serialization helpers in `examples/webauthn-client.js`.
- Demo HTTP server using mORMot2 `THttpAsyncServer`.
- SQLite store implementation with atomic challenge consumption and atomic
  Sign Count updates.

Only ES256, P-256, SHA-256, `none` attestation, and required user verification
are supported. Other COSE algorithms, attestation formats, and WebAuthn
extensions are rejected.

## Verified platforms

The following combinations have been tested:

| Area | Status |
|---|---|
| FPC 3.2.2 on Windows | Core tests and demo server build/run successfully |
| Windows Chrome / Edge + Windows Hello | Registration and authentication passed |
| Android Chrome | Registration and authentication passed |
| Linux server | Demo server build/run passed under Linux/WSL |
| iPhone Safari over HTTPS | Not yet verified |

OpenSSL `libcrypto` is required at runtime. OpenSSL 3 has been verified;
OpenSSL 1.1 compatibility has not been independently confirmed.

## Repository layout

```text
.
├── U_WebAuthn*.pas          # WebAuthn core units
├── server/
│   ├── WebAuthnDemoServer.lpr  # mORMot2 async HTTP server
│   ├── U_DemoApi.pas           # HTTP/JSON adapter
│   ├── U_DemoStore.pas         # SQLite IWebAuthnStore implementation
│   ├── build.bat               # Windows build script
│   ├── bin/web/                # Browser demo front end
│   └── bin/                    # Build output
├── examples/
│   └── webauthn-client.js      # Browser-side serialization helpers
├── tests/
│   ├── WebAuthnCoreTests.lpr   # Console test suite
│   └── README.md               # Core test build instructions
├── data/                       # SQLite databases created at runtime
└── mORMot2/                    # External dependency, not committed here
```

## Dependencies

Clone the mORMot2 source tree into `mORMot2/` before building the demo server:

```bash
git clone https://github.com/synopse/mORMot2.git mORMot2
```

The repository root intentionally ignores `mORMot2/` so that upstream mORMot2
can be updated independently. The WebAuthn core itself does not depend on
mORMot2; only the demo server and SQLite store do.

## Core console tests

See [tests/README.md](tests/README.md). The suite covers Base64URL, SHA-256,
CBOR bounds, P1363/DER conversion, ES256 verification in both P1363 and DER
formats, COSE/Authenticator Data parsing, registration, authentication, Origin
matching, challenge replay rejection, Sign Count updates, and the public
facade.

Example on Windows:

```powershell
$fpc = 'D:\lazarus\fpc\3.2.2\bin\x86_64-win64\fpc.exe'
& $fpc -B -Fu'.' -FU'.\lib' -FE'.\bin' '.\tests\WebAuthnCoreTests.lpr'
& '.\bin\WebAuthnCoreTests.exe'
```

## Demo server

### Windows

```powershell
.\server\build.bat
.\server\bin\WebAuthnDemoServer.exe
```

Open:

```text
http://localhost:18080/
```

### Linux / WSL

Install FPC and OpenSSL runtime:

```bash
sudo apt update
sudo apt install -y fpc libssl3 sqlite3
cd /mnt/e/Git/fpc-webauthn
mkdir -p server/lib server/bin data
```

Build:

```bash
fpc -B -MDelphi -Sci -O2 \
  -Fi./mORMot2/src -Fi./mORMot2/src/core -Fi./mORMot2/src/net \
  -Fu. -Fu./server \
  -Fu./mORMot2/src/app -Fu./mORMot2/src/core -Fu./mORMot2/src/crypt \
  -Fu./mORMot2/src/db -Fu./mORMot2/src/lib -Fu./mORMot2/src/net \
  -Fu./mORMot2/src/orm -Fu./mORMot2/src/rest -Fu./mORMot2/src/soa \
  -Fu./mORMot2/src/script -Fu./mORMot2/src/misc -Fu./mORMot2/src/tools/mget \
  -Fl./mORMot2/static/x86_64-linux \
  -FU./server/lib -FE./server/bin -oWebAuthnDemoServer \
  ./server/WebAuthnDemoServer.lpr
```

Run:

```bash
./server/bin/WebAuthnDemoServer
```

If SQLite static linking fails, install `libsqlite3-0` and add
`-dNOSQLITE3STATIC` to the build command.

### Phone / HTTPS testing

The FPC server itself serves plain HTTP. For phone testing, terminate TLS with
ngrok, Caddy, or nginx:

```bash
ngrok http 18080
```

Then open the resulting HTTPS URL on the phone. The demo server automatically
derives RP ID and Origin from the request `Host` / `Origin`, so it works with
`localhost`, ngrok domains, or a reverse-proxy domain without code changes.

For production deployments, set RP ID and Origin explicitly instead of using
automatic derivation.

## Configuration

All settings are read from environment variables at startup.

| Variable | Default | Description |
|---|---|---|
| `WEBAUTHN_PORT` | `18080` | HTTP listen port |
| `WEBAUTHN_RP_ID` | derived | Relying Party ID; derived from request Host when unset |
| `WEBAUTHN_ORIGIN` | derived | Exact allowed Origin; derived from request Origin when unset |
| `WEBAUTHN_RP_NAME` | `Hotel Guest Demo` | RP display name |
| `WEBAUTHN_TIMEOUT` | `120` | Challenge lifetime in seconds |
| `WEBAUTHN_DB` | exe-relative `../../data/webauthn.db3` | SQLite database path |
| `WEBAUTHN_WEB_ROOT` | exe-relative `web`, fallback `tests/web` | Static web root |
| `WEBAUTHN_USER_ID` | `demo-user` | Fixed demo user ID |
| `WEBAUTHN_AUTHENTICATOR_ATTACHMENT` | `platform` | Registration authenticator attachment |
| `WEBAUTHN_RESIDENT_KEY` | `discouraged` | Resident key requirement |

Setting either `WEBAUTHN_RP_ID` or `WEBAUTHN_ORIGIN` disables automatic RP ID /
Origin derivation and uses the configured values.

## Demo API

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/health` | Health check |
| `POST` | `/api/webauthn/register/options` | Create registration challenge and options |
| `POST` | `/api/webauthn/register/verify` | Verify registration response |
| `POST` | `/api/webauthn/authenticate/options` | Create authentication challenge and options |
| `POST` | `/api/webauthn/authenticate/verify` | Verify assertion signature |
| `GET` | `/api/webauthn/credentials` | List credentials for the demo user |
| `POST` | `/api/webauthn/revoke` | Revoke a credential owned by the demo user |

The options endpoints return:

```json
{
  "publicKey": { "...": "standard WebAuthn publicKey options" },
  "challengeToken": "opaque compatibility token"
}
```

The verify endpoints accept:

```json
{
  "challengeToken": "...",
  "credential": { "...": "PublicKeyCredential JSON" }
}
```

`challengeToken` is kept for compatibility with the original front end. The
security decision is based on the challenge inside `clientDataJSON` and the
one-time challenge record in the store.

## Using the core directly

```pascal
var
  WebAuthn: TWebAuthn;
  Credential: TWebAuthnCredential;
  ErrorCode, ErrorMessage: RawByteString;
begin
  WebAuthn := TWebAuthn.Create(Config, Store);
  try
    OptionsJson := WebAuthn.GenerateRegistrationOptions(
      UserId, UserName, DisplayName);

    if not WebAuthn.VerifyRegistration(ResponseJson, Credential,
      ErrorCode, ErrorMessage) then
      ; // handle ErrorCode / ErrorMessage
  finally
    WebAuthn.Free;
  end;
end;
```

Applications must implement `IWebAuthnStore` from `U_WebAuthn_Types.pas`.

## Store requirements

Production adapters must make `ConsumeChallenge` a single atomic operation that
checks expiry, operation and user binding before consuming the challenge.
`UpdateCredentialUse` must atomically reject revoked credentials and counter
rollback while updating the last-used timestamp. A zero Sign Count remains
valid.

The included SQLite store uses mORMot2 `TSqlDataBase`, `BEGIN IMMEDIATE`
transactions, and a process-wide critical section to satisfy these
requirements. The in-memory store in the console tests is not production
persistence.

## Security notes

- Challenges are 32 bytes from OpenSSL `RAND_bytes`.
- Origin matching is exact, including scheme and port.
- RP ID hash is checked against SHA-256 of the configured RP ID.
- UP and UV flags are required.
- Challenge replay, revoked credentials, and Sign Count rollback are rejected.
- SQL statements are parameterized; no dynamic SQL is built from user input.
- Static file requests are constrained to the configured web root.
- No private key, biometric data, or challenge is written to logs.

The automatic RP ID / Origin mode is intended for demos and reverse-proxy
setups where the Host header is trusted. For production, prefer explicit RP ID
and Origin configuration.

## Current limitations

- This is a technical demo, not a production Guest Web / PMS integration.
- The demo uses a fixed test user and has no session system.
- HTTPS is provided by an external reverse proxy.
- Rate limiting is not implemented.
- Detailed verification error codes are returned for debugging.
- Consumed challenges are marked `used_at` but not automatically purged.
- iPhone Safari has not yet been verified.
- Production store examples, richer negative test vectors, and deployment
  integration guides are still pending.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).

mORMot2 is an external dependency and remains under its own license terms.
Refer to the mORMot2 repository for details.

## Before publishing as open source

- Remove local test artifacts such as `_MakeRegResponse.*`, `_auth-options.json`,
  generated `data/*.db3` files, and build outputs if they should not be shipped.
- Review the automatic Origin mode before exposing the demo publicly.
