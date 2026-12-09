# WebAuthn core Console tests

The independent Console suite runs without an HTTP server or database. It uses FPC's
`fcl-json` package and a runtime OpenSSL `libcrypto` library for ES256 verification
and secure random challenges.

From the repository root in PowerShell:

```powershell
New-Item -ItemType Directory -Force bin, lib | Out-Null
& 'D:\lazarus\fpc\3.2.2\bin\x86_64-win64\fpc.exe' `
  -B -Fu'.' -FU'.\lib' -FE'.\bin' '.\tests\WebAuthnCoreTests.lpr'
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& '.\bin\WebAuthnCoreTests.exe'
```

The tests cover Base64URL and SHA-256 vectors, CBOR and bounds checks, P1363/DER
conversion, OpenSSL ES256 valid/invalid signatures, COSE and Authenticator Data
parsing, registration options and none-attestation verification, exact Origin
matching, challenge replay rejection, authentication signature verification,
Sign Count updates, and the framework-independent facade.

The credential and challenge store in tests is an in-memory mock. Production
storage must implement atomic challenge consumption and atomic credential counter
updates as documented in `IWebAuthnStore`.
