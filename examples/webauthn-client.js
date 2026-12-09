// Browser helpers for the JSON options returned by TWebAuthn.
// The calling application sends the returned JSON to its own HTTP endpoint.

function base64urlToBytes(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function bytesToBase64url(value) {
  const bytes = new Uint8Array(value);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function registrationOptionsFromJson(json) {
  const options = structuredClone(json);
  options.challenge = base64urlToBytes(options.challenge);
  options.user.id = base64urlToBytes(options.user.id);
  for (const item of options.excludeCredentials ?? []) item.id = base64urlToBytes(item.id);
  return options;
}

function authenticationOptionsFromJson(json) {
  const options = structuredClone(json);
  options.challenge = base64urlToBytes(options.challenge);
  for (const item of options.allowCredentials ?? []) item.id = base64urlToBytes(item.id);
  return options;
}

function serializeRegistrationCredential(credential) {
  return {
    id: bytesToBase64url(credential.rawId),
    rawId: bytesToBase64url(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: bytesToBase64url(credential.response.clientDataJSON),
      attestationObject: bytesToBase64url(credential.response.attestationObject),
    },
  };
}

function serializeAuthenticationCredential(credential) {
  return {
    id: bytesToBase64url(credential.rawId),
    rawId: bytesToBase64url(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: bytesToBase64url(credential.response.clientDataJSON),
      authenticatorData: bytesToBase64url(credential.response.authenticatorData),
      signature: bytesToBase64url(credential.response.signature),
      userHandle: credential.response.userHandle
        ? bytesToBase64url(credential.response.userHandle)
        : null,
    },
  };
}

// Example:
// const options = await fetch("/webauthn/register/options").then((r) => r.json());
// const credential = await navigator.credentials.create({
//   publicKey: registrationOptionsFromJson(options),
// });
// await fetch("/webauthn/register/verify", {
//   method: "POST", headers: { "content-type": "application/json" },
//   body: JSON.stringify(serializeRegistrationCredential(credential)),
// });
//
// const request = await fetch("/webauthn/authenticate/options", {
//   method: "POST", headers: { "content-type": "application/json" },
//   body: JSON.stringify({ userId: "user-123" }),
// }).then((r) => r.json());
// const assertion = await navigator.credentials.get({
//   publicKey: authenticationOptionsFromJson(request),
// });
// await fetch("/webauthn/authenticate/verify", {
//   method: "POST", headers: { "content-type": "application/json" },
//   body: JSON.stringify(serializeAuthenticationCredential(assertion)),
// });
