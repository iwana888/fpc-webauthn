unit U_WebAuthn_Registration;

{$mode objfpc}{$H+}

interface

uses U_WebAuthn_Types;

function VerifyRegistration(const Config: TWebAuthnConfig;
  const Store: IWebAuthnStore; const ResponseJson: RawByteString;
  out Credential: TWebAuthnCredential; out ErrorCode, ErrorMessage: RawByteString): Boolean;

implementation

uses SysUtils, DateUtils, fpjson, jsonparser, U_WebAuthn_Base64Url,
  U_WebAuthn_Cbor, U_WebAuthn_AuthData, U_WebAuthn_Crypto;

function Fail(const Code, MessageText: RawByteString; out ErrorCode,
  ErrorMessage: RawByteString): Boolean;
begin
  ErrorCode := Code; ErrorMessage := MessageText; Result := False;
end;

function IsAllowedOrigin(const Config: TWebAuthnConfig; const Origin: RawByteString): Boolean;
var I: SizeInt;
begin
  Result := False;
  for I := 0 to High(Config.AllowedOrigins) do
    if (Origin <> '') and (Origin = Config.AllowedOrigins[I]) then Exit(True);
end;

function VerifyRegistration(const Config: TWebAuthnConfig;
  const Store: IWebAuthnStore; const ResponseJson: RawByteString;
  out Credential: TWebAuthnCredential; out ErrorCode, ErrorMessage: RawByteString): Boolean;
var Root, Resp, ClientData: TJSONData; Attestation, AuthData: TCborValue;
  ResponseId, RawId, ClientDataBytes, ChallengeBytes, AttestationBytes,
  RpIdBytes, RpIdHash: TBytes;
  ClientRaw, Fmt, Origin, ClientType: RawByteString;
  Context: TWebAuthnChallenge; ParsedAuth: TWebAuthnAuthenticatorData;
  NowUtc: TDateTime; ClientLen: SizeInt;
begin
  Credential.CredentialId := nil; Credential.UserId := '';
  Credential.PublicKey.X := nil; Credential.PublicKey.Y := nil;
  Credential.PublicKey.KeyType := 0; Credential.PublicKey.Algorithm := 0;
  Credential.PublicKey.Curve := 0; Credential.Algorithm := 0;
  Credential.SignCount := 0; Credential.AAGUID := nil;
  Credential.CreatedAt := 0; Credential.LastUsedAt := 0; Credential.Revoked := False;
  ErrorCode := ''; ErrorMessage := ''; Result := False;
  if Store = nil then Exit(Fail('store_missing', 'WebAuthn storage is required', ErrorCode, ErrorMessage));
  if (Config.RPId = '') or (Length(Config.AllowedOrigins) = 0) then
    Exit(Fail('config_invalid', 'RP ID and at least one allowed Origin are required', ErrorCode, ErrorMessage));
  if (Length(ResponseJson) = 0) or (Length(ResponseJson) > 1048576) then
    Exit(Fail('response_size', 'Registration response is empty or too large', ErrorCode, ErrorMessage));

  Root := nil; Resp := nil; ClientData := nil; Attestation := nil; AuthData := nil;
  try
    try Root := GetJSON(ResponseJson); except
      Exit(Fail('json_invalid', 'Registration response is not valid JSON', ErrorCode, ErrorMessage));
    end;
    if (Root = nil) or (Root.JSONType <> jtObject) then
      Exit(Fail('response_invalid', 'Registration response must be a JSON object', ErrorCode, ErrorMessage));
    if Root.FindPath('type') = nil then Exit(Fail('type_missing', 'Credential type is missing', ErrorCode, ErrorMessage));
    if (Root.FindPath('type').JSONType <> jtString) or (Root.FindPath('type').AsString <> 'public-key') then
      Exit(Fail('type_invalid', 'Credential type must be public-key', ErrorCode, ErrorMessage));
    if (Root.FindPath('id') = nil) or (Root.FindPath('rawId') = nil) or (Root.FindPath('response') = nil) then
      Exit(Fail('response_invalid', 'Credential id, rawId, or response is missing', ErrorCode, ErrorMessage));
    if Root.FindPath('response').JSONType <> jtObject then
      Exit(Fail('response_invalid', 'Credential response must be a JSON object', ErrorCode, ErrorMessage));
    if (Root.FindPath('id').JSONType <> jtString) or (Root.FindPath('rawId').JSONType <> jtString) then
      Exit(Fail('credential_id_encoding', 'Credential IDs must be strings', ErrorCode, ErrorMessage));
    if not Base64UrlDecode(Root.FindPath('id').AsString, ResponseId, 1024) or
       not Base64UrlDecode(Root.FindPath('rawId').AsString, RawId, 1024) then
      Exit(Fail('credential_id_encoding', 'Credential ID is not valid Base64URL', ErrorCode, ErrorMessage));
    if (Length(ResponseId) = 0) or not ConstantTimeEqual(ResponseId, RawId) then
      Exit(Fail('credential_id_mismatch', 'id and rawId do not match', ErrorCode, ErrorMessage));
    Resp := Root.FindPath('response');
    if (Resp.FindPath('clientDataJSON') = nil) or (Resp.FindPath('attestationObject') = nil) then
      Exit(Fail('response_invalid', 'clientDataJSON or attestationObject is missing', ErrorCode, ErrorMessage));
    if (Resp.FindPath('clientDataJSON').JSONType <> jtString) or
       (Resp.FindPath('attestationObject').JSONType <> jtString) then
      Exit(Fail('response_invalid', 'clientDataJSON and attestationObject must be strings', ErrorCode, ErrorMessage));
    if not Base64UrlDecode(Resp.FindPath('clientDataJSON').AsString, ClientDataBytes, 65536) then
      Exit(Fail('client_data_encoding', 'clientDataJSON is not valid Base64URL', ErrorCode, ErrorMessage));
    ClientLen := Length(ClientDataBytes); SetLength(ClientRaw, ClientLen);
    if ClientLen > 0 then Move(ClientDataBytes[0], ClientRaw[1], ClientLen);
    try ClientData := GetJSON(ClientRaw); except
      Exit(Fail('client_data_invalid', 'clientDataJSON is not valid JSON', ErrorCode, ErrorMessage));
    end;
    if (ClientData = nil) or (ClientData.JSONType <> jtObject) then
      Exit(Fail('client_data_invalid', 'clientDataJSON must be a JSON object', ErrorCode, ErrorMessage));
    if (ClientData.FindPath('type') = nil) or (ClientData.FindPath('challenge') = nil) or
       (ClientData.FindPath('origin') = nil) then
      Exit(Fail('client_data_invalid', 'clientDataJSON is missing type, challenge, or origin', ErrorCode, ErrorMessage));
    ClientType := ClientData.FindPath('type').AsString;
    if (ClientData.FindPath('type').JSONType <> jtString) or (ClientType <> 'webauthn.create') then
      Exit(Fail('client_data_type', 'Client data type is not webauthn.create', ErrorCode, ErrorMessage));
    if (ClientData.FindPath('challenge').JSONType <> jtString) or
       not Base64UrlDecode(ClientData.FindPath('challenge').AsString, ChallengeBytes, 64) or
       (Length(ChallengeBytes) <> 32) then
      Exit(Fail('challenge_invalid', 'Client challenge is malformed', ErrorCode, ErrorMessage));

    NowUtc := UnixToDateTime(DateTimeToUnix(Now), True);
    if not Store.ConsumeChallenge(ChallengeBytes, woRegistration, '', NowUtc, Context) then
      Exit(Fail('challenge_invalid', 'Challenge is expired, unknown, or already consumed', ErrorCode, ErrorMessage));
    if (Length(Context.Value) <> 32) or not ConstantTimeEqual(Context.Value, ChallengeBytes) then
      Exit(Fail('challenge_context', 'Stored challenge context does not match', ErrorCode, ErrorMessage));
    if (Context.Operation <> woRegistration) or (Context.UserId = '') then
      Exit(Fail('challenge_context', 'Challenge is not bound to a registration user', ErrorCode, ErrorMessage));
    if Context.ExpiresAt <= NowUtc then
      Exit(Fail('challenge_expired', 'Registration challenge has expired', ErrorCode, ErrorMessage));

    Origin := ClientData.FindPath('origin').AsString;
    if (ClientData.FindPath('origin').JSONType <> jtString) or not IsAllowedOrigin(Config, Origin) then
      Exit(Fail('origin_invalid', 'Origin is not in the trusted Origin list', ErrorCode, ErrorMessage));
    if not Base64UrlDecode(Resp.FindPath('attestationObject').AsString, AttestationBytes, 65536) then
      Exit(Fail('attestation_encoding', 'attestationObject is not valid Base64URL', ErrorCode, ErrorMessage));
    if not CborDecode(AttestationBytes, Attestation, 65536, 16, 2048) then
      Exit(Fail('attestation_cbor', 'attestationObject is malformed CBOR', ErrorCode, ErrorMessage));
    if (Attestation.Kind <> ckMap) or (Length(Attestation.Items) <> 6) then
      Exit(Fail('attestation_shape', 'Attestation object must contain exactly fmt, authData, and attStmt', ErrorCode, ErrorMessage));
    AuthData := Attestation.MapValue('authData');
    if (Attestation.MapValue('fmt') = nil) or (Attestation.MapValue('fmt').Kind <> ckText) or
       (Attestation.MapValue('attStmt') = nil) or (Attestation.MapValue('attStmt').Kind <> ckMap) or
       (Length(Attestation.MapValue('attStmt').Items) <> 0) or
       (AuthData = nil) or (AuthData.Kind <> ckBytes) then
      Exit(Fail('attestation_shape', 'Attestation object fields are invalid', ErrorCode, ErrorMessage));
    Fmt := Attestation.MapValue('fmt').TextValue;
    if Fmt <> 'none' then Exit(Fail('attestation_unsupported', 'Only none attestation is supported', ErrorCode, ErrorMessage));
    if not ParseAuthenticatorData(AuthData.BytesValue, ParsedAuth) then
      Exit(Fail('authenticator_data', 'Authenticator data is malformed or unsupported', ErrorCode, ErrorMessage));
    if ParsedAuth.HasExtensions then
      Exit(Fail('extensions_unsupported', 'WebAuthn extensions are outside this version scope', ErrorCode, ErrorMessage));
    if not ParsedAuth.HasAttestedCredentialData then
      Exit(Fail('attested_data_missing', 'Registration authenticator data has no attested credential data', ErrorCode, ErrorMessage));
    if (ParsedAuth.Flags and AuthFlagUP) = 0 then
      Exit(Fail('user_presence_required', 'Authenticator did not confirm user presence', ErrorCode, ErrorMessage));
    if (ParsedAuth.Flags and AuthFlagUV) = 0 then
      Exit(Fail('user_verification_required', 'Authenticator did not confirm user verification', ErrorCode, ErrorMessage));
    if not ConstantTimeEqual(ResponseId, ParsedAuth.CredentialId) then
      Exit(Fail('credential_id_mismatch', 'Response credential ID differs from attested credential ID', ErrorCode, ErrorMessage));
    RpIdBytes := BytesOf(Config.RPId); RpIdHash := Sha256(RpIdBytes);
    if not ConstantTimeEqual(RpIdHash, ParsedAuth.RpIdHash) then
      Exit(Fail('rp_id_hash_invalid', 'Authenticator RP ID hash does not match configured RP ID', ErrorCode, ErrorMessage));

    Credential.CredentialId := Copy(ParsedAuth.CredentialId);
    Credential.UserId := Context.UserId; Credential.PublicKey := ParsedAuth.PublicKey;
    Credential.Algorithm := ParsedAuth.PublicKey.Algorithm;
    Credential.SignCount := ParsedAuth.SignCount; Credential.AAGUID := Copy(ParsedAuth.AAGUID);
    Credential.CreatedAt := NowUtc; Credential.LastUsedAt := 0; Credential.Revoked := False;
    if not Store.SaveCredential(Credential) then
      Exit(Fail('credential_store_failed', 'Failed to save verified credential', ErrorCode, ErrorMessage));
    Result := True;
  finally
    Attestation.Free; ClientData.Free; Root.Free;
  end;
end;

end.
