unit U_WebAuthn_Authentication;

{$mode objfpc}{$H+}

interface

uses U_WebAuthn_Types;

function VerifyAuthentication(const Config: TWebAuthnConfig;
  const Store: IWebAuthnStore; const ExpectedUserId: RawByteString;
  const ResponseJson: RawByteString; out Credential: TWebAuthnCredential;
  out ErrorCode, ErrorMessage: RawByteString): Boolean;

implementation

uses SysUtils, DateUtils, fpjson, jsonparser, U_WebAuthn_Base64Url,
  U_WebAuthn_AuthData, U_WebAuthn_Crypto;

function Fail(const Code, MessageText: RawByteString; out ErrorCode,
  ErrorMessage: RawByteString): Boolean;
begin ErrorCode := Code; ErrorMessage := MessageText; Result := False; end;

function IsAllowedOrigin(const Config: TWebAuthnConfig; const Origin: RawByteString): Boolean;
var I: SizeInt;
begin
  Result := False;
  for I := 0 to High(Config.AllowedOrigins) do
    if (Origin <> '') and (Origin = Config.AllowedOrigins[I]) then Exit(True);
end;

function VerifyAuthentication(const Config: TWebAuthnConfig;
  const Store: IWebAuthnStore; const ExpectedUserId: RawByteString;
  const ResponseJson: RawByteString; out Credential: TWebAuthnCredential;
  out ErrorCode, ErrorMessage: RawByteString): Boolean;
var Root, Resp, ClientData, UserHandle: TJSONData; AuthData: TWebAuthnAuthenticatorData;
  ResponseId, RawId, ClientDataBytes, ChallengeBytes, AuthDataBytes,
  Signature, ClientHash, SignedData, RpIdHash, RpIdBytes, UserHandleBytes,
  ExpectedHandle: TBytes;
  ClientRaw, Origin, UserId: RawByteString; Context: TWebAuthnChallenge;
  NowUtc: TDateTime; NewCount: Cardinal; ClientLen: SizeInt;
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
    Exit(Fail('response_size', 'Authentication response is empty or too large', ErrorCode, ErrorMessage));
  Root := nil; Resp := nil; ClientData := nil;
  try
    try Root := GetJSON(ResponseJson); except
      Exit(Fail('json_invalid', 'Authentication response is not valid JSON', ErrorCode, ErrorMessage));
    end;
    if (Root = nil) or (Root.JSONType <> jtObject) or (Root.FindPath('type') = nil) or
       (Root.FindPath('id') = nil) or (Root.FindPath('rawId') = nil) or (Root.FindPath('response') = nil) then
      Exit(Fail('response_invalid', 'Credential type, id, rawId, or response is missing', ErrorCode, ErrorMessage));
    if (Root.FindPath('type').JSONType <> jtString) or (Root.FindPath('type').AsString <> 'public-key') then
      Exit(Fail('type_invalid', 'Credential type must be public-key', ErrorCode, ErrorMessage));
    if (Root.FindPath('id').JSONType <> jtString) or (Root.FindPath('rawId').JSONType <> jtString) or
       (Root.FindPath('response').JSONType <> jtObject) then
      Exit(Fail('response_invalid', 'Credential IDs must be strings and response must be an object', ErrorCode, ErrorMessage));
    if not Base64UrlDecode(Root.FindPath('id').AsString, ResponseId, 1024) or
       not Base64UrlDecode(Root.FindPath('rawId').AsString, RawId, 1024) or
       (Length(ResponseId) = 0) or not ConstantTimeEqual(ResponseId, RawId) then
      Exit(Fail('credential_id_invalid', 'Credential IDs are malformed or do not match', ErrorCode, ErrorMessage));
    if not Store.FindCredential(RawId, Credential) then
      Exit(Fail('credential_unknown', 'Credential is not registered', ErrorCode, ErrorMessage));
    if Credential.Revoked then Exit(Fail('credential_revoked', 'Credential has been revoked', ErrorCode, ErrorMessage));
    if (Credential.Algorithm <> -7) or (Credential.PublicKey.Algorithm <> -7) or
       (Credential.PublicKey.KeyType <> 2) or (Credential.PublicKey.Curve <> 1) then
      Exit(Fail('credential_algorithm', 'Stored credential is not an ES256 P-256 key', ErrorCode, ErrorMessage));
    if not ConstantTimeEqual(Credential.CredentialId, RawId) then
      Exit(Fail('credential_id_mismatch', 'Store returned a different credential ID', ErrorCode, ErrorMessage));
    if (Length(Credential.PublicKey.X) <> 32) or (Length(Credential.PublicKey.Y) <> 32) then
      Exit(Fail('credential_key_invalid', 'Stored credential public key is invalid', ErrorCode, ErrorMessage));

    Resp := Root.FindPath('response');
    if (Resp.FindPath('clientDataJSON') = nil) or (Resp.FindPath('authenticatorData') = nil) or
       (Resp.FindPath('signature') = nil) then
      Exit(Fail('response_invalid', 'clientDataJSON, authenticatorData, or signature is missing', ErrorCode, ErrorMessage));
    if (Resp.FindPath('clientDataJSON').JSONType <> jtString) or
       (Resp.FindPath('authenticatorData').JSONType <> jtString) or
       (Resp.FindPath('signature').JSONType <> jtString) then
      Exit(Fail('response_invalid', 'Authentication response binary fields must be strings', ErrorCode, ErrorMessage));
    if not Base64UrlDecode(Resp.FindPath('clientDataJSON').AsString, ClientDataBytes, 65536) or
       not Base64UrlDecode(Resp.FindPath('authenticatorData').AsString, AuthDataBytes, 65536) or
       not Base64UrlDecode(Resp.FindPath('signature').AsString, Signature, 1024) then
      Exit(Fail('response_encoding', 'Authentication response contains invalid Base64URL', ErrorCode, ErrorMessage));
    ClientLen := Length(ClientDataBytes); SetLength(ClientRaw, ClientLen);
    if ClientLen > 0 then Move(ClientDataBytes[0], ClientRaw[1], ClientLen);
    try ClientData := GetJSON(ClientRaw); except
      Exit(Fail('client_data_invalid', 'clientDataJSON is not valid JSON', ErrorCode, ErrorMessage));
    end;
    if (ClientData = nil) or (ClientData.JSONType <> jtObject) or
       (ClientData.FindPath('type') = nil) or (ClientData.FindPath('challenge') = nil) or
       (ClientData.FindPath('origin') = nil) then
      Exit(Fail('client_data_invalid', 'clientDataJSON is missing required fields', ErrorCode, ErrorMessage));
    if (ClientData.FindPath('type').JSONType <> jtString) or
       (ClientData.FindPath('type').AsString <> 'webauthn.get') then
      Exit(Fail('client_data_type', 'Client data type is not webauthn.get', ErrorCode, ErrorMessage));
    if (ClientData.FindPath('challenge').JSONType <> jtString) or
       not Base64UrlDecode(ClientData.FindPath('challenge').AsString, ChallengeBytes, 64) or
       (Length(ChallengeBytes) <> 32) then
      Exit(Fail('challenge_invalid', 'Client challenge is malformed', ErrorCode, ErrorMessage));
    NowUtc := UnixToDateTime(DateTimeToUnix(Now), True);
    if not Store.ConsumeChallenge(ChallengeBytes, woAuthentication, ExpectedUserId, NowUtc, Context) then
      Exit(Fail('challenge_invalid', 'Challenge is expired, unknown, or already consumed', ErrorCode, ErrorMessage));
    if (Length(Context.Value) <> 32) or not ConstantTimeEqual(Context.Value, ChallengeBytes) or
       (Context.Operation <> woAuthentication) or (Context.UserId = '') then
      Exit(Fail('challenge_context', 'Stored challenge context does not match this authentication', ErrorCode, ErrorMessage));
    if Context.ExpiresAt <= NowUtc then
      Exit(Fail('challenge_expired', 'Authentication challenge has expired', ErrorCode, ErrorMessage));
    UserId := Context.UserId;
    if (ExpectedUserId <> '') and (ExpectedUserId <> UserId) then
      Exit(Fail('user_mismatch', 'Challenge belongs to a different user', ErrorCode, ErrorMessage));
    if Credential.UserId <> UserId then
      Exit(Fail('credential_user_mismatch', 'Credential does not belong to the challenge user', ErrorCode, ErrorMessage));
    Origin := ClientData.FindPath('origin').AsString;
    if (ClientData.FindPath('origin').JSONType <> jtString) or not IsAllowedOrigin(Config, Origin) then
      Exit(Fail('origin_invalid', 'Origin is not in the trusted Origin list', ErrorCode, ErrorMessage));
    if not ParseAuthenticatorData(AuthDataBytes, AuthData) then
      Exit(Fail('authenticator_data', 'Authenticator data is malformed', ErrorCode, ErrorMessage));
    if AuthData.HasExtensions then
      Exit(Fail('extensions_unsupported', 'WebAuthn extensions are outside this version scope', ErrorCode, ErrorMessage));
    if AuthData.HasAttestedCredentialData then
      Exit(Fail('authenticator_data', 'Assertion must not contain attested credential data', ErrorCode, ErrorMessage));
    if (AuthData.Flags and AuthFlagUP) = 0 then
      Exit(Fail('user_presence_required', 'Authenticator did not confirm user presence', ErrorCode, ErrorMessage));
    if (AuthData.Flags and AuthFlagUV) = 0 then
      Exit(Fail('user_verification_required', 'Authenticator did not confirm user verification', ErrorCode, ErrorMessage));
    RpIdBytes := BytesOf(Config.RPId); RpIdHash := Sha256(RpIdBytes);
    if not ConstantTimeEqual(RpIdHash, AuthData.RpIdHash) then
      Exit(Fail('rp_id_hash_invalid', 'Authenticator RP ID hash does not match configured RP ID', ErrorCode, ErrorMessage));
    UserHandle := Resp.FindPath('userHandle');
    if (UserHandle <> nil) and (UserHandle.JSONType <> jtNull) then begin
      if (UserHandle.JSONType <> jtString) or not Base64UrlDecode(UserHandle.AsString, UserHandleBytes, 64) then
        Exit(Fail('user_handle_invalid', 'userHandle is malformed', ErrorCode, ErrorMessage));
      ExpectedHandle := BytesOf(UserId);
      if not ConstantTimeEqual(UserHandleBytes, ExpectedHandle) then
        Exit(Fail('user_handle_mismatch', 'userHandle does not match the credential owner', ErrorCode, ErrorMessage));
    end;

    ClientHash := Sha256(ClientDataBytes);
    SetLength(SignedData, Length(AuthDataBytes)+Length(ClientHash));
    if Length(AuthDataBytes) > 0 then Move(AuthDataBytes[0], SignedData[0], Length(AuthDataBytes));
    Move(ClientHash[0], SignedData[Length(AuthDataBytes)], Length(ClientHash));
    if not VerifyEs256(Credential.PublicKey.X, Credential.PublicKey.Y, SignedData, Signature) then
      Exit(Fail('signature_invalid', 'ES256 signature verification failed', ErrorCode, ErrorMessage));
    if (Credential.SignCount <> 0) and (AuthData.SignCount <> 0) and
       (AuthData.SignCount <= Credential.SignCount) then
      Exit(Fail('sign_count_rollback', 'Authenticator sign count did not increase', ErrorCode, ErrorMessage));
    NewCount := Credential.SignCount;
    if AuthData.SignCount > 0 then NewCount := AuthData.SignCount;
    if not Store.UpdateCredentialUse(RawId, NewCount, NowUtc) then
      Exit(Fail('credential_update_failed', 'Credential was revoked or changed during verification', ErrorCode, ErrorMessage));
    Credential.SignCount := NewCount; Credential.LastUsedAt := NowUtc;
    Result := True;
  finally
    ClientData.Free; Root.Free;
  end;
end;

end.
