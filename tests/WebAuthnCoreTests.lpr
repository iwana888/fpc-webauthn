program Phase1Tests;

{$mode objfpc}{$H+}

uses SysUtils, U_WebAuthn_Base64Url, U_WebAuthn_Cbor, U_WebAuthn_Crypto,
  U_WebAuthn_Cose, U_WebAuthn_AuthData, U_WebAuthn_Types,
  U_WebAuthn_Options, U_WebAuthn_Registration, U_WebAuthn_Authentication,
  U_WebAuthn, fpjson, jsonparser, DateUtils;

type
  TMockStore = class(TInterfacedObject, IWebAuthnStore)
  public
    LastChallenge: TWebAuthnChallenge;
    Saved: Boolean;
    StoredCredential: TWebAuthnCredential;
    CredentialSaved: Boolean;
    function SaveChallenge(const Challenge: TWebAuthnChallenge): Boolean;
    function ConsumeChallenge(const Value: TBytes; Operation: TWebAuthnOperation;
      const UserId: RawByteString; NowUtc: TDateTime;
      out Challenge: TWebAuthnChallenge): Boolean;
    function SaveCredential(const Credential: TWebAuthnCredential): Boolean;
    function FindCredential(const CredentialId: TBytes;
      out Credential: TWebAuthnCredential): Boolean;
    function ListCredentials(const UserId: RawByteString): TWebAuthnCredentials;
    function UpdateCredentialUse(const CredentialId: TBytes;
      NewSignCount: Cardinal; LastUsedAtUtc: TDateTime): Boolean;
    function RevokeCredential(const CredentialId: TBytes): Boolean;
  end;

function TMockStore.SaveChallenge(const Challenge: TWebAuthnChallenge): Boolean;
begin LastChallenge := Challenge; Saved := True; Result := True; end;
function TMockStore.ConsumeChallenge(const Value: TBytes; Operation: TWebAuthnOperation;
  const UserId: RawByteString; NowUtc: TDateTime; out Challenge: TWebAuthnChallenge): Boolean;
begin
  Result := Saved and (Operation = LastChallenge.Operation) and
    ((UserId = '') or (UserId = LastChallenge.UserId)) and
    (NowUtc < LastChallenge.ExpiresAt) and ConstantTimeEqual(Value, LastChallenge.Value);
  if Result then begin Challenge := LastChallenge; Saved := False; end;
end;
function TMockStore.SaveCredential(const Credential: TWebAuthnCredential): Boolean;
begin StoredCredential := Credential; CredentialSaved := True; Result := True; end;
function TMockStore.FindCredential(const CredentialId: TBytes; out Credential: TWebAuthnCredential): Boolean;
begin
  Result := CredentialSaved and ConstantTimeEqual(CredentialId, StoredCredential.CredentialId);
  if Result then Credential := StoredCredential;
end;
function TMockStore.ListCredentials(const UserId: RawByteString): TWebAuthnCredentials;
begin
  Result := nil;
  if CredentialSaved and (StoredCredential.UserId = UserId) then begin
    SetLength(Result, 1); Result[0] := StoredCredential;
  end else Result := nil;
end;
function TMockStore.UpdateCredentialUse(const CredentialId: TBytes; NewSignCount: Cardinal;
  LastUsedAtUtc: TDateTime): Boolean;
begin
  Result := CredentialSaved and not StoredCredential.Revoked and
    ConstantTimeEqual(CredentialId, StoredCredential.CredentialId) and
    ((StoredCredential.SignCount = 0) or (NewSignCount = 0) or (NewSignCount > StoredCredential.SignCount));
  if Result then begin StoredCredential.SignCount := NewSignCount; StoredCredential.LastUsedAt := LastUsedAtUtc; end;
end;
function TMockStore.RevokeCredential(const CredentialId: TBytes): Boolean;
begin
  Result := CredentialSaved and ConstantTimeEqual(CredentialId, StoredCredential.CredentialId);
  if Result then StoredCredential.Revoked := True;
end;

procedure Check(Condition: Boolean; const MessageText: string);
begin
  if not Condition then begin WriteLn('FAIL: ', MessageText); Halt(1); end;
end;

function Bytes(const Values: array of Byte): TBytes;
var I: Integer;
begin Result := nil; SetLength(Result, Length(Values)); for I := 0 to High(Values) do Result[I] := Values[I]; end;

function HexBytes(const Value: string): TBytes;
var I: Integer;
begin
  Result := nil;
  SetLength(Result, Length(Value) div 2);
  for I := 0 to High(Result) do Result[I] := StrToInt('$'+Copy(Value, I*2+1, 2));
end;

procedure AppendByte(var Target: TBytes; Value: Byte);
var N: SizeInt;
begin N := Length(Target); SetLength(Target, N+1); Target[N] := Value; end;

procedure AppendBytes(var Target: TBytes; const Value: TBytes);
var N: SizeInt;
begin
  N := Length(Target); SetLength(Target, N+Length(Value));
  if Length(Value) > 0 then Move(Value[0], Target[N], Length(Value));
end;

function MakeRegistrationResponse(const Challenge, RpHash, Cose,
  CredentialId: TBytes; const Origin: RawByteString; Flags: Byte): RawByteString;
var Auth, Att, ClientBytes: TBytes; ClientObj, Root, Resp: TJSONObject;
  ClientText: RawByteString; I: Integer;
begin
  Result := '';
  Auth := nil; AppendBytes(Auth, RpHash); AppendBytes(Auth, Bytes([Flags]));
  AppendBytes(Auth, Bytes([0,0,0,1]));
  for I := 1 to 16 do AppendByte(Auth, 0);
  AppendByte(Auth, (Length(CredentialId) shr 8) and $FF); AppendByte(Auth, Length(CredentialId) and $FF);
  AppendBytes(Auth, CredentialId); AppendBytes(Auth, Cose);
  Att := Bytes([$A3,$63,Ord('f'),Ord('m'),Ord('t'),$64,Ord('n'),Ord('o'),Ord('n'),Ord('e'),
    $68,Ord('a'),Ord('u'),Ord('t'),Ord('h'),Ord('D'),Ord('a'),Ord('t'),Ord('a'),$58,Length(Auth)]);
  AppendBytes(Att, Auth);
  AppendBytes(Att, Bytes([$67,Ord('a'),Ord('t'),Ord('t'),Ord('S'),Ord('t'),Ord('m'),Ord('t'),$A0]));
  ClientObj := TJSONObject.Create;
  try
    ClientObj.Add('type', 'webauthn.create');
    ClientObj.Add('challenge', Base64UrlEncode(Challenge));
    ClientObj.Add('origin', Origin); ClientObj.Add('crossOrigin', False);
    ClientText := ClientObj.AsJSON;
  finally ClientObj.Free end;
  ClientBytes := nil; SetLength(ClientBytes, Length(ClientText));
  if Length(ClientText) > 0 then Move(ClientText[1], ClientBytes[0], Length(ClientText));
  Root := TJSONObject.Create;
  try
    Root.Add('id', Base64UrlEncode(CredentialId)); Root.Add('rawId', Base64UrlEncode(CredentialId));
    Root.Add('type', 'public-key'); Resp := TJSONObject.Create;
    Resp.Add('clientDataJSON', Base64UrlEncode(ClientBytes));
    Resp.Add('attestationObject', Base64UrlEncode(Att)); Root.Add('response', Resp);
    Result := Root.AsJSON;
  finally Root.Free end;
end;

function MakeAuthenticationResponse(const Challenge, AuthData,
  Signature, CredentialId: TBytes): RawByteString;
var Root, Resp: TJSONObject; ClientText: RawByteString; ClientBytes: TBytes;
begin
  Result := '';
  ClientText := '{"type":"webauthn.get","challenge":"'+Base64UrlEncode(Challenge)+
    '","origin":"https://example.test"}';
  ClientBytes := nil; SetLength(ClientBytes, Length(ClientText));
  if Length(ClientText) > 0 then Move(ClientText[1], ClientBytes[0], Length(ClientText));
  Root := TJSONObject.Create;
  try
    Root.Add('id', Base64UrlEncode(CredentialId)); Root.Add('rawId', Base64UrlEncode(CredentialId));
    Root.Add('type', 'public-key'); Resp := TJSONObject.Create;
    Resp.Add('clientDataJSON', Base64UrlEncode(ClientBytes));
    Resp.Add('authenticatorData', Base64UrlEncode(AuthData));
    Resp.Add('signature', Base64UrlEncode(Signature)); Root.Add('response', Resp);
    Result := Root.AsJSON;
  finally Root.Free end;
end;

var Data, Decoded, Der, Sig, Digest, X, Y, CoseBytes, AuthBytes: TBytes;
  Encoded: RawByteString; CoseKey: TCoseP256PublicKey;
  AuthParsed: TWebAuthnAuthenticatorData; I: Integer;
  Config: TWebAuthnConfig; StoreObj: TMockStore; Store: IWebAuthnStore;
  OptionsJson, AuthOptionsJson: TJSONData;
  VerifyOk: Boolean; ErrorCode, ErrorMessage: RawByteString; RpHash, BadRpHash, CredId: TBytes;
  VerifiedCredential: TWebAuthnCredential;
  FixedChallenge, AssertionAuthData, AssertionSignature: TBytes;
  WebAuthn: TWebAuthn;
  Cbor: TCborValue;
begin
  Data := Bytes([$FB, $FF, $00, $11]);
  Encoded := Base64UrlEncode(Data);
  Check(Encoded = '-_8AEQ', 'Base64URL encoding');
  Check(Base64UrlDecode(Encoded, Decoded), 'Base64URL decoding');
  Check(ConstantTimeEqual(Data, Decoded), 'Base64URL round trip');
  Check(not Base64UrlDecode('AB', Decoded), 'reject non-canonical Base64URL');
  Check(not Base64UrlDecode('a=', Decoded), 'reject padding character');

  Data := nil; Digest := Sha256(Data);
  Check(Base64UrlEncode(Digest) = '47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU', 'SHA-256 empty input vector');
  Data := Bytes([Ord('a'), Ord('b'), Ord('c')]); Digest := Sha256(Data);
  Check(Base64UrlEncode(Digest) = 'ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0', 'SHA-256 abc vector');

  Data := Bytes([$A2, $01, $63, Ord('f'), Ord('o'), Ord('o'), $02, $42, $AA, $BB]);
  Check(CborDecode(Data, Cbor), 'CBOR map parse');
  try
    Check(Cbor.Kind = ckMap, 'CBOR map kind');
    Check((Cbor.MapIntegerKey(1) <> nil) and (Cbor.MapIntegerKey(1).TextValue = 'foo'), 'CBOR text value');
    Check((Cbor.MapIntegerKey(2) <> nil) and (Length(Cbor.MapIntegerKey(2).BytesValue) = 2), 'CBOR byte string');
  finally Cbor.Free end;
  Data := Bytes([$01, $00]);
  Check(not CborDecode(Data, Cbor), 'reject trailing CBOR bytes');
  Data := Bytes([$18, $01]);
  Check(not CborDecode(Data, Cbor), 'reject non-minimal CBOR integer');
  Data := Bytes([$81,$81,$00]);
  Check(not CborDecode(Data, Cbor, 1024, 1, 16), 'enforce CBOR nesting limit');

  Sig := Bytes([$00, $80, $01, $02]);
  Check(P1363ToDer(Sig, Der), 'P1363 to DER');
  Check(DerToP1363(Der, 2, Decoded), 'DER to P1363');
  Check(ConstantTimeEqual(Sig, Decoded), 'ECDSA signature conversion round trip');

  X := HexBytes('540e8360edf154bdbdc26725ece9315bfeea00783df26d36d54b835ab2ed4d9f');
  Y := HexBytes('5e2c23f588e9d1e501aae0a521a1b78f8f5eabe439480072893d8c20b8b955f2');
  Data := Bytes([Ord('w'),Ord('e'),Ord('b'),Ord('a'),Ord('u'),Ord('t'),Ord('h'),Ord('n'),Ord(' '),
    Ord('p'),Ord('h'),Ord('a'),Ord('s'),Ord('e'),Ord(' '),Ord('1'),Ord(' '),Ord('t'),Ord('e'),Ord('s'),Ord('t'),Ord(' '),Ord('v'),Ord('e'),Ord('c'),Ord('t'),Ord('o'),Ord('r')]);
  Sig := HexBytes('790ba53fdd97dcbef6667ffbd7fd7809b7cc8d537f262e5dd4a392261293e96eb1c2dd601f974e279994a22f9e3cb27039dded7ee059387c2c00570b2f844ca0');
  Check(VerifyEs256(X, Y, Data, Sig), 'ES256 valid P1363 signature');
  Check(P1363ToDer(Sig, Der) and VerifyEs256(X, Y, Data, Der),
    'ES256 valid DER signature');
  Sig[0] := Sig[0] xor $01;
  Check(not VerifyEs256(X, Y, Data, Sig), 'ES256 invalid signature');

  CoseBytes := Bytes([$A5,$01,$02,$03,$26,$20,$01,$21,$58,$20]);
  AppendBytes(CoseBytes, X); AppendBytes(CoseBytes, Bytes([$22,$58,$20])); AppendBytes(CoseBytes, Y);
  Check(ParseCoseP256PublicKey(CoseBytes, CoseKey), 'COSE ES256 P-256 key parse');
  Check(ConstantTimeEqual(CoseKey.X, X) and ConstantTimeEqual(CoseKey.Y, Y), 'COSE coordinates');
  Dec(CoseBytes[5]);
  Check(not ParseCoseP256PublicKey(CoseBytes, CoseKey), 'reject unsupported COSE algorithm');
  Inc(CoseBytes[5]);

  AuthBytes := nil;
  for I := 1 to 32 do AppendByte(AuthBytes, 0);
  AppendByte(AuthBytes, AuthFlagUP or AuthFlagUV or AuthFlagAT);
  AppendBytes(AuthBytes, Bytes([0,0,0,1]));
  for I := 1 to 16 do AppendByte(AuthBytes, 0);
  AppendBytes(AuthBytes, Bytes([0,3,$AA,$BB,$CC]));
  AppendBytes(AuthBytes, CoseBytes);
  Check(ParseAuthenticatorData(AuthBytes, AuthParsed), 'attested authenticator data parse');
  Check((AuthParsed.SignCount = 1) and (Length(AuthParsed.CredentialId) = 3), 'authenticator counter and credential ID');
  Check(AuthParsed.HasAttestedCredentialData and (AuthParsed.PublicKey.Algorithm = -7), 'attested public key');
  AuthBytes[32] := AuthBytes[32] or $20;
  Check(not ParseAuthenticatorData(AuthBytes, AuthParsed), 'reject authenticator reserved flag');
  AuthBytes[32] := AuthFlagUP or AuthFlagED;
  SetLength(AuthBytes, 38); AuthBytes[37] := $A0;
  Check(ParseAuthenticatorData(AuthBytes, AuthParsed) and AuthParsed.HasExtensions, 'extension map parse');
  AuthBytes[37] := $01;
  Check(not ParseAuthenticatorData(AuthBytes, AuthParsed), 'extensions must be a CBOR map');

  Config.RPId := 'example.test'; Config.RPName := 'Example'; SetLength(Config.AllowedOrigins, 1);
  Config.AllowedOrigins[0] := 'https://example.test';
  Config.ChallengeTimeoutSeconds := 300; Config.RequireUserVerification := True;
  StoreObj := TMockStore.Create; Store := StoreObj;
  Encoded := GenerateRegistrationOptions(Config, Store, 'user-1', 'alice', 'Alice');
  Check(StoreObj.Saved and (Length(StoreObj.LastChallenge.Value) = 32), 'registration challenge saved');
  OptionsJson := GetJSON(Encoded);
  try
    Check(OptionsJson.FindPath('attestation').AsString = 'none', 'registration attestation option');
    Check(OptionsJson.FindPath('authenticatorSelection.userVerification').AsString = 'required', 'registration UV requirement');
    Check(OptionsJson.FindPath('pubKeyCredParams[0].alg').AsInteger = -7, 'registration ES256 algorithm');
    RpHash := Sha256(Bytes([Ord('e'),Ord('x'),Ord('a'),Ord('m'),Ord('p'),Ord('l'),Ord('e'),Ord('.'),Ord('t'),Ord('e'),Ord('s'),Ord('t')]));
    BadRpHash := Copy(RpHash); BadRpHash[0] := BadRpHash[0] xor $01;
    CredId := Bytes([$AA,$BB,$CC]);
    Encoded := MakeRegistrationResponse(StoreObj.LastChallenge.Value, RpHash, CoseBytes, CredId, 'https://example.test', AuthFlagUP or AuthFlagUV or AuthFlagAT);
    VerifyOk := VerifyRegistration(Config, Store, Encoded, VerifiedCredential, ErrorCode, ErrorMessage);
    if not VerifyOk then WriteLn('Registration verifier said ', ErrorCode, ': ', ErrorMessage);
    Check(VerifyOk and StoreObj.CredentialSaved, 'valid none-attestation registration');
    Check((StoreObj.StoredCredential.UserId = 'user-1') and ConstantTimeEqual(StoreObj.StoredCredential.CredentialId, CredId), 'saved credential is bound to challenge owner');
    VerifyOk := VerifyRegistration(Config, Store, Encoded, VerifiedCredential, ErrorCode, ErrorMessage);
    Check(not VerifyOk and (ErrorCode = 'challenge_invalid'), 'reject registration challenge replay');
    GenerateRegistrationOptions(Config, Store, 'user-1', 'alice', 'Alice');
    Encoded := MakeRegistrationResponse(StoreObj.LastChallenge.Value, RpHash, CoseBytes, CredId, 'https://attacker.test', AuthFlagUP or AuthFlagUV or AuthFlagAT);
    VerifyOk := VerifyRegistration(Config, Store, Encoded, VerifiedCredential, ErrorCode, ErrorMessage);
    Check(not VerifyOk and (ErrorCode = 'origin_invalid'), 'reject untrusted registration Origin');
    GenerateRegistrationOptions(Config, Store, 'user-1', 'alice', 'Alice');
    Encoded := MakeRegistrationResponse(StoreObj.LastChallenge.Value, RpHash, CoseBytes, CredId, 'https://example.test', AuthFlagUP or AuthFlagAT);
    VerifyOk := VerifyRegistration(Config, Store, Encoded, VerifiedCredential, ErrorCode, ErrorMessage);
    Check(not VerifyOk and (ErrorCode = 'user_verification_required'), 'reject registration without UV');
    GenerateRegistrationOptions(Config, Store, 'user-1', 'alice', 'Alice');
    Encoded := MakeRegistrationResponse(StoreObj.LastChallenge.Value, BadRpHash, CoseBytes, CredId, 'https://example.test', AuthFlagUV or AuthFlagAT);
    VerifyOk := VerifyRegistration(Config, Store, Encoded, VerifiedCredential, ErrorCode, ErrorMessage);
    Check(not VerifyOk and (ErrorCode = 'user_presence_required'), 'reject registration without UP');

    AuthOptionsJson := GetJSON(GenerateAuthenticationOptions(Config, Store, 'user-1'));
    try
      Check(AuthOptionsJson.FindPath('userVerification').AsString = 'required', 'authentication UV requirement');
      Check(AuthOptionsJson.FindPath('allowCredentials[0].id').AsString = Base64UrlEncode(CredId), 'authentication credential allow list');
    finally AuthOptionsJson.Free end;
    SetLength(FixedChallenge, 32); for I := 0 to 31 do FixedChallenge[I] := I;
    StoreObj.LastChallenge.Value := FixedChallenge; StoreObj.LastChallenge.UserId := 'user-1';
    StoreObj.LastChallenge.Operation := woAuthentication;
    StoreObj.LastChallenge.ExpiresAt := UnixToDateTime(DateTimeToUnix(Now), True)+1;
    StoreObj.Saved := True;
    StoreObj.StoredCredential.PublicKey.X := HexBytes('627147b3b580ab62ff1e049589db21546e48912b4f7f6654493ebdf196012b9b');
    StoreObj.StoredCredential.PublicKey.Y := HexBytes('ba4e2fb27be8e9ff004f2ddaadb3a4d10981a437f70124e730e40c24729a2fc6');
    StoreObj.StoredCredential.Algorithm := -7; StoreObj.StoredCredential.SignCount := 1;
    AssertionAuthData := HexBytes('9b263fbcb589853137b33ddcafa5bcc5403464ead4da766d0f819348bf8d472c0500000002');
    AssertionSignature := HexBytes('a42f858a9a82c0c176cbab90e21ff06ad450ca95dc53607a8d3e93cd1d831c4a80f7fa16935228fe1d6cf04c7778566112b964fef31bbfe9e3de19b8a726485e');
    Encoded := MakeAuthenticationResponse(FixedChallenge, AssertionAuthData, AssertionSignature, CredId);
    VerifyOk := VerifyAuthentication(Config, Store, 'user-1', Encoded, VerifiedCredential, ErrorCode, ErrorMessage);
    if not VerifyOk then WriteLn('Authentication verifier said ', ErrorCode, ': ', ErrorMessage);
    Check(VerifyOk and (VerifiedCredential.SignCount = 2), 'valid ES256 authentication');
    VerifyOk := VerifyAuthentication(Config, Store, 'user-1', Encoded, VerifiedCredential, ErrorCode, ErrorMessage);
    Check(not VerifyOk and (ErrorCode = 'challenge_invalid'), 'reject authentication challenge replay');
    StoreObj.LastChallenge.ExpiresAt := UnixToDateTime(DateTimeToUnix(Now), True)+1;
    StoreObj.Saved := True; AssertionSignature[0] := AssertionSignature[0] xor $01;
    Encoded := MakeAuthenticationResponse(FixedChallenge, AssertionAuthData, AssertionSignature, CredId);
    VerifyOk := VerifyAuthentication(Config, Store, 'user-1', Encoded, VerifiedCredential, ErrorCode, ErrorMessage);
    Check(not VerifyOk and (ErrorCode = 'signature_invalid'), 'reject authentication with invalid signature');
    AssertionSignature[0] := AssertionSignature[0] xor $01; StoreObj.Saved := True;
    Encoded := MakeAuthenticationResponse(FixedChallenge, AssertionAuthData, AssertionSignature, CredId);
    VerifyOk := VerifyAuthentication(Config, Store, 'user-1', Encoded, VerifiedCredential, ErrorCode, ErrorMessage);
    Check(not VerifyOk and (ErrorCode = 'sign_count_rollback'), 'reject non-increasing nonzero Sign Count');
    StoreObj.LastChallenge.ExpiresAt := UnixToDateTime(DateTimeToUnix(Now), True)-1; StoreObj.Saved := True;
    VerifyOk := VerifyAuthentication(Config, Store, 'user-1', Encoded, VerifiedCredential, ErrorCode, ErrorMessage);
    Check(not VerifyOk and (ErrorCode = 'challenge_invalid'), 'reject expired authentication challenge');
    WebAuthn := TWebAuthn.Create(Config, Store);
    try
      Check(WebAuthn.ListCredentials('user-1') <> nil, 'framework-independent public facade');
      Check(WebAuthn.RevokeCredential(CredId), 'credential revocation API');
      StoreObj.LastChallenge.ExpiresAt := UnixToDateTime(DateTimeToUnix(Now), True)+1; StoreObj.Saved := True;
      VerifyOk := WebAuthn.VerifyAuthentication('user-1', Encoded, VerifiedCredential, ErrorCode, ErrorMessage);
      Check(not VerifyOk and (ErrorCode = 'credential_revoked'), 'reject revoked credential');
    finally WebAuthn.Free end;
  finally OptionsJson.Free; Store := nil; end;
  WriteLn('WebAuthn core tests passed.');
end.
