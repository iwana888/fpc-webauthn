unit U_WebAuthn_Options;

{$mode objfpc}{$H+}

interface

uses U_WebAuthn_Types;

function GenerateRegistrationOptions(const Config: TWebAuthnConfig;
  const Store: IWebAuthnStore; const UserId, UserName, DisplayName: RawByteString): RawByteString;
function GenerateAuthenticationOptions(const Config: TWebAuthnConfig;
  const Store: IWebAuthnStore; const UserId: RawByteString): RawByteString;

implementation

uses SysUtils, DateUtils, fpjson, U_WebAuthn_Base64Url, U_WebAuthn_Crypto;

function GenerateRegistrationOptions(const Config: TWebAuthnConfig;
  const Store: IWebAuthnStore; const UserId, UserName, DisplayName: RawByteString): RawByteString;
var Challenge: TWebAuthnChallenge; ChallengeTimeout: Cardinal;
  ResidentKey: RawByteString;
  UserBytes: TBytes; Root, RP, User, Selection, Param: TJSONObject;
  Params, Excluded: TJSONArray; Credentials: TWebAuthnCredentials;
  I: SizeInt; UtcNow: TDateTime;
begin
  if Store = nil then raise Exception.Create('WebAuthn store is required');
  if (Config.RPId = '') or (Config.RPName = '') or (Length(Config.AllowedOrigins) = 0) then
    raise Exception.Create('RP ID, RP name, and at least one allowed Origin are required');
  if (UserId = '') or (UserName = '') or (DisplayName = '') then raise Exception.Create('User ID and names are required');
  UserBytes := BytesOf(UserId);
  if (Length(UserBytes) = 0) or (Length(UserBytes) > 64) then
    raise Exception.Create('WebAuthn user ID must encode to 1..64 bytes');
  ChallengeTimeout := Config.ChallengeTimeoutSeconds;
  if ChallengeTimeout = 0 then ChallengeTimeout := 300;
  if ChallengeTimeout > 86400 then raise Exception.Create('Challenge timeout exceeds 24 hours');
  Challenge.Value := SecureRandomBytes(32);
  Challenge.UserId := UserId; Challenge.Operation := woRegistration;
  UtcNow := UnixToDateTime(DateTimeToUnix(Now), True);
  Challenge.ExpiresAt := IncSecond(UtcNow, ChallengeTimeout);
  if not Store.SaveChallenge(Challenge) then raise Exception.Create('Failed to persist WebAuthn challenge');

  Root := TJSONObject.Create;
  try
    RP := TJSONObject.Create; RP.Add('id', Config.RPId); RP.Add('name', Config.RPName);
    Root.Add('rp', RP);
    User := TJSONObject.Create;
    User.Add('id', Base64UrlEncode(UserBytes)); User.Add('name', UserName); User.Add('displayName', DisplayName);
    Root.Add('user', User);
    Root.Add('challenge', Base64UrlEncode(Challenge.Value));
    Params := TJSONArray.Create;
    Param := TJSONObject.Create; Param.Add('type', 'public-key'); Param.Add('alg', -7); Params.Add(Param);
    Root.Add('pubKeyCredParams', Params);
    Root.Add('timeout', Integer(ChallengeTimeout*1000));
    Root.Add('attestation', 'none');
    ResidentKey := Config.ResidentKeyRequirement;
    if ResidentKey = '' then ResidentKey := 'required';
    Selection := TJSONObject.Create;
    Selection.Add('residentKey', ResidentKey);
    Selection.Add('requireResidentKey', ResidentKey = 'required');
    Selection.Add('userVerification', 'required');
    if Config.AuthenticatorAttachment <> '' then
      Selection.Add('authenticatorAttachment', Config.AuthenticatorAttachment);
    Root.Add('authenticatorSelection', Selection);
    Excluded := TJSONArray.Create;
    Credentials := Store.ListCredentials(UserId);
    for I := 0 to High(Credentials) do
      if not Credentials[I].Revoked then begin
        Param := TJSONObject.Create; Param.Add('type', 'public-key');
        Param.Add('id', Base64UrlEncode(Credentials[I].CredentialId)); Excluded.Add(Param);
      end;
    if Excluded.Count > 0 then Root.Add('excludeCredentials', Excluded) else Excluded.Free;
    Result := Root.AsJSON;
  finally Root.Free end;
end;

function GenerateAuthenticationOptions(const Config: TWebAuthnConfig;
  const Store: IWebAuthnStore; const UserId: RawByteString): RawByteString;
var Challenge: TWebAuthnChallenge; TimeoutSeconds: Cardinal; UtcNow: TDateTime;
  Root: TJSONObject; Allowed: TJSONArray; Item: TJSONObject;
  Credentials: TWebAuthnCredentials; I, ActiveCount: SizeInt;
begin
  if Store = nil then raise Exception.Create('WebAuthn store is required');
  if (Config.RPId = '') or (Length(Config.AllowedOrigins) = 0) then
    raise Exception.Create('RP ID and at least one allowed Origin are required');
  if UserId = '' then raise Exception.Create('User ID is required');
  TimeoutSeconds := Config.ChallengeTimeoutSeconds;
  if TimeoutSeconds = 0 then TimeoutSeconds := 300;
  if TimeoutSeconds > 86400 then raise Exception.Create('Challenge timeout exceeds 24 hours');
  Credentials := Store.ListCredentials(UserId); ActiveCount := 0;
  for I := 0 to High(Credentials) do if not Credentials[I].Revoked then Inc(ActiveCount);
  if ActiveCount = 0 then raise Exception.Create('No active credentials exist for this user');
  Challenge.Value := SecureRandomBytes(32); Challenge.UserId := UserId;
  Challenge.Operation := woAuthentication;
  UtcNow := UnixToDateTime(DateTimeToUnix(Now), True);
  Challenge.ExpiresAt := IncSecond(UtcNow, TimeoutSeconds);
  if not Store.SaveChallenge(Challenge) then raise Exception.Create('Failed to persist WebAuthn challenge');
  Root := TJSONObject.Create;
  try
    Root.Add('challenge', Base64UrlEncode(Challenge.Value));
    Root.Add('rpId', Config.RPId); Root.Add('timeout', Integer(TimeoutSeconds*1000));
    Root.Add('userVerification', 'required');
    Allowed := TJSONArray.Create;
    for I := 0 to High(Credentials) do if not Credentials[I].Revoked then begin
      Item := TJSONObject.Create; Item.Add('type', 'public-key');
      Item.Add('id', Base64UrlEncode(Credentials[I].CredentialId)); Allowed.Add(Item);
    end;
    Root.Add('allowCredentials', Allowed);
    Result := Root.AsJSON;
  finally Root.Free end;
end;

end.
