unit U_DemoApi;

{$I mormot.defines.inc}

interface

uses
  SysUtils, Classes,
  fpjson, jsonparser,
  mormot.core.base,
  mormot.core.os,
  mormot.net.http,
  U_WebAuthn,
  U_WebAuthn_Types,
  U_WebAuthn_Base64Url,
  U_WebAuthn_Crypto,
  U_DemoStore;

type
  TWebAuthnDemoApi = class
  private
    FConfig: TWebAuthnConfig;
    FStore: TWebAuthnSqliteStore;
    FWebAuthn: TWebAuthn;
    FUserId: RawByteString;
    FWebRoot: TFileName;
    FAutoOrigin: Boolean;
    function ConfigFor(Ctxt: THttpServerRequestAbstract): TWebAuthnConfig;
    function WebAuthnFor(Ctxt: THttpServerRequestAbstract): TWebAuthn;
    function WrapOptions(const OptionsJson: RawByteString;
      out WrappedJson: RawByteString): Boolean;
    function ParseVerifyBody(const Body: RawByteString;
      out CredentialJson, ChallengeToken: RawByteString): Boolean;
  public
    constructor Create(const Config: TWebAuthnConfig;
      Store: TWebAuthnSqliteStore; const UserId: RawByteString;
      const WebRoot: TFileName; AutoOrigin: Boolean);
    destructor Destroy; override;

    function Health(Ctxt: THttpServerRequestAbstract): cardinal;
    function RegisterOptions(Ctxt: THttpServerRequestAbstract): cardinal;
    function RegisterVerify(Ctxt: THttpServerRequestAbstract): cardinal;
    function AuthenticationOptions(Ctxt: THttpServerRequestAbstract): cardinal;
    function AuthenticationVerify(Ctxt: THttpServerRequestAbstract): cardinal;
    function Credentials(Ctxt: THttpServerRequestAbstract): cardinal;
    function Revoke(Ctxt: THttpServerRequestAbstract): cardinal;
    function StaticFile(Ctxt: THttpServerRequestAbstract): cardinal;
  end;

implementation

function JsonError(Ctxt: THttpServerRequestAbstract; Status: integer;
  const Code, MessageText: RawByteString): cardinal;
var
  Root: TJSONObject;
begin
  Root := TJSONObject.Create;
  try
    Root.Add('code', Code);
    Root.Add('message', MessageText);
    Ctxt.OutContent := RawByteString(Root.AsJSON);
    Ctxt.OutContentType := 'application/json';
    Result := Status;
  finally
    Root.Free;
  end;
end;

function IsoTimeUtc(Value: TDateTime): RawByteString;
begin
  if Value = 0 then
    Result := ''
  else
    Result := FormatDateTime('yyyy-mm-dd"T"hh:nn:ss"Z"', Value);
end;

function MaskCredentialId(const Value: RawByteString): RawByteString;
begin
  if Length(Value) <= 14 then
    Result := Value
  else
    Result := Copy(Value, 1, 8) + '...' + Copy(Value, Length(Value) - 3, 4);
end;

function HeaderValue(const Headers, Name: RawByteString): RawByteString;
var
  Lines: TStringList;
  I, P: Integer;
begin
  Result := '';
  Lines := TStringList.Create;
  try
    Lines.Text := string(Headers);
    for I := 0 to Lines.Count - 1 do
    begin
      P := Pos(':', Lines[I]);
      if (P > 0) and SameText(Trim(Copy(Lines[I], 1, P - 1)), string(Name)) then
      begin
        Result := RawByteString(Trim(Copy(Lines[I], P + 1, MaxInt)));
        Break;
      end;
    end;
  finally
    Lines.Free;
  end;
end;

function StripPort(const Value: RawByteString): RawByteString;
var
  P: Integer;
begin
  Result := Value;
  P := LastDelimiter(':', Result);
  if (P > 0) and (Pos(':', Copy(Result, 1, P - 1)) = 0) then
    SetLength(Result, P - 1);
end;

function SchemeFromOrigin(const Value: RawByteString): RawByteString;
var
  P: Integer;
begin
  Result := '';
  P := Pos('://', Value);
  if P > 0 then
    Result := Copy(Value, 1, P - 1);
end;

function HostFromOrigin(const Value: RawByteString): RawByteString;
var
  P: Integer;
begin
  Result := Value;
  P := Pos('://', Result);
  if P > 0 then
    Delete(Result, 1, P + 2);
  P := Pos('/', Result);
  if P > 0 then
    SetLength(Result, P - 1);
  Result := StripPort(Result);
end;

function ChallengeFromOptions(const OptionsJson: RawByteString): TBytes;
var
  Data: TJSONData;
  Value: RawByteString;
begin
  Result := nil;
  Data := nil;
  try
    Data := GetJSON(OptionsJson);
    if (Data <> nil) and (Data.JSONType = jtObject) and
       (Data.FindPath('challenge') <> nil) and
       (Data.FindPath('challenge').JSONType = jtString) then
    begin
      Value := Data.FindPath('challenge').AsString;
      Base64UrlDecode(Value, Result, 64);
    end;
  except
    Result := nil;
  end;
  Data.Free;
end;

constructor TWebAuthnDemoApi.Create(const Config: TWebAuthnConfig;
  Store: TWebAuthnSqliteStore; const UserId: RawByteString;
  const WebRoot: TFileName; AutoOrigin: Boolean);
begin
  inherited Create;
  FConfig := Config;
  FStore := Store;
  FUserId := UserId;
  FWebRoot := WebRoot;
  FAutoOrigin := AutoOrigin;
  FWebAuthn := TWebAuthn.Create(FConfig, FStore as IWebAuthnStore);
end;

destructor TWebAuthnDemoApi.Destroy;
begin
  FWebAuthn.Free;
  inherited Destroy;
end;

function TWebAuthnDemoApi.ConfigFor(
  Ctxt: THttpServerRequestAbstract): TWebAuthnConfig;
var
  Host, OriginHeader, OriginHost, Scheme: RawByteString;
begin
  Result := FConfig;
  if not FAutoOrigin then
    Exit;
  Host := StripPort(RawByteString(Ctxt.Host));
  if Host = '' then
    Exit;
  Result.RPId := Host;
  SetLength(Result.AllowedOrigins, 1);

  OriginHeader := HeaderValue(Ctxt.InHeaders, 'Origin');
  if (OriginHeader <> '') and
     SameText(string(HostFromOrigin(OriginHeader)), string(Host)) then
  begin
    Result.AllowedOrigins[0] := OriginHeader;
    Exit;
  end;

  Scheme := HeaderValue(Ctxt.InHeaders, 'X-Forwarded-Proto');
  if Scheme = '' then
    Scheme := SchemeFromOrigin(OriginHeader);
  if Scheme = '' then
    Scheme := 'http';
  Result.AllowedOrigins[0] := Scheme + '://' + RawByteString(Ctxt.Host);
end;

function TWebAuthnDemoApi.WebAuthnFor(
  Ctxt: THttpServerRequestAbstract): TWebAuthn;
begin
  Result := TWebAuthn.Create(ConfigFor(Ctxt), FStore as IWebAuthnStore);
end;

function TWebAuthnDemoApi.WrapOptions(const OptionsJson: RawByteString;
  out WrappedJson: RawByteString): Boolean;
var
  Root: TJSONObject;
  OptionsData: TJSONData;
  Challenge: TBytes;
  Token: RawByteString;
begin
  Result := False;
  WrappedJson := '';
  OptionsData := nil;
  try
    OptionsData := GetJSON(OptionsJson);
  except
    Exit;
  end;
  if (OptionsData = nil) or (OptionsData.JSONType <> jtObject) then
  begin
    OptionsData.Free;
    Exit;
  end;

  Challenge := ChallengeFromOptions(OptionsJson);
  Token := FStore.TokenForChallenge(Challenge);
  OptionsData.Free;
  if (Length(Challenge) <> 32) or (Token = '') then
    Exit;

  Challenge := ChallengeFromOptions(OptionsJson);
  OptionsData := nil;
  try
    OptionsData := GetJSON(OptionsJson);
  except
    Exit;
  end;
  Root := TJSONObject.Create;
  try
    Root.Add('publicKey', OptionsData);
    OptionsData := nil;
    Root.Add('challengeToken', Token);
    WrappedJson := RawByteString(Root.AsJSON);
    Result := True;
  finally
    OptionsData.Free;
    Root.Free;
  end;
end;

function TWebAuthnDemoApi.ParseVerifyBody(const Body: RawByteString;
  out CredentialJson, ChallengeToken: RawByteString): Boolean;
var
  Root: TJSONObject;
  Data: TJSONData;
begin
  Result := False;
  CredentialJson := '';
  ChallengeToken := '';
  Root := nil;
  try
    try
      Root := TJSONObject(GetJSON(Body));
    except
      Exit;
    end;
    if (Root = nil) or (Root.FindPath('credential') = nil) or
       (Root.FindPath('credential').JSONType <> jtObject) or
       (Root.FindPath('challengeToken') = nil) or
       (Root.FindPath('challengeToken').JSONType <> jtString) then
      Exit;
    Data := Root.FindPath('credential');
    CredentialJson := RawByteString(Data.AsJSON);
    ChallengeToken := RawByteString(Root.FindPath('challengeToken').AsString);
    Result := True;
  finally
    Root.Free;
  end;
end;

function TWebAuthnDemoApi.Health(Ctxt: THttpServerRequestAbstract): cardinal;
begin
  Result := Ctxt.SetOutJson('{"status":"ok","service":"fpc-webauthn-demo"}');
end;

function TWebAuthnDemoApi.RegisterOptions(
  Ctxt: THttpServerRequestAbstract): cardinal;
var
  OptionsJson, WrappedJson: RawByteString;
  WebAuthn: TWebAuthn;
begin
  WebAuthn := WebAuthnFor(Ctxt);
  try
    try
      OptionsJson := WebAuthn.GenerateRegistrationOptions(
        FUserId, 'demo-user', 'Hotel Guest Demo User');
    except
      on E: Exception do
        Exit(JsonError(Ctxt, HTTP_BADREQUEST, 'options_failed', E.Message));
    end;
    if not WrapOptions(OptionsJson, WrappedJson) then
      Exit(JsonError(Ctxt, HTTP_SERVERERROR, 'options_wrap_failed',
        'Could not prepare registration options'));
    Result := Ctxt.SetOutJson(RawUtf8(WrappedJson));
  finally
    WebAuthn.Free;
  end;
end;

function TWebAuthnDemoApi.RegisterVerify(
  Ctxt: THttpServerRequestAbstract): cardinal;
var
  CredentialJson, Token: RawByteString;
  Credential: TWebAuthnCredential;
  ErrorCode, ErrorMessage: RawByteString;
  Root: TJSONObject;
  WebAuthn: TWebAuthn;
begin
  if not ParseVerifyBody(Ctxt.InContent, CredentialJson, Token) then
    Exit(JsonError(Ctxt, HTTP_BADREQUEST, 'request_invalid',
      'credential and challengeToken are required'));

  WebAuthn := WebAuthnFor(Ctxt);
  try
    if not WebAuthn.VerifyRegistration(RawByteString(CredentialJson),
      Credential, ErrorCode, ErrorMessage) then
      Exit(JsonError(Ctxt, HTTP_BADREQUEST, ErrorCode, ErrorMessage));

    Root := TJSONObject.Create;
    try
      Root.Add('userVerified', True);
      Root.Add('credentialId', Base64UrlEncode(Credential.CredentialId));
      Root.Add('registeredAt', IsoTimeUtc(Credential.CreatedAt));
      Result := Ctxt.SetOutJson(RawUtf8(Root.AsJSON));
    finally
      Root.Free;
    end;
  finally
    WebAuthn.Free;
  end;
end;

function TWebAuthnDemoApi.AuthenticationOptions(
  Ctxt: THttpServerRequestAbstract): cardinal;
var
  OptionsJson, WrappedJson: RawByteString;
  WebAuthn: TWebAuthn;
begin
  WebAuthn := WebAuthnFor(Ctxt);
  try
    try
      OptionsJson := WebAuthn.GenerateAuthenticationOptions(FUserId);
    except
      on E: Exception do
        Exit(JsonError(Ctxt, HTTP_BADREQUEST, 'options_failed', E.Message));
    end;
    if not WrapOptions(OptionsJson, WrappedJson) then
      Exit(JsonError(Ctxt, HTTP_SERVERERROR, 'options_wrap_failed',
        'Could not prepare authentication options'));
    Result := Ctxt.SetOutJson(RawUtf8(WrappedJson));
  finally
    WebAuthn.Free;
  end;
end;

function TWebAuthnDemoApi.AuthenticationVerify(
  Ctxt: THttpServerRequestAbstract): cardinal;
var
  CredentialJson, Token: RawByteString;
  Credential: TWebAuthnCredential;
  ErrorCode, ErrorMessage: RawByteString;
  Root: TJSONObject;
  WebAuthn: TWebAuthn;
begin
  if not ParseVerifyBody(Ctxt.InContent, CredentialJson, Token) then
    Exit(JsonError(Ctxt, HTTP_BADREQUEST, 'request_invalid',
      'credential and challengeToken are required'));

  WebAuthn := WebAuthnFor(Ctxt);
  try
    if not WebAuthn.VerifyAuthentication(FUserId, RawByteString(CredentialJson),
      Credential, ErrorCode, ErrorMessage) then
      Exit(JsonError(Ctxt, HTTP_BADREQUEST, ErrorCode, ErrorMessage));

    Root := TJSONObject.Create;
    try
      Root.Add('userVerified', True);
      Root.Add('credentialId', Base64UrlEncode(Credential.CredentialId));
      Root.Add('authenticatedAt', IsoTimeUtc(Credential.LastUsedAt));
      Root.Add('cloneWarning', False);
      Result := Ctxt.SetOutJson(RawUtf8(Root.AsJSON));
    finally
      Root.Free;
    end;
  finally
    WebAuthn.Free;
  end;
end;

function TWebAuthnDemoApi.Credentials(
  Ctxt: THttpServerRequestAbstract): cardinal;
var
  Credentials: TWebAuthnCredentials;
  Root: TJSONObject;
  Items: TJSONArray;
  Item: TJSONObject;
  Id: RawByteString;
  I: SizeInt;
begin
  Credentials := FWebAuthn.ListCredentials(FUserId);
  Root := TJSONObject.Create;
  try
    Items := TJSONArray.Create;
    for I := 0 to High(Credentials) do
    begin
      Id := Base64UrlEncode(Credentials[I].CredentialId);
      Item := TJSONObject.Create;
      Item.Add('credentialId', Id);
      Item.Add('maskedId', MaskCredentialId(Id));
      if Credentials[I].Revoked then
        Item.Add('status', 'REVOKED')
      else
        Item.Add('status', 'ACTIVE');
      Item.Add('algorithm', Credentials[I].Algorithm);
      Item.Add('signCount', Credentials[I].SignCount);
      Item.Add('createdAt', IsoTimeUtc(Credentials[I].CreatedAt));
      Item.Add('lastUsedAt', IsoTimeUtc(Credentials[I].LastUsedAt));
      Items.Add(Item);
    end;
    Root.Add('credentials', Items);
    Result := Ctxt.SetOutJson(RawUtf8(Root.AsJSON));
  finally
    Root.Free;
  end;
end;

function TWebAuthnDemoApi.Revoke(Ctxt: THttpServerRequestAbstract): cardinal;
var
  Root: TJSONObject;
  CredentialId: TBytes;
  RequestRoot: TJSONObject;
  Credentials: TWebAuthnCredentials;
  Id: RawByteString;
  I: SizeInt;
  Found, Ok: Boolean;
begin
  RequestRoot := nil;
  try
    try
      RequestRoot := TJSONObject(GetJSON(Ctxt.InContent));
    except
      Exit(JsonError(Ctxt, HTTP_BADREQUEST, 'request_invalid',
        'Request body is not valid JSON'));
    end;
    if (RequestRoot = nil) or (RequestRoot.FindPath('credentialId') = nil) or
       (RequestRoot.FindPath('credentialId').JSONType <> jtString) or
       not Base64UrlDecode(RequestRoot.FindPath('credentialId').AsString,
         CredentialId, 1024) then
      Exit(JsonError(Ctxt, HTTP_BADREQUEST, 'credential_id_invalid',
        'credentialId is required and must be Base64URL'));
  finally
    RequestRoot.Free;
  end;

  Credentials := FWebAuthn.ListCredentials(FUserId);
  Found := False;
  for I := 0 to High(Credentials) do
    if ConstantTimeEqual(Credentials[I].CredentialId, CredentialId) then
    begin
      Found := True;
      Break;
    end;
  if not Found then
    Exit(JsonError(Ctxt, HTTP_FORBIDDEN, 'credential_forbidden',
      'Credential does not belong to this user'));

  Ok := FWebAuthn.RevokeCredential(CredentialId);
  if not Ok then
    Exit(JsonError(Ctxt, HTTP_BADREQUEST, 'revoke_failed',
      'Credential could not be revoked'));

  Id := Base64UrlEncode(CredentialId);
  Root := TJSONObject.Create;
  try
    Root.Add('credentialId', Id);
    Root.Add('status', 'REVOKED');
    Result := Ctxt.SetOutJson(RawUtf8(Root.AsJSON));
  finally
    Root.Free;
  end;
end;

function TWebAuthnDemoApi.StaticFile(
  Ctxt: THttpServerRequestAbstract): cardinal;
var
  Url, Relative, WebRootFull, FileName: RawByteString;
  QuestionPos: SizeInt;
begin
  Url := RawByteString(Ctxt.Url);
  QuestionPos := Pos('?', Url);
  if QuestionPos > 0 then
    SetLength(Url, QuestionPos - 1);
  if (Url = '') or (Url = '/') then
    Relative := '/index.html'
  else
    Relative := Url;

  if Copy(Relative, 1, 5) = '/api/' then
    Exit(JsonError(Ctxt, HTTP_NOTFOUND, 'not_found', 'Unknown API endpoint'));

  WebRootFull := ExpandFileName(FWebRoot);
  FileName := ExpandFileName(WebRootFull + PathDelim +
    StringReplace(Copy(Relative, 2, MaxInt), '/', PathDelim, [rfReplaceAll]));

  if (FileName <> WebRootFull) and
     (Copy(FileName, 1, Length(WebRootFull) + 1) <> WebRootFull + PathDelim) then
    Exit(JsonError(Ctxt, HTTP_FORBIDDEN, 'forbidden',
      'Path is outside the web root'));

  if not FileExists(FileName) then
    Exit(JsonError(Ctxt, HTTP_NOTFOUND, 'not_found', 'File does not exist'));

  Result := Ctxt.SetOutFile(FileName, True);
end;

end.
