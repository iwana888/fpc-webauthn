program WebAuthnDemoServer;

{$I mormot.defines.inc}

{$ifdef OSWINDOWS}
  {$apptype console}
  {$R ..\mORMot2\src\mormot.win.default.manifest.res}
{$endif OSWINDOWS}

uses
  {$I mormot.uses.inc}
  SysUtils,
  mormot.core.base,
  mormot.core.os,
  mormot.core.text,
  mormot.net.sock,
  mormot.net.http,
  mormot.net.server,
  mormot.net.async,
  U_WebAuthn_Types,
  U_DemoStore,
  U_DemoApi;

function EnvOr(const Name, DefaultValue: RawByteString): RawByteString;
var
  Value: string;
begin
  Value := GetEnvironmentVariable(string(Name));
  if Value = '' then
    Result := DefaultValue
  else
    Result := RawByteString(Value);
end;

var
  Config: TWebAuthnConfig;
  Store: TWebAuthnSqliteStore;
  Api: TWebAuthnDemoApi;
  HttpServer: THttpAsyncServer;
  Port: Integer;
  ExecutableDir, DatabaseFile, WebRoot, UserId: RawByteString;
  TimeoutSeconds: Integer;
  AutoOrigin: Boolean;
begin
  ExecutableDir := RawByteString(ExtractFilePath(ParamStr(0)));
  Port := StrToIntDef(string(EnvOr('WEBAUTHN_PORT', '18080')), 18080);
  TimeoutSeconds := StrToIntDef(string(EnvOr('WEBAUTHN_TIMEOUT', '120')), 120);
  DatabaseFile := EnvOr('WEBAUTHN_DB',
    RawByteString(ExpandFileName(string(ExecutableDir + '..' + PathDelim +
      '..' + PathDelim + 'data' + PathDelim + 'webauthn.db3'))));
  WebRoot := EnvOr('WEBAUTHN_WEB_ROOT', '');
  if WebRoot = '' then
  begin
    WebRoot := RawByteString(ExpandFileName(string(ExecutableDir + 'web')));
    if not DirectoryExists(string(WebRoot)) then
      WebRoot := RawByteString(ExpandFileName(string(ExecutableDir + '..' +
        PathDelim + '..' + PathDelim + 'tests' + PathDelim + 'web')));
  end
  else
    WebRoot := RawByteString(ExpandFileName(string(WebRoot)));
  UserId := EnvOr('WEBAUTHN_USER_ID', 'demo-user');
  AutoOrigin := (GetEnvironmentVariable('WEBAUTHN_RP_ID') = '') and
                (GetEnvironmentVariable('WEBAUTHN_ORIGIN') = '');

  if ExtractFileDir(string(DatabaseFile)) <> '' then
    ForceDirectories(ExtractFileDir(string(DatabaseFile)));

  Config.RPId := EnvOr('WEBAUTHN_RP_ID', 'localhost');
  Config.RPName := EnvOr('WEBAUTHN_RP_NAME', 'Hotel Guest Demo');
  SetLength(Config.AllowedOrigins, 1);
  Config.AllowedOrigins[0] := EnvOr('WEBAUTHN_ORIGIN', 'http://localhost:18080');
  Config.ChallengeTimeoutSeconds := TimeoutSeconds;
  Config.RequireUserVerification := True;
  Config.AuthenticatorAttachment := EnvOr('WEBAUTHN_AUTHENTICATOR_ATTACHMENT', 'platform');
  Config.ResidentKeyRequirement := EnvOr('WEBAUTHN_RESIDENT_KEY', 'discouraged');

  Store := TWebAuthnSqliteStore.Create(string(DatabaseFile));
  Api := TWebAuthnDemoApi.Create(Config, Store, UserId, TFileName(WebRoot),
    AutoOrigin);
  HttpServer := THttpAsyncServer.Create(
    RawUtf8(IntToStr(Port)), nil, nil, 'WebAuthnDemoServer',
    CpuThreads + 1, 30000,
    [hsoNoXPoweredHeader, hsoNoStats, hsoHeadersInterning, hsoThreadSmooting]);
  try
    HttpServer.Route.Get('/api/health', Api.Health);
    HttpServer.Route.Post('/api/webauthn/register/options', Api.RegisterOptions);
    HttpServer.Route.Post('/api/webauthn/register/verify', Api.RegisterVerify);
    HttpServer.Route.Post('/api/webauthn/authenticate/options', Api.AuthenticationOptions);
    HttpServer.Route.Post('/api/webauthn/authenticate/verify', Api.AuthenticationVerify);
    HttpServer.Route.Get('/api/webauthn/credentials', Api.Credentials);
    HttpServer.Route.Post('/api/webauthn/revoke', Api.Revoke);
    HttpServer.Route.Get('/', Api.StaticFile);
    HttpServer.Route.Get('/*', Api.StaticFile);
    HttpServer.WaitStarted;

    WriteLn('FPC WebAuthn demo server listening on port ', Port);
    WriteLn('RP ID: ', Config.RPId);
    WriteLn('Origin: ', Config.AllowedOrigins[0]);
    WriteLn('Database: ', DatabaseFile);
    WriteLn('Web root: ', WebRoot);
    WriteLn('Open http://localhost:', Port, '/ in a browser.');
    WriteLn('HTTPS is required for phone testing; terminate TLS with Caddy/nginx.');
    WriteLn('Press Enter to stop.');
    ConsoleWaitForEnterKey;
  finally
    HttpServer.Free;
    Api.Free;
  end;
end.
