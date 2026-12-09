unit U_WebAuthn;

{$mode objfpc}{$H+}

interface

uses SysUtils, Classes, U_WebAuthn_Types;

type
  TWebAuthn = class
  private
    FConfig: TWebAuthnConfig;
    FStore: IWebAuthnStore;
  public
    constructor Create(const Config: TWebAuthnConfig; const Store: IWebAuthnStore);
    function GenerateRegistrationOptions(const UserId, UserName,
      DisplayName: RawByteString): RawByteString;
    function VerifyRegistration(const ResponseJson: RawByteString;
      out Credential: TWebAuthnCredential; out ErrorCode,
      ErrorMessage: RawByteString): Boolean;
    function GenerateAuthenticationOptions(const UserId: RawByteString): RawByteString;
    function VerifyAuthentication(const ExpectedUserId, ResponseJson: RawByteString;
      out Credential: TWebAuthnCredential; out ErrorCode,
      ErrorMessage: RawByteString): Boolean;
    function ListCredentials(const UserId: RawByteString): TWebAuthnCredentials;
    function RevokeCredential(const CredentialId: TBytes): Boolean;
    property Config: TWebAuthnConfig read FConfig;
  end;

implementation

uses U_WebAuthn_Options, U_WebAuthn_Registration,
  U_WebAuthn_Authentication;

constructor TWebAuthn.Create(const Config: TWebAuthnConfig; const Store: IWebAuthnStore);
begin
  inherited Create;
  if Store = nil then raise Exception.Create('WebAuthn store is required');
  if (Config.RPId = '') or (Config.RPName = '') then
    raise Exception.Create('RP ID and RP name are required');
  if Length(Config.AllowedOrigins) = 0 then
    raise Exception.Create('At least one trusted Origin is required');
  if not Config.RequireUserVerification then
    raise Exception.Create('This version requires user verification');
  FConfig := Config; FStore := Store;
end;

function TWebAuthn.GenerateRegistrationOptions(const UserId, UserName,
  DisplayName: RawByteString): RawByteString;
begin
  Result := U_WebAuthn_Options.GenerateRegistrationOptions(FConfig, FStore, UserId, UserName, DisplayName);
end;

function TWebAuthn.VerifyRegistration(const ResponseJson: RawByteString;
  out Credential: TWebAuthnCredential; out ErrorCode,
  ErrorMessage: RawByteString): Boolean;
begin
  Result := U_WebAuthn_Registration.VerifyRegistration(FConfig, FStore,
    ResponseJson, Credential, ErrorCode, ErrorMessage);
end;

function TWebAuthn.GenerateAuthenticationOptions(const UserId: RawByteString): RawByteString;
begin
  Result := U_WebAuthn_Options.GenerateAuthenticationOptions(FConfig, FStore, UserId);
end;

function TWebAuthn.VerifyAuthentication(const ExpectedUserId, ResponseJson: RawByteString;
  out Credential: TWebAuthnCredential; out ErrorCode,
  ErrorMessage: RawByteString): Boolean;
begin
  Result := U_WebAuthn_Authentication.VerifyAuthentication(FConfig, FStore,
    ExpectedUserId, ResponseJson, Credential, ErrorCode, ErrorMessage);
end;

function TWebAuthn.ListCredentials(const UserId: RawByteString): TWebAuthnCredentials;
begin Result := FStore.ListCredentials(UserId); end;

function TWebAuthn.RevokeCredential(const CredentialId: TBytes): Boolean;
begin Result := FStore.RevokeCredential(CredentialId); end;

end.
