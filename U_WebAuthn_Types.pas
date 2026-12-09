unit U_WebAuthn_Types;

{$mode objfpc}{$H+}
{$interfaces COM}

interface

uses SysUtils, Classes, U_WebAuthn_Cose;

type
  TWebAuthnOperation = (woRegistration, woAuthentication);
  TWebAuthnOrigins = array of RawByteString;

  TWebAuthnConfig = record
    RPId: RawByteString;
    RPName: RawByteString;
    AllowedOrigins: TWebAuthnOrigins;
    ChallengeTimeoutSeconds: Cardinal;
    RequireUserVerification: Boolean;
    { Optional. For platform authenticators set to 'platform'. }
    AuthenticatorAttachment: RawByteString;
    { Optional. 'required', 'preferred', or 'discouraged'. Empty means 'required'. }
    ResidentKeyRequirement: RawByteString;
  end;

  TWebAuthnChallenge = record
    Value: TBytes;
    UserId: RawByteString;
    Operation: TWebAuthnOperation;
    ExpiresAt: TDateTime;
  end;

  TWebAuthnCredential = record
    CredentialId: TBytes;
    UserId: RawByteString;
    PublicKey: TCoseP256PublicKey;
    Algorithm: Integer;
    SignCount: Cardinal;
    AAGUID: TBytes;
    CreatedAt: TDateTime;
    LastUsedAt: TDateTime;
    Revoked: Boolean;
  end;

  TWebAuthnCredentials = array of TWebAuthnCredential;
  TWebAuthnByteArrays = array of TBytes;

  IWebAuthnStore = interface(IInterface)
    ['{C2142C1B-265D-4A36-9E78-110A96FA6A03}']
    function SaveChallenge(const Challenge: TWebAuthnChallenge): Boolean;
    { Must atomically find and consume the challenge; expired or wrong-operation
      challenges must fail and cannot be replayed. Empty UserId means the caller
      does not know the owner yet and will bind to the returned context. }
    function ConsumeChallenge(const Value: TBytes; Operation: TWebAuthnOperation;
      const UserId: RawByteString; NowUtc: TDateTime;
      out Challenge: TWebAuthnChallenge): Boolean;
    function SaveCredential(const Credential: TWebAuthnCredential): Boolean;
    function FindCredential(const CredentialId: TBytes;
      out Credential: TWebAuthnCredential): Boolean;
    function ListCredentials(const UserId: RawByteString): TWebAuthnCredentials;
    { Must atomically reject revoked credentials and counter rollback, then
      update count and last-used time. A zero count remains allowed. }
    function UpdateCredentialUse(const CredentialId: TBytes;
      NewSignCount: Cardinal; LastUsedAtUtc: TDateTime): Boolean;
    function RevokeCredential(const CredentialId: TBytes): Boolean;
  end;

implementation

end.
