unit U_WebAuthn_AuthData;

{$mode objfpc}{$H+}

interface

uses SysUtils, Classes, U_WebAuthn_Cose;

const
  AuthFlagUP = $01;
  AuthFlagUV = $04;
  AuthFlagBE = $08;
  AuthFlagBS = $10;
  AuthFlagAT = $40;
  AuthFlagED = $80;

type
  TWebAuthnAuthenticatorData = record
    RpIdHash: TBytes;
    Flags: Byte;
    SignCount: Cardinal;
    AAGUID: TBytes;
    CredentialId: TBytes;
    CredentialPublicKeyCbor: TBytes;
    PublicKey: TCoseP256PublicKey;
    ExtensionsCbor: TBytes;
    HasAttestedCredentialData: Boolean;
    HasExtensions: Boolean;
  end;

function ParseAuthenticatorData(const Encoded: TBytes;
  out AuthData: TWebAuthnAuthenticatorData;
  MaxBytes: SizeInt = 65536): Boolean;

implementation

uses U_WebAuthn_Cbor;

function ParseAuthenticatorData(const Encoded: TBytes;
  out AuthData: TWebAuthnAuthenticatorData; MaxBytes: SizeInt): Boolean;
var Pos, CredLen, KeyLen, ExtLen: SizeInt; Root: TCborValue;
begin
  AuthData.RpIdHash := nil; AuthData.Flags := 0; AuthData.SignCount := 0;
  AuthData.AAGUID := nil; AuthData.CredentialId := nil;
  AuthData.CredentialPublicKeyCbor := nil; AuthData.PublicKey.X := nil;
  AuthData.PublicKey.Y := nil; AuthData.PublicKey.KeyType := 0;
  AuthData.PublicKey.Algorithm := 0; AuthData.PublicKey.Curve := 0;
  AuthData.ExtensionsCbor := nil; AuthData.HasAttestedCredentialData := False;
  AuthData.HasExtensions := False; Result := False;
  if (Length(Encoded) < 37) or (Length(Encoded) > MaxBytes) then Exit;
  AuthData.RpIdHash := Copy(Encoded, 0, 32);
  AuthData.Flags := Encoded[32];
  if (AuthData.Flags and $22) <> 0 then Exit; { RFU bits must be zero. }
  if ((AuthData.Flags and AuthFlagBS) <> 0) and ((AuthData.Flags and AuthFlagBE) = 0) then Exit;
  AuthData.SignCount := (Cardinal(Encoded[33]) shl 24) or
    (Cardinal(Encoded[34]) shl 16) or (Cardinal(Encoded[35]) shl 8) or Encoded[36];
  Pos := 37;
  if (AuthData.Flags and AuthFlagAT) <> 0 then begin
    if Pos+18 > Length(Encoded) then Exit;
    AuthData.HasAttestedCredentialData := True;
    AuthData.AAGUID := Copy(Encoded, Pos, 16); Inc(Pos,16);
    CredLen := (Encoded[Pos] shl 8) or Encoded[Pos+1]; Inc(Pos,2);
    if (CredLen = 0) or (CredLen > 1023) or (Pos+CredLen > Length(Encoded)) then Exit;
    AuthData.CredentialId := Copy(Encoded, Pos, CredLen); Inc(Pos, CredLen);
    Root := nil;
    if not CborDecodePrefix(Encoded, Pos, Root, KeyLen, 16, 256) then Exit;
    try
      if not ParseCoseP256PublicKey(Copy(Encoded, Pos, KeyLen), AuthData.PublicKey) then Exit;
    finally Root.Free end;
    AuthData.CredentialPublicKeyCbor := Copy(Encoded, Pos, KeyLen);
    Inc(Pos, KeyLen);
  end;
  if (AuthData.Flags and AuthFlagED) <> 0 then begin
    if Pos >= Length(Encoded) then Exit;
    Root := nil;
    if not CborDecodePrefix(Encoded, Pos, Root, ExtLen, 16, 256) then Exit;
    try
      if Root.Kind <> ckMap then Exit;
    finally Root.Free end;
    if Pos+ExtLen <> Length(Encoded) then Exit;
    AuthData.HasExtensions := True;
    AuthData.ExtensionsCbor := Copy(Encoded, Pos, ExtLen);
    Inc(Pos, ExtLen);
  end;
  Result := Pos = Length(Encoded);
end;

end.
