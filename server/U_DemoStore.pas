unit U_DemoStore;

{$I mormot.defines.inc}

interface

uses
  SysUtils, Classes, SyncObjs,
  mormot.core.base,
  mormot.db.raw.sqlite3,
  U_WebAuthn_Types;

type
  TWebAuthnSqliteStore = class(TInterfacedObject, IWebAuthnStore)
  private
    FDB: TSqlDataBase;
    FLock: TCriticalSection;
    function CreateToken: RawByteString;
    function MapCredential(var Request: TSqlRequest;
      out Credential: TWebAuthnCredential): Boolean;
  public
    constructor Create(const DatabaseFileName: TFileName);
    destructor Destroy; override;

    function SaveChallenge(const Challenge: TWebAuthnChallenge): Boolean;
    function ConsumeChallenge(const Value: TBytes; Operation: TWebAuthnOperation;
      const UserId: RawByteString; NowUtc: TDateTime;
      out Challenge: TWebAuthnChallenge): Boolean;
    function TokenForChallenge(const Value: TBytes): RawByteString;
    function SaveCredential(const Credential: TWebAuthnCredential): Boolean;
    function FindCredential(const CredentialId: TBytes;
      out Credential: TWebAuthnCredential): Boolean;
    function ListCredentials(const UserId: RawByteString): TWebAuthnCredentials;
    function UpdateCredentialUse(const CredentialId: TBytes;
      NewSignCount: Cardinal; LastUsedAtUtc: TDateTime): Boolean;
    function RevokeCredential(const CredentialId: TBytes): Boolean;
  end;

implementation

uses
  mormot.db.raw.sqlite3.static,
  U_WebAuthn_Base64Url,
  U_WebAuthn_Cose,
  U_WebAuthn_Crypto;

const
  SQL_CHALLENGES =
    'CREATE TABLE IF NOT EXISTS webauthn_challenge (' +
    'token TEXT PRIMARY KEY, ' +
    'challenge BLOB NOT NULL UNIQUE, ' +
    'user_id TEXT NOT NULL, ' +
    'operation TEXT NOT NULL, ' +
    'expires_at REAL NOT NULL, ' +
    'used_at REAL)';
  SQL_CHALLENGE_INDEX =
    'CREATE INDEX IF NOT EXISTS webauthn_challenge_lookup ' +
    'ON webauthn_challenge(challenge, operation)';
  SQL_CREDENTIALS =
    'CREATE TABLE IF NOT EXISTS webauthn_credential (' +
    'credential_id BLOB PRIMARY KEY, ' +
    'user_id TEXT NOT NULL, ' +
    'public_key BLOB NOT NULL, ' +
    'algorithm INTEGER NOT NULL, ' +
    'sign_count INTEGER NOT NULL, ' +
    'aaguid BLOB, ' +
    'created_at REAL NOT NULL, ' +
    'last_used_at REAL NOT NULL, ' +
    'revoked INTEGER NOT NULL DEFAULT 0)';
  SQL_CREDENTIAL_FIELDS =
    'credential_id, user_id, public_key, algorithm, sign_count, ' +
    'aaguid, created_at, last_used_at, revoked';

function BytesToBlob(const Data: TBytes): RawByteString;
var
  N: SizeInt;
begin
  N := Length(Data);
  SetLength(Result, N);
  if N > 0 then
    Move(Data[0], Result[1], N);
end;

function BlobToBytes(const Data: RawByteString): TBytes;
var
  N: SizeInt;
begin
  N := Length(Data);
  SetLength(Result, N);
  if N > 0 then
    Move(Data[1], Result[0], N);
end;

function OperationToText(Operation: TWebAuthnOperation): RawUtf8;
begin
  if Operation = woRegistration then
    Result := 'registration'
  else
    Result := 'authentication';
end;

function TextToOperation(const Value: RawUtf8): TWebAuthnOperation;
begin
  if Value = 'registration' then
    Result := woRegistration
  else
    Result := woAuthentication;
end;

function CoseToBlob(const PublicKey: TCoseP256PublicKey): RawByteString;
var
  B: TBytes;
begin
  Result := '';
  if (Length(PublicKey.X) <> 32) or (Length(PublicKey.Y) <> 32) then
    Exit;
  SetLength(B, 77);
  B[0] := $A5;                  { map with five entries }
  B[1] := $01; B[2] := $02;     { kty: EC2 }
  B[3] := $03; B[4] := $26;     { alg: -7 (ES256) }
  B[5] := $20; B[6] := $01;     { crv: 1 (P-256) }
  B[7] := $21; B[8] := $58; B[9] := $20;
  Move(PublicKey.X[0], B[10], 32);
  B[42] := $22; B[43] := $58; B[44] := $20;
  Move(PublicKey.Y[0], B[45], 32);
  Result := BytesToBlob(B);
end;

function BlobToCose(const Data: RawByteString;
  out PublicKey: TCoseP256PublicKey): Boolean;
begin
  Result := ParseCoseP256PublicKey(BlobToBytes(Data), PublicKey);
end;

constructor TWebAuthnSqliteStore.Create(const DatabaseFileName: TFileName);
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  FDB := TSqlDataBase.Create(DatabaseFileName);
  FDB.BusyTimeout := 5000;
  FDB.WALMode := True;
  FDB.ExecuteAll(SQL_CHALLENGES + ';' + SQL_CHALLENGE_INDEX + ';' +
    SQL_CREDENTIALS + ';');
end;

destructor TWebAuthnSqliteStore.Destroy;
begin
  FDB.Free;
  FLock.Free;
  inherited Destroy;
end;

function TWebAuthnSqliteStore.CreateToken: RawByteString;
begin
  Result := Base64UrlEncode(SecureRandomBytes(32));
end;

function TWebAuthnSqliteStore.SaveChallenge(
  const Challenge: TWebAuthnChallenge): Boolean;
var
  Request: TSqlRequest;
  Token: RawByteString;
begin
  Result := False;
  FLock.Acquire;
  try
    try
      Token := CreateToken;
      Request.Prepare(FDB.DB,
        'INSERT INTO webauthn_challenge' +
        '(token, challenge, user_id, operation, expires_at, used_at) ' +
        'VALUES (?, ?, ?, ?, ?, NULL)');
      try
        Request.Bind(1, Token);
        Request.Bind(2, Pointer(Challenge.Value), Length(Challenge.Value));
        Request.Bind(3, RawUtf8(Challenge.UserId));
        Request.Bind(4, OperationToText(Challenge.Operation));
        Request.Bind(5, Double(Challenge.ExpiresAt));
        Request.Execute;
      finally
        Request.Close;
      end;
      Result := True;
    except
      on E: Exception do
        Result := False;
    end;
  finally
    FLock.Release;
  end;
end;

function TWebAuthnSqliteStore.ConsumeChallenge(const Value: TBytes;
  Operation: TWebAuthnOperation; const UserId: RawByteString;
  NowUtc: TDateTime; out Challenge: TWebAuthnChallenge): Boolean;
var
  Request: TSqlRequest;
  StoredUserId, StoredOperation: RawUtf8;
  StoredExpires: Double;
  Accepted: Boolean;
begin
  Result := False;
  Challenge.Value := nil;
  Challenge.UserId := '';
  Challenge.Operation := Operation;
  Challenge.ExpiresAt := 0;

  FLock.Acquire;
  try
    FDB.TransactionBegin(tbImmediate);
    try
      Accepted := False;
      try
        Request.Prepare(FDB.DB,
          'SELECT user_id, operation, expires_at FROM webauthn_challenge ' +
          'WHERE challenge = ? AND used_at IS NULL');
        try
          Request.Bind(1, Pointer(Value), Length(Value));
          if Request.Step = SQLITE_ROW then
          begin
            Request.FieldUtf8(0, StoredUserId);
            Request.FieldUtf8(1, StoredOperation);
            StoredExpires := Request.FieldDouble(2);
            Accepted := (StoredOperation = OperationToText(Operation)) and
              (TDateTime(StoredExpires) > NowUtc) and
              ((UserId = '') or (StoredUserId = RawUtf8(UserId)));
            if Accepted then
            begin
              Challenge.Value := Copy(Value);
              Challenge.UserId := RawByteString(StoredUserId);
              Challenge.Operation := Operation;
              Challenge.ExpiresAt := TDateTime(StoredExpires);
            end;
          end;
        finally
          Request.Close;
        end;

        if Accepted then
        begin
          Request.Prepare(FDB.DB,
            'UPDATE webauthn_challenge SET used_at = ? ' +
            'WHERE challenge = ? AND used_at IS NULL');
          try
            Request.Bind(1, Double(NowUtc));
            Request.Bind(2, Pointer(Value), Length(Value));
            Request.Execute;
          finally
            Request.Close;
          end;
          Accepted := FDB.LastChangeCount = 1;
        end;
      except
        on E: Exception do
          Accepted := False;
      end;

      if Accepted then
      begin
        FDB.Commit;
        Result := True;
      end
      else
      begin
        FDB.RollBack;
        Challenge.Value := nil;
        Challenge.UserId := '';
      end;
    except
      on E: Exception do
      begin
        FDB.RollBack;
        Challenge.Value := nil;
        Challenge.UserId := '';
      end;
    end;
  finally
    FLock.Release;
  end;
end;

function TWebAuthnSqliteStore.TokenForChallenge(const Value: TBytes): RawByteString;
var
  Request: TSqlRequest;
  Token: RawUtf8;
begin
  Result := '';
  FLock.Acquire;
  try
    try
      Request.Prepare(FDB.DB,
        'SELECT token FROM webauthn_challenge WHERE challenge = ?');
      try
        Request.Bind(1, Pointer(Value), Length(Value));
        if Request.Step = SQLITE_ROW then
        begin
          Request.FieldUtf8(0, Token);
          Result := RawByteString(Token);
        end;
      finally
        Request.Close;
      end;
    except
      on E: Exception do
        Result := '';
    end;
  finally
    FLock.Release;
  end;
end;

function TWebAuthnSqliteStore.SaveCredential(
  const Credential: TWebAuthnCredential): Boolean;
var
  Request: TSqlRequest;
  PublicKeyBlob: RawByteString;
begin
  Result := False;
  PublicKeyBlob := CoseToBlob(Credential.PublicKey);
  if PublicKeyBlob = '' then
    Exit;
  FLock.Acquire;
  try
    FDB.TransactionBegin(tbImmediate);
    try
      try
        Request.Prepare(FDB.DB,
          'INSERT OR REPLACE INTO webauthn_credential (' +
          'credential_id, user_id, public_key, algorithm, sign_count, ' +
          'aaguid, created_at, last_used_at, revoked) ' +
          'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)');
        try
          Request.Bind(1, Pointer(Credential.CredentialId),
            Length(Credential.CredentialId));
          Request.Bind(2, RawUtf8(Credential.UserId));
          Request.Bind(3, PublicKeyBlob);
          Request.Bind(4, Int64(Credential.Algorithm));
          Request.Bind(5, Int64(Credential.SignCount));
          Request.Bind(6, BytesToBlob(Credential.AAGUID));
          Request.Bind(7, Double(Credential.CreatedAt));
          Request.Bind(8, Double(Credential.LastUsedAt));
          Request.Bind(9, Int64(Ord(Credential.Revoked)));
          Request.Execute;
        finally
          Request.Close;
        end;
        Result := True;
      except
        on E: Exception do
          Result := False;
      end;
      if Result then
        FDB.Commit
      else
        FDB.RollBack;
    except
      on E: Exception do
        FDB.RollBack;
    end;
  finally
    FLock.Release;
  end;
end;

function TWebAuthnSqliteStore.MapCredential(var Request: TSqlRequest;
  out Credential: TWebAuthnCredential): Boolean;
var
  PublicKeyBlob: RawByteString;
  UserId: RawUtf8;
begin
  Result := False;
  Credential.CredentialId := BlobToBytes(Request.FieldBlob(0));
  Request.FieldUtf8(1, UserId);
  Credential.UserId := RawByteString(UserId);
  PublicKeyBlob := Request.FieldBlob(2);
  if not BlobToCose(PublicKeyBlob, Credential.PublicKey) then
    Exit;
  Credential.Algorithm := Integer(Request.FieldInt(3));
  Credential.SignCount := Cardinal(Request.FieldInt(4));
  Credential.AAGUID := BlobToBytes(Request.FieldBlob(5));
  Credential.CreatedAt := TDateTime(Request.FieldDouble(6));
  Credential.LastUsedAt := TDateTime(Request.FieldDouble(7));
  Credential.Revoked := Request.FieldInt(8) <> 0;
  Result := True;
end;

function TWebAuthnSqliteStore.FindCredential(const CredentialId: TBytes;
  out Credential: TWebAuthnCredential): Boolean;
var
  Request: TSqlRequest;
begin
  Result := False;
  FLock.Acquire;
  try
    try
      Request.Prepare(FDB.DB,
        'SELECT ' + SQL_CREDENTIAL_FIELDS + ' FROM webauthn_credential ' +
        'WHERE credential_id = ?');
      try
        Request.Bind(1, Pointer(CredentialId), Length(CredentialId));
        Result := (Request.Step = SQLITE_ROW) and
          MapCredential(Request, Credential);
      finally
        Request.Close;
      end;
    except
      on E: Exception do
        Result := False;
    end;
  finally
    FLock.Release;
  end;
end;

function TWebAuthnSqliteStore.ListCredentials(
  const UserId: RawByteString): TWebAuthnCredentials;
var
  Request: TSqlRequest;
  Credential: TWebAuthnCredential;
  Count: SizeInt;
begin
  Result := nil;
  FLock.Acquire;
  try
    try
      Request.Prepare(FDB.DB,
        'SELECT ' + SQL_CREDENTIAL_FIELDS + ' FROM webauthn_credential ' +
        'WHERE user_id = ? ORDER BY created_at');
      try
        Request.Bind(1, RawUtf8(UserId));
        while Request.Step = SQLITE_ROW do
          if MapCredential(Request, Credential) then
          begin
            Count := Length(Result);
            SetLength(Result, Count + 1);
            Result[Count] := Credential;
          end;
      finally
        Request.Close;
      end;
    except
      on E: Exception do
        Result := nil;
    end;
  finally
    FLock.Release;
  end;
end;

function TWebAuthnSqliteStore.UpdateCredentialUse(const CredentialId: TBytes;
  NewSignCount: Cardinal; LastUsedAtUtc: TDateTime): Boolean;
var
  Request: TSqlRequest;
  Updated: Boolean;
begin
  Result := False;
  FLock.Acquire;
  try
    FDB.TransactionBegin(tbImmediate);
    try
      Updated := False;
      try
        Request.Prepare(FDB.DB,
          'UPDATE webauthn_credential ' +
          'SET sign_count = ?, last_used_at = ? ' +
          'WHERE credential_id = ? AND revoked = 0 AND sign_count <= ?');
        try
          Request.Bind(1, Int64(NewSignCount));
          Request.Bind(2, Double(LastUsedAtUtc));
          Request.Bind(3, Pointer(CredentialId), Length(CredentialId));
          Request.Bind(4, Int64(NewSignCount));
          Request.Execute;
        finally
          Request.Close;
        end;
        Updated := FDB.LastChangeCount = 1;
      except
        on E: Exception do
          Updated := False;
      end;
      if Updated then
      begin
        FDB.Commit;
        Result := True;
      end
      else
        FDB.RollBack;
    except
      on E: Exception do
        FDB.RollBack;
    end;
  finally
    FLock.Release;
  end;
end;

function TWebAuthnSqliteStore.RevokeCredential(const CredentialId: TBytes): Boolean;
var
  Request: TSqlRequest;
  Updated: Boolean;
begin
  Result := False;
  FLock.Acquire;
  try
    FDB.TransactionBegin(tbImmediate);
    try
      Updated := False;
      try
        Request.Prepare(FDB.DB,
          'UPDATE webauthn_credential SET revoked = 1 ' +
          'WHERE credential_id = ?');
        try
          Request.Bind(1, Pointer(CredentialId), Length(CredentialId));
          Request.Execute;
        finally
          Request.Close;
        end;
        Updated := FDB.LastChangeCount = 1;
      except
        on E: Exception do
          Updated := False;
      end;
      if Updated then
      begin
        FDB.Commit;
        Result := True;
      end
      else
        FDB.RollBack;
    except
      on E: Exception do
        FDB.RollBack;
    end;
  finally
    FLock.Release;
  end;
end;

end.
