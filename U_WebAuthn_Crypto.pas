unit U_WebAuthn_Crypto;

{$mode objfpc}{$H+}

interface

uses SysUtils, Classes;

function P1363ToDer(const Signature: TBytes; out Der: TBytes): Boolean;
function DerToP1363(const Der: TBytes; CoordinateSize: SizeInt;
  out Signature: TBytes): Boolean;
function ConstantTimeEqual(const A, B: TBytes): Boolean;
function Sha256(const Data: TBytes): TBytes;
function VerifyEs256(const X, Y, Data, Signature: TBytes): Boolean;
function SecureRandomBytes(Count: SizeInt): TBytes;

implementation

uses DynLibs, ctypes, SyncObjs;

type
  TECKeyNewByCurveName = function(NID: cint): Pointer; cdecl;
  TECKeyFree = procedure(Key: Pointer); cdecl;
  TECKeyGet0Group = function(Key: Pointer): Pointer; cdecl;
  TECPointNew = function(Group: Pointer): Pointer; cdecl;
  TECPointFree = procedure(Point: Pointer); cdecl;
  TECPointSetAffineCoordinates = function(Group, Point, X, Y, Ctx: Pointer): cint; cdecl;
  TECKeySetPublicKey = function(Key, Point: Pointer): cint; cdecl;
  TBNBin2BN = function(S: PByte; Len: cint; Ret: Pointer): Pointer; cdecl;
  TBNFree = procedure(BN: Pointer); cdecl;
  TECDSAVerify = function(MdType: cint; Digest: PByte; DigestLen: cint;
    Sig: PByte; SigLen: cint; Key: Pointer): cint; cdecl;
  TRandBytes = function(Buf: PByte; Num: cint): cint; cdecl;

var
  CryptoHandle: TLibHandle = dynlibs.NilHandle;
  CryptoLock: TCriticalSection = nil;
  FnECKeyNewByCurveName: TECKeyNewByCurveName = nil;
  FnECKeyFree: TECKeyFree = nil;
  FnECKeyGet0Group: TECKeyGet0Group = nil;
  FnECPointNew: TECPointNew = nil;
  FnECPointFree: TECPointFree = nil;
  FnECPointSetAffineCoordinates: TECPointSetAffineCoordinates = nil;
  FnECKeySetPublicKey: TECKeySetPublicKey = nil;
  FnBNBin2BN: TBNBin2BN = nil;
  FnBNFree: TBNFree = nil;
  FnECDSAVerify: TECDSAVerify = nil;
  FnRANDBytes: TRandBytes = nil;

function LoadCrypto: Boolean;
const
  LibNames: array[0..6] of PChar = (
    'libcrypto-3-x64.dll', 'libcrypto-3.dll', 'libcrypto-1_1-x64.dll',
    'libcrypto-1_1.dll', 'libcrypto.dll', 'libcrypto.so.3', 'libcrypto.so');
var I: Integer;
begin
  CryptoLock.Acquire;
  try
    Result := Assigned(FnECDSAVerify);
    if Result then Exit;
    if CryptoHandle = dynlibs.NilHandle then begin
      for I := Low(LibNames) to High(LibNames) do begin
        CryptoHandle := LoadLibrary(LibNames[I]);
        if CryptoHandle <> dynlibs.NilHandle then Break;
      end;
    end;
    if CryptoHandle = dynlibs.NilHandle then Exit(False);
    Pointer(FnECKeyNewByCurveName) := GetProcAddress(CryptoHandle, 'EC_KEY_new_by_curve_name');
    Pointer(FnECKeyFree) := GetProcAddress(CryptoHandle, 'EC_KEY_free');
    Pointer(FnECKeyGet0Group) := GetProcAddress(CryptoHandle, 'EC_KEY_get0_group');
    Pointer(FnECPointNew) := GetProcAddress(CryptoHandle, 'EC_POINT_new');
    Pointer(FnECPointFree) := GetProcAddress(CryptoHandle, 'EC_POINT_free');
    Pointer(FnECPointSetAffineCoordinates) := GetProcAddress(CryptoHandle, 'EC_POINT_set_affine_coordinates');
    Pointer(FnECKeySetPublicKey) := GetProcAddress(CryptoHandle, 'EC_KEY_set_public_key');
    Pointer(FnBNBin2BN) := GetProcAddress(CryptoHandle, 'BN_bin2bn');
    Pointer(FnBNFree) := GetProcAddress(CryptoHandle, 'BN_free');
    Pointer(FnECDSAVerify) := GetProcAddress(CryptoHandle, 'ECDSA_verify');
    Pointer(FnRANDBytes) := GetProcAddress(CryptoHandle, 'RAND_bytes');
    Result := Assigned(FnECKeyNewByCurveName) and Assigned(FnECKeyFree) and
      Assigned(FnECKeyGet0Group) and Assigned(FnECPointNew) and Assigned(FnECPointFree) and
      Assigned(FnECPointSetAffineCoordinates) and Assigned(FnECKeySetPublicKey) and
      Assigned(FnBNBin2BN) and Assigned(FnBNFree) and Assigned(FnECDSAVerify);
  finally CryptoLock.Release end;
end;

function SecureRandomBytes(Count: SizeInt): TBytes;
begin
  Result := nil;
  if (Count <= 0) or (Count > High(cint)) then
    raise ERangeError.Create('Secure random byte count is out of range');
  if not LoadCrypto or not Assigned(FnRANDBytes) then
    raise Exception.Create('OpenSSL libcrypto secure random generator is unavailable');
  SetLength(Result, Count);
  if FnRANDBytes(@Result[0], Count) <> 1 then begin
    Result := nil;
    raise Exception.Create('OpenSSL RAND_bytes failed');
  end;
end;

const
  K: array[0..63] of LongWord = (
    $428A2F98,$71374491,$B5C0FBCF,$E9B5DBA5,$3956C25B,$59F111F1,$923F82A4,$AB1C5ED5,
    $D807AA98,$12835B01,$243185BE,$550C7DC3,$72BE5D74,$80DEB1FE,$9BDC06A7,$C19BF174,
    $E49B69C1,$EFBE4786,$0FC19DC6,$240CA1CC,$2DE92C6F,$4A7484AA,$5CB0A9DC,$76F988DA,
    $983E5152,$A831C66D,$B00327C8,$BF597FC7,$C6E00BF3,$D5A79147,$06CA6351,$14292967,
    $27B70A85,$2E1B2138,$4D2C6DFC,$53380D13,$650A7354,$766A0ABB,$81C2C92E,$92722C85,
    $A2BFE8A1,$A81A664B,$C24B8B70,$C76C51A3,$D192E819,$D6990624,$F40E3585,$106AA070,
    $19A4C116,$1E376C08,$2748774C,$34B0BCB5,$391C0CB3,$4ED8AA4A,$5B9CCA4F,$682E6FF3,
    $748F82EE,$78A5636F,$84C87814,$8CC70208,$90BEFFFA,$A4506CEB,$BEF9A3F7,$C67178F2);

function Ror(X: LongWord; N: Byte): LongWord; inline;
begin Result := (X shr N) or (X shl (32-N)); end;

function Sha256(const Data: TBytes): TBytes;
var H: array[0..7] of LongWord; W: array[0..63] of LongWord;
  Buffer: TBytes; BitLen: QWord; Blocks, B, I: SizeInt;
  A,BB,C,D,E,F,G,HH,T1,T2: LongWord;
begin
  Result := nil;
  H[0]:=$6A09E667; H[1]:=$BB67AE85; H[2]:=$3C6EF372; H[3]:=$A54FF53A;
  H[4]:=$510E527F; H[5]:=$9B05688C; H[6]:=$1F83D9AB; H[7]:=$5BE0CD19;
  BitLen := QWord(Length(Data))*8;
  Blocks := (Length(Data)+9+63) div 64;
  SetLength(Buffer, Blocks*64);
  if Length(Data)>0 then Move(Data[0],Buffer[0],Length(Data));
  Buffer[Length(Data)] := $80;
  for I:=0 to 7 do Buffer[Length(Buffer)-1-I] := (BitLen shr (I*8)) and $FF;
  for B:=0 to Blocks-1 do begin
    for I:=0 to 15 do begin
      W[I] := (LongWord(Buffer[B*64+I*4]) shl 24) or
        (LongWord(Buffer[B*64+I*4+1]) shl 16) or
        (LongWord(Buffer[B*64+I*4+2]) shl 8) or Buffer[B*64+I*4+3];
    end;
    for I:=16 to 63 do begin
      T1 := Ror(W[I-15],7) xor Ror(W[I-15],18) xor (W[I-15] shr 3);
      T2 := Ror(W[I-2],17) xor Ror(W[I-2],19) xor (W[I-2] shr 10);
      W[I] := W[I-16]+T1+W[I-7]+T2;
    end;
    A:=H[0]; BB:=H[1]; C:=H[2]; D:=H[3]; E:=H[4]; F:=H[5]; G:=H[6]; HH:=H[7];
    for I:=0 to 63 do begin
      T1 := HH+(Ror(E,6) xor Ror(E,11) xor Ror(E,25))+((E and F) xor ((not E) and G))+K[I]+W[I];
      T2 := (Ror(A,2) xor Ror(A,13) xor Ror(A,22))+((A and BB) xor (A and C) xor (BB and C));
      HH:=G; G:=F; F:=E; E:=D+T1; D:=C; C:=BB; BB:=A; A:=T1+T2;
    end;
    H[0]:=H[0]+A; H[1]:=H[1]+BB; H[2]:=H[2]+C; H[3]:=H[3]+D;
    H[4]:=H[4]+E; H[5]:=H[5]+F; H[6]:=H[6]+G; H[7]:=H[7]+HH;
  end;
  SetLength(Result,32);
  for I:=0 to 7 do begin
    Result[I*4]:=(H[I] shr 24) and $FF; Result[I*4+1]:=(H[I] shr 16) and $FF;
    Result[I*4+2]:=(H[I] shr 8) and $FF; Result[I*4+3]:=H[I] and $FF;
  end;
end;

procedure AppendByte(var B: TBytes; V: Byte);
var N: SizeInt;
begin N := Length(B); SetLength(B, N+1); B[N] := V; end;

procedure AppendInteger(var B: TBytes; const Src: TBytes; Offset, Count: SizeInt);
var I, Start, Last: SizeInt;
begin
  Last := Offset+Count-1;
  Start := Offset;
  while (Start < Last) and (Src[Start] = 0) do Inc(Start);
  Count := Last-Start+1;
  AppendByte(B, $02);
  if (Src[Start] and $80) <> 0 then AppendByte(B, Count+1) else AppendByte(B, Count);
  if (Src[Start] and $80) <> 0 then AppendByte(B, 0);
  for I := Start to Last do AppendByte(B, Src[I]);
end;

function P1363ToDer(const Signature: TBytes; out Der: TBytes): Boolean;
var Body: TBytes; N, I: SizeInt;
begin
  Der := nil; Result := False;
  if (Length(Signature) = 0) or ((Length(Signature) mod 2) <> 0) then Exit;
  Body := nil; N := Length(Signature) div 2;
  AppendInteger(Body, Signature, 0, N);
  AppendInteger(Body, Signature, N, N);
  if Length(Body) >= 128 then Exit;
  AppendByte(Der, $30); AppendByte(Der, Length(Body));
  I := Length(Der); SetLength(Der, I+Length(Body));
  Move(Body[0], Der[I], Length(Body)); Result := True;
end;

function DerToP1363(const Der: TBytes; CoordinateSize: SizeInt;
  out Signature: TBytes): Boolean;
var P, SeqEnd, L: SizeInt;
  procedure ReadInteger(OutOffset: SizeInt);
  var Len: SizeInt;
  begin
    if (P >= SeqEnd) or (Der[P] <> $02) then raise EConvertError.Create('Expected DER INTEGER');
    Inc(P); if P >= SeqEnd then raise EConvertError.Create('Missing DER INTEGER length');
    Len := Der[P]; Inc(P);
    if (Len = 0) or (P+Len > SeqEnd) or ((Der[P] and $80) <> 0) then raise EConvertError.Create('Invalid DER INTEGER');
    if (Len > 1) and (Der[P] = 0) then begin
      if (Der[P+1] and $80) = 0 then raise EConvertError.Create('Non-minimal DER INTEGER');
      Inc(P); Dec(Len);
    end;
    if Len > CoordinateSize then raise EConvertError.Create('ECDSA integer too large');
    Move(Der[P], Signature[OutOffset+CoordinateSize-Len], Len); Inc(P, Len);
  end;
begin
  Signature := nil; Result := False;
  if (CoordinateSize <= 0) or (CoordinateSize > 1024) then Exit;
  if (Length(Der) < 8) or (Length(Der) > 2*CoordinateSize+10) then Exit;
  try
    if Der[0] <> $30 then Exit;
    P := 1; L := Der[P]; Inc(P);
    if L >= 128 then Exit;
    if P+L <> Length(Der) then Exit;
    SeqEnd := P+L; SetLength(Signature, CoordinateSize*2);
    ReadInteger(0); ReadInteger(CoordinateSize);
    if P <> SeqEnd then begin Signature := nil; Exit; end;
    Result := True;
  except
    Signature := nil; Result := False;
  end;
end;

function ConstantTimeEqual(const A, B: TBytes): Boolean;
var I: SizeInt; Diff: Cardinal;
begin
  Diff := Length(A) xor Length(B);
  for I := 0 to High(A) do begin
    if I <= High(B) then Diff := Diff or (A[I] xor B[I])
    else Diff := Diff or A[I];
  end;
  for I := Length(A) to High(B) do Diff := Diff or B[I];
  Result := Diff = 0;
end;

function VerifyEs256(const X, Y, Data, Signature: TBytes): Boolean;
var Key, Group, Point, BNX, BNY: Pointer;
  Digest, P1363, Der: TBytes;
begin
  Result := False;
  if (Length(X) <> 32) or (Length(Y) <> 32) or (Length(Signature) = 0) then Exit;
  if not LoadCrypto then
    raise Exception.Create('OpenSSL libcrypto with EC/ECDSA support could not be loaded');
  Digest := Sha256(Data);
  { WebAuthn authenticators return DER-encoded ECDSA signatures. Some test
    vectors use raw P1363 (r || s); accept both and canonicalize to DER. }
  if Length(Signature) = 64 then
    P1363 := Signature
  else if not DerToP1363(Signature, 32, P1363) then
    Exit;
  if not P1363ToDer(P1363, Der) then Exit;
  Key := nil; Point := nil; BNX := nil; BNY := nil;
  try
    { NID_X9_62_prime256v1, the OpenSSL identifier for the P-256 curve. }
    Key := FnECKeyNewByCurveName(415);
    if Key = nil then Exit;
    Group := FnECKeyGet0Group(Key);
    if Group = nil then Exit;
    Point := FnECPointNew(Group);
    if Point = nil then Exit;
    BNX := FnBNBin2BN(@X[0], Length(X), nil);
    BNY := FnBNBin2BN(@Y[0], Length(Y), nil);
    if (BNX = nil) or (BNY = nil) then Exit;
    if FnECPointSetAffineCoordinates(Group, Point, BNX, BNY, nil) <> 1 then Exit;
    if FnECKeySetPublicKey(Key, Point) <> 1 then Exit;
    Result := FnECDSAVerify(0, @Digest[0], Length(Digest), @Der[0], Length(Der), Key) = 1;
  finally
    if BNY <> nil then FnBNFree(BNY);
    if BNX <> nil then FnBNFree(BNX);
    if Point <> nil then FnECPointFree(Point);
    if Key <> nil then FnECKeyFree(Key);
  end;
end;

initialization
  CryptoLock := TCriticalSection.Create;

finalization
  CryptoLock.Free;

end.
