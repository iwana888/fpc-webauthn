unit U_WebAuthn_Cose;

{$mode objfpc}{$H+}

interface

uses SysUtils, Classes;

type
  TCoseP256PublicKey = record
    KeyType: Integer;
    Algorithm: Integer;
    Curve: Integer;
    X: TBytes;
    Y: TBytes;
  end;

function ParseCoseP256PublicKey(const Encoded: TBytes;
  out PublicKey: TCoseP256PublicKey): Boolean;

implementation

uses U_WebAuthn_Cbor;

function ParseCoseP256PublicKey(const Encoded: TBytes;
  out PublicKey: TCoseP256PublicKey): Boolean;
var Root, V: TCborValue;
begin
  PublicKey.KeyType := 0; PublicKey.Algorithm := 0; PublicKey.Curve := 0;
  PublicKey.X := nil; PublicKey.Y := nil;
  Result := False; Root := nil;
  if not CborDecode(Encoded, Root, 4096, 8, 64) then Exit;
  try
    { This first version deliberately accepts only the five required ES256
      labels. Unknown or duplicate parameters are rejected to avoid key
      interpretation differences between parsers. }
    if (Root.Kind <> ckMap) or (Length(Root.Items) <> 10) then Exit;
    V := Root.MapIntegerKey(1);
    if (V = nil) or (V.Kind <> ckUnsigned) or (V.IntegerValue <> 2) then Exit;
    PublicKey.KeyType := V.IntegerValue;
    V := Root.MapIntegerKey(3);
    if (V = nil) or (V.Kind <> ckNegative) or (V.IntegerValue <> -7) then Exit;
    PublicKey.Algorithm := V.IntegerValue;
    V := Root.MapIntegerKey(-1);
    if (V = nil) or (V.Kind <> ckUnsigned) or (V.IntegerValue <> 1) then Exit;
    PublicKey.Curve := V.IntegerValue;
    V := Root.MapIntegerKey(-2);
    if (V = nil) or (V.Kind <> ckBytes) or (Length(V.BytesValue) <> 32) then Exit;
    PublicKey.X := Copy(V.BytesValue);
    V := Root.MapIntegerKey(-3);
    if (V = nil) or (V.Kind <> ckBytes) or (Length(V.BytesValue) <> 32) then Exit;
    PublicKey.Y := Copy(V.BytesValue);
    Result := True;
  finally Root.Free end;
end;

end.
