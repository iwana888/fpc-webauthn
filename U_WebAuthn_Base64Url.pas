unit U_WebAuthn_Base64Url;

{$mode objfpc}{$H+}

interface

uses SysUtils, Classes;

function Base64UrlEncode(const Data: TBytes): RawByteString;
function Base64UrlDecode(const Value: RawByteString; out Data: TBytes;
  MaxDecodedBytes: SizeInt = 1048576): Boolean;

implementation

const
  Alphabet: PChar = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function Base64UrlEncode(const Data: TBytes): RawByteString;
var I, N, O, V: SizeInt; A, B, C: Byte;
begin
  N := Length(Data);
  SetLength(Result, ((N + 2) div 3) * 4);
  O := 1; I := 0;
  while I < N do begin
    A := Data[I]; Inc(I);
    B := 0; C := 0;
    V := 0;
    if I < N then begin B := Data[I]; Inc(I); Inc(V); end;
    if I < N then begin C := Data[I]; Inc(I); Inc(V); end;
    Result[O] := Alphabet[A shr 2]; Inc(O);
    Result[O] := Alphabet[((A and 3) shl 4) or (B shr 4)]; Inc(O);
    if V >= 1 then begin Result[O] := Alphabet[((B and 15) shl 2) or (C shr 6)]; Inc(O); end;
    if V = 2 then begin Result[O] := Alphabet[C and 63]; Inc(O); end;
  end;
  SetLength(Result, O - 1);
end;

function DecodeChar(C: AnsiChar): Integer;
begin
  case C of
    'A'..'Z': Result := Ord(C)-Ord('A');
    'a'..'z': Result := Ord(C)-Ord('a')+26;
    '0'..'9': Result := Ord(C)-Ord('0')+52;
    '-': Result := 62;
    '_': Result := 63;
  else Result := -1 end;
end;

function Base64UrlDecode(const Value: RawByteString; out Data: TBytes;
  MaxDecodedBytes: SizeInt): Boolean;
var I, O, N, V, Pad: SizeInt; C: array[0..3] of Integer;
begin
  Result := False; Data := nil; N := Length(Value);
  if (MaxDecodedBytes < 0) or (N > ((MaxDecodedBytes + 2) div 3) * 4 + 2) then Exit;
  if (N mod 4 = 1) then Exit;
  Pad := (4 - (N mod 4)) mod 4;
  if ((N + Pad) div 4) * 3 - Pad > MaxDecodedBytes then Exit;
  SetLength(Data, ((N + Pad) div 4) * 3 - Pad);
  I := 1; O := 0;
  while I <= N do begin
    C[0] := DecodeChar(Value[I]); Inc(I);
    C[1] := 0; C[2] := 0; C[3] := 0;
    if I <= N then begin C[1] := DecodeChar(Value[I]); Inc(I); end;
    if I <= N then begin C[2] := DecodeChar(Value[I]); Inc(I); end;
    if I <= N then begin C[3] := DecodeChar(Value[I]); Inc(I); end;
    if (C[0] < 0) or (C[1] < 0) or (C[2] < 0) or (C[3] < 0) then begin Data := nil; Exit; end;
    V := (C[0] shl 18) or (C[1] shl 12) or (C[2] shl 6) or C[3];
    if O < Length(Data) then begin Data[O] := (V shr 16) and $FF; Inc(O); end;
    if O < Length(Data) then begin Data[O] := (V shr 8) and $FF; Inc(O); end;
    if O < Length(Data) then begin Data[O] := V and $FF; Inc(O); end;
  end;
  { Reject non-canonical encodings with non-zero unused trailing bits. }
  if (N mod 4 = 2) and ((DecodeChar(Value[N]) and 15) <> 0) then begin Data := nil; Exit; end;
  if (N mod 4 = 3) and ((DecodeChar(Value[N]) and 3) <> 0) then begin Data := nil; Exit; end;
  Result := True;
end;

end.
