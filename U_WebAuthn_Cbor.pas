unit U_WebAuthn_Cbor;

{$mode objfpc}{$H+}

interface

uses SysUtils, Classes;

type
  TCborKind = (ckUnsigned, ckNegative, ckBytes, ckText, ckArray, ckMap,
    ckBoolean, ckNull);
  TCborValue = class
  public
    Kind: TCborKind;
    IntegerValue: Int64;
    BytesValue: TBytes;
    TextValue: UTF8String;
    Items: array of TCborValue;
    destructor Destroy; override;
    function MapValue(const Key: UTF8String): TCborValue;
    function MapIntegerKey(Key: Int64): TCborValue;
  end;

function CborDecode(const Data: TBytes; out Value: TCborValue;
  MaxInputBytes: SizeInt = 1048576; MaxDepth: Integer = 16;
  MaxItems: SizeInt = 65536): Boolean;
function CborDecodePrefix(const Data: TBytes; Offset: SizeInt;
  out Value: TCborValue; out BytesConsumed: SizeInt;
  MaxDepth: Integer = 16; MaxItems: SizeInt = 65536): Boolean;

implementation

destructor TCborValue.Destroy;
var I: Integer;
begin
  for I := 0 to High(Items) do Items[I].Free;
  inherited Destroy;
end;

function TCborValue.MapValue(const Key: UTF8String): TCborValue;
var I: Integer;
begin
  Result := nil;
  if Kind <> ckMap then Exit;
  I := 0;
  while I + 1 < Length(Items) do begin
    if (Items[I].Kind = ckText) and (Items[I].TextValue = Key) then Exit(Items[I+1]);
    Inc(I, 2);
  end;
end;

function TCborValue.MapIntegerKey(Key: Int64): TCborValue;
var I: Integer;
begin
  Result := nil;
  if Kind <> ckMap then Exit;
  I := 0;
  while I + 1 < Length(Items) do begin
    if (Items[I].Kind in [ckUnsigned, ckNegative]) and (Items[I].IntegerValue = Key) then Exit(Items[I+1]);
    Inc(I, 2);
  end;
end;

type
  TCborParser = class
    Data: TBytes;
    Pos, ItemCount, ItemLimit: SizeInt;
    DepthLimit: Integer;
    function ReadArg(AI: Byte; out N: QWord): Boolean;
    function Parse(Depth: Integer; out V: TCborValue): Boolean;
  end;

function TCborParser.ReadArg(AI: Byte; out N: QWord): Boolean;
var Count, I: Integer;
begin
  Result := False; N := 0;
  if AI < 24 then begin N := AI; Exit(True); end;
  case AI of 24: Count := 1; 25: Count := 2; 26: Count := 4; 27: Count := 8;
  else Exit end;
  if Pos + Count > Length(Data) then Exit;
  for I := 1 to Count do N := (N shl 8) or Data[Pos];
  Inc(Pos, Count); Result := True;
  { Reject non-minimal integer/length encodings. }
  if ((Count = 1) and (N < 24)) or ((Count = 2) and (N <= $FF)) or
     ((Count = 4) and (N <= $FFFF)) or ((Count = 8) and (N <= $FFFFFFFF)) then Result := False;
end;

function TCborParser.Parse(Depth: Integer; out V: TCborValue): Boolean;
var Initial, Major, AI: Byte; N: QWord; I, Count: SizeInt; Child: TCborValue;
begin
  Result := False; V := nil;
  if (Depth > DepthLimit) or (Pos >= Length(Data)) or (ItemCount >= ItemLimit) then Exit;
  Inc(ItemCount); Initial := Data[Pos]; Inc(Pos); Major := Initial shr 5; AI := Initial and 31;
  V := TCborValue.Create;
  if Major = 7 then begin
    case AI of
      20: begin V.Kind := ckBoolean; V.IntegerValue := 0; end;
      21: begin V.Kind := ckBoolean; V.IntegerValue := 1; end;
      22: V.Kind := ckNull;
    else V.Free; V := nil; Exit end;
    Exit(True);
  end;
  if not ReadArg(AI, N) then begin V.Free; V := nil; Exit; end;
  case Major of
    0: begin if N > High(Int64) then begin V.Free; V := nil; Exit; end; V.Kind := ckUnsigned; V.IntegerValue := N; end;
    1: begin if N > High(Int64) then begin V.Free; V := nil; Exit; end; V.Kind := ckNegative; V.IntegerValue := -1-Int64(N); end;
    2,3: begin
      if (N > QWord(Length(Data)-Pos)) or (N > High(SizeInt)) then begin V.Free; V := nil; Exit; end;
      if Major = 2 then begin V.Kind := ckBytes; SetLength(V.BytesValue, N); if N > 0 then Move(Data[Pos], V.BytesValue[0], N); end
      else begin V.Kind := ckText; SetLength(V.TextValue, N); if N > 0 then Move(Data[Pos], V.TextValue[1], N); end;
      Inc(Pos, N);
    end;
    4,5: begin
      if (N > QWord(ItemLimit)) or ((Major = 5) and (N > QWord(ItemLimit div 2))) then begin V.Free; V := nil; Exit; end;
      if Major = 4 then begin V.Kind := ckArray; Count := N; end
      else begin V.Kind := ckMap; Count := N * 2; end;
      SetLength(V.Items, Count);
      for I := 0 to Count - 1 do begin
        if not Parse(Depth+1, Child) then begin V.Free; V := nil; Exit; end;
        V.Items[I] := Child;
      end;
    end;
  else V.Free; V := nil; Exit end;
  Result := True;
end;

function CborDecode(const Data: TBytes; out Value: TCborValue;
  MaxInputBytes: SizeInt; MaxDepth: Integer; MaxItems: SizeInt): Boolean;
var P: TCborParser;
begin
  Value := nil; Result := False;
  if (Length(Data) = 0) or (Length(Data) > MaxInputBytes) or (MaxDepth < 0) or (MaxItems <= 0) then Exit;
  P := TCborParser.Create;
  try
    P.Data := Data; P.DepthLimit := MaxDepth; P.ItemLimit := MaxItems;
    if not P.Parse(0, Value) then Exit;
    if P.Pos <> Length(Data) then begin Value.Free; Value := nil; Exit; end;
    Result := True;
  finally P.Free end;
end;

function CborDecodePrefix(const Data: TBytes; Offset: SizeInt;
  out Value: TCborValue; out BytesConsumed: SizeInt;
  MaxDepth: Integer; MaxItems: SizeInt): Boolean;
var P: TCborParser;
begin
  Value := nil; BytesConsumed := 0; Result := False;
  if (Offset < 0) or (Offset >= Length(Data)) or (MaxDepth < 0) or (MaxItems <= 0) then Exit;
  P := TCborParser.Create;
  try
    P.Data := Data; P.Pos := Offset; P.DepthLimit := MaxDepth; P.ItemLimit := MaxItems;
    if not P.Parse(0, Value) then Exit;
    BytesConsumed := P.Pos-Offset; Result := BytesConsumed > 0;
  finally P.Free end;
end;

end.
