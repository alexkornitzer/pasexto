defmodule Pasexto.Utils do
  @moduledoc false

  def compare(x, y) when is_binary(x) and is_binary(y) do
    do_compare(x, y, true)
  end

  defp do_compare(<<>>, <<>>, r), do: r

  defp do_compare(<<>>, <<_::binary-size(1), tail::binary>>, r) do
    do_compare(<<>>, tail, r)
  end

  defp do_compare(<<_::binary-size(1), tail::binary>>, <<>>, r) do
    do_compare(tail, <<>>, r)
  end

  defp do_compare(<<x::binary-size(1), a::binary>>, <<y::binary-size(1), b::binary>>, r) do
    c = x == y
    if r, do: do_compare(a, b, c), else: do_compare(a, b, r)
  end

  def compress_public_key(key) do
    <<type::binary-size(1), point::binary>> = key

    case type do
      <<4>> ->
        len = floor(byte_size(point) / 2)
        <<x::binary-size(^len), y::binary-size(^len)>> = point
        byte = :binary.last(y)
        lsb = Bitwise.band(byte, 1)
        header = 2 + lsb
        <<header>> <> x

      <<3>> ->
        key

      <<2>> ->
        key
    end
  end

  def decompose(data, parts) do
    do_decompose(data, parts, [])
  end

  def do_decompose(_, [], acc), do: Enum.reverse(acc)

  def do_decompose(data, [head | tail], acc) do
    {part, rest} = do_extract(data, head, <<>>)
    do_decompose(rest, tail, [part | acc])
  end

  defp do_extract(data, 0, acc), do: {acc, data}

  defp do_extract(<<>>, len, acc) do
    do_extract(<<>>, len - 1, <<acc::binary, 0x00>>)
  end

  defp do_extract(<<head::binary-size(1), tail::binary>>, len, acc) do
    do_extract(tail, len - 1, <<acc::binary, head::binary>>)
  end

  def decode_message(data) do
    case String.ends_with?(data, "=") do
      false ->
        case Base.url_decode64(data, padding: false) do
          :error ->
            {:error, :invalid_encoding}

          {:ok, msg} ->
            case rem(byte_size(msg), 3) do
              0 ->
                {:ok, msg}

              1 ->
                case :binary.part(data, byte_size(data), -1) |> b64atov() do
                  <<_::size(4), 0::size(4)>> -> {:ok, msg}
                  _ -> {:error, :invalid_encoding}
                end

              2 ->
                case :binary.part(data, byte_size(data), -1) |> b64atov() do
                  <<_::size(6), 0::size(2)>> -> {:ok, msg}
                  _ -> {:error, :invalid_encoding}
                end
            end
        end

      true ->
        {:error, :invalid_encoding}
    end
  end

  def decode_token(token, version, purpose, footer) do
    f = Base.url_encode64(footer, padding: false)

    case String.split(token, ".", parts: 4) do
      [^version, ^purpose, d, ^f] -> decode_message(d)
      [^version, ^purpose, _, _] -> {:error, :invalid_footer}
      [^version, ^purpose, _] when byte_size(f) > 0 -> {:error, :invalid_footer}
      [^version, ^purpose, d] -> decode_message(d)
      _ -> {:error, :invalid_token}
    end
  end

  def encode_token(header, payload, footer) do
    token = header <> Base.url_encode64(payload, padding: false)

    case footer do
      "" -> {:ok, token}
      f -> {:ok, token <> "." <> Base.url_encode64(f, padding: false)}
    end
  end

  def pae(pieces) when is_list(pieces) do
    acc = le64(length(pieces))

    Enum.reduce(pieces, acc, fn piece, acc ->
      <<acc::binary, le64(byte_size(piece))::binary, piece::binary>>
    end)
  end

  defp le64(x) when is_integer(x) do
    <<_::1, a::7, b, c, d, e, f, g, h>> = <<x::integer-big-64>>
    <<h, g, f, e, d, c, b, 0::1, a::7>>
  end

  defp b64atov(ascii) do
    case ascii do
      "A" -> <<00>>
      "B" -> <<01>>
      "C" -> <<02>>
      "D" -> <<03>>
      "E" -> <<04>>
      "F" -> <<05>>
      "G" -> <<06>>
      "H" -> <<07>>
      "I" -> <<08>>
      "J" -> <<09>>
      "K" -> <<10>>
      "L" -> <<11>>
      "M" -> <<12>>
      "N" -> <<13>>
      "O" -> <<14>>
      "P" -> <<15>>
      "Q" -> <<16>>
      "R" -> <<17>>
      "S" -> <<18>>
      "T" -> <<19>>
      "U" -> <<20>>
      "V" -> <<21>>
      "W" -> <<22>>
      "X" -> <<23>>
      "Y" -> <<24>>
      "Z" -> <<25>>
      "a" -> <<26>>
      "b" -> <<27>>
      "c" -> <<28>>
      "d" -> <<29>>
      "e" -> <<30>>
      "f" -> <<31>>
      "g" -> <<32>>
      "h" -> <<33>>
      "i" -> <<34>>
      "j" -> <<35>>
      "k" -> <<36>>
      "l" -> <<37>>
      "m" -> <<38>>
      "n" -> <<39>>
      "o" -> <<40>>
      "p" -> <<41>>
      "q" -> <<42>>
      "r" -> <<43>>
      "s" -> <<44>>
      "t" -> <<45>>
      "u" -> <<46>>
      "v" -> <<47>>
      "w" -> <<48>>
      "x" -> <<49>>
      "y" -> <<50>>
      "z" -> <<51>>
      "0" -> <<52>>
      "1" -> <<53>>
      "2" -> <<54>>
      "3" -> <<55>>
      "4" -> <<56>>
      "5" -> <<57>>
      "6" -> <<58>>
      "7" -> <<59>>
      "8" -> <<60>>
      "9" -> <<61>>
      "-" -> <<62>>
      "_" -> <<63>>
    end
  end

  def json_depth(data) when is_binary(data) do
    data = Regex.replace(~r/\\"/, data, "")
    data = Regex.replace(~r/\s+/, data, "")
    data = Regex.replace(~r/"[^"]+"([:,\}\]])/, data, "\\1")
    data = Regex.replace(~r/[^\[\{\}\]]/, data, "")

    case data == "" do
      true -> 0
      false -> do_json_depth(data, "", -1)
    end
  end

  defp do_json_depth("", "", depth), do: depth
  defp do_json_depth(data, data, _), do: raise(ArgumentError)

  defp do_json_depth(data, _previous, depth) do
    stripped = Regex.replace(~r/({}|\[\])/, data, "")
    do_json_depth(stripped, data, depth + 1)
  end

  def json_key_count(data) do
    length(Regex.split(~r/[^\\]":/, data)) - 1
  end
end
