defmodule Pasexto.Protocol.V2 do
  @moduledoc false
  alias Pasexto.Key
  alias Pasexto.Utils

  def decrypt(%Key{} = key, token, footer \\ "") do
    with {:ok, k} <- Key.extract(key, :v2, :local),
         {:ok, data} <- Utils.decode_token(token, "v2", "local", footer) do
      [n, c, t] = Utils.decompose(data, [24, byte_size(data) - 40, 16])
      pre_auth = Utils.pae(["v2.local.", n, footer])

      case :crypto_ext.crypto_one_time_aead(:xchacha20_poly1305, k, n, c, pre_auth, t, false) do
        :error -> {:error, :invalid_hash}
        plaintext -> {:ok, plaintext}
      end
    end
  end

  def encrypt(%Key{} = key, message, footer \\ "", nonce \\ nil) do
    with {:ok, k} <- Key.extract(key, :v2, :local) do
      header = "v2.local."
      b = nonce || :crypto.strong_rand_bytes(24)
      n = :crypto_ext.hash(:blake2b, message, key: b, length: 24)
      pre_auth = Utils.pae([header, n, footer])

      {c, t} =
        :crypto_ext.crypto_one_time_aead(:xchacha20_poly1305, k, n, message, pre_auth, true)

      payload = n <> c <> t
      Utils.encode_token(header, payload, footer)
    end
  end

  def sign(%Key{} = key, message, footer \\ "") do
    with {:ok, k} <- Key.extract(key, :v2, :public) do
      case k do
        {_, sk} ->
          header = "v2.public."
          m2 = Utils.pae([header, message, footer])
          sig = :crypto.sign(:eddsa, :none, m2, [sk, :ed25519])
          payload = message <> sig
          Utils.encode_token(header, payload, footer)

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def verify(%Key{} = key, token, footer \\ "") do
    with {:ok, k} <- Key.extract(key, :v2, :public),
         {:ok, data} <- Utils.decode_token(token, "v2", "public", footer) do
      case k do
        {pk, _} ->
          [m, s] = Utils.decompose(data, [byte_size(data) - 64, 64])
          m2 = Utils.pae(["v2.public.", m, footer])

          case :crypto.verify(:eddsa, :none, m2, s, [pk, :ed25519]) do
            true -> {:ok, m}
            false -> {:error, :invalid_signature}
          end

        _ ->
          {:error, :invalid_key}
      end
    end
  end
end
