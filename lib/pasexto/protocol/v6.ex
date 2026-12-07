defmodule Pasexto.Protocol.V6 do
  @moduledoc false
  alias Pasexto.Key
  alias Pasexto.Utils

  def decrypt(%Key{} = key, token, footer \\ "", assertion \\ "") do
    with {:ok, k} <- Key.extract(key, :v6, :local),
         {:ok, data} <- Utils.decode_token(token, "v6", "local", footer) do
      [n, c, t] = Utils.decompose(data, [32, byte_size(data) - 64, 32])
      {ek, n2, ak} = derive_keys(k, n)
      pre_auth = Utils.pae(["v6.local.", n, c, footer, assertion])
      t2 = :crypto_ext.hash(:blake2b, pre_auth, key: ak, length: 32)

      case Utils.compare(t, t2) do
        false -> {:error, :invalid_hash}
        true -> {:ok, :crypto_ext.crypto_one_time(:xchacha20, ek, n2, c, false)}
      end
    end
  end

  def encrypt(%Key{} = key, message, footer \\ "", assertion \\ "", nonce \\ nil) do
    with {:ok, k} <- Key.extract(key, :v6, :local) do
      header = "v6.local."
      nonce = nonce || :crypto.strong_rand_bytes(32)
      {ek, n2, ak} = derive_keys(k, nonce)
      ciphertext = :crypto_ext.crypto_one_time(:xchacha20, ek, n2, message, true)
      pre_auth = Utils.pae([header, nonce, ciphertext, footer, assertion])
      t = :crypto_ext.hash(:blake2b, pre_auth, key: ak, length: 32)
      payload = nonce <> ciphertext <> t
      Utils.encode_token(header, payload, footer)
    end
  end

  def sign(%Key{} = key, message, footer \\ "", assertion \\ "") do
    with {:ok, k} <- Key.extract(key, :v6, :public) do
      case k do
        {pk, sk} ->
          header = "v6.public."
          m2 = Utils.pae([pk, header, message, footer, assertion])
          sig = :crypto.sign(:mldsa44, :none, m2, {:seed, sk})
          payload = message <> sig
          Utils.encode_token(header, payload, footer)

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def verify(%Key{} = key, token, footer \\ "", assertion \\ "") do
    with {:ok, k} <- Key.extract(key, :v6, :public),
         {:ok, data} <- Utils.decode_token(token, "v6", "public", footer) do
      case k do
        {pk, _} ->
          [m, s] = Utils.decompose(data, [byte_size(data) - 2420, 2420])
          m2 = Utils.pae([pk, "v6.public.", m, footer, assertion])

          case :crypto.verify(:mldsa44, :none, m2, s, pk) do
            true -> {:ok, m}
            false -> {:error, :invalid_signature}
          end

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  ## Helpers

  defp derive_keys(key, nonce) do
    msg = "paseto-encryption-key" <> nonce
    tmp = :crypto_ext.hash(:blake2b, msg, key: key, length: 56)
    <<ek::binary-size(32), n2::binary-size(24)>> = tmp
    msg = "paseto-auth-key-for-aead" <> nonce
    ak = :crypto_ext.hash(:blake2b, msg, key: key, length: 32)
    {ek, n2, ak}
  end
end
