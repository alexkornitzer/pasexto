defmodule Pasexto.Protocol.V5 do
  @moduledoc false
  alias Pasexto.Key
  alias Pasexto.Utils

  def decrypt(%Key{} = key, token, footer \\ "", assertion \\ "") do
    with {:ok, k} <- Key.extract(key, :v5, :local),
         {:ok, data} <- Utils.decode_token(token, "v5", "local", footer) do
      [n, c, t] = Utils.decompose(data, [32, byte_size(data) - 80, 48])
      {ek, n2, ak} = derive_keys(k, n)
      pre_auth = Utils.pae(["v5.local.", n, c, footer, assertion])
      t2 = :crypto.mac(:hmac, :sha384, ak, pre_auth)

      case Utils.compare(t, t2) do
        false -> {:error, :invalid_hash}
        true -> {:ok, :crypto.crypto_one_time(:aes_256_ctr, ek, n2, c, false)}
      end
    end
  end

  def encrypt(%Key{} = key, message, footer \\ "", assertion \\ "", nonce \\ nil) do
    with {:ok, k} <- Key.extract(key, :v5, :local) do
      header = "v5.local."
      nonce = nonce || :crypto.strong_rand_bytes(32)
      {ek, n2, ak} = derive_keys(k, nonce)
      ciphertext = :crypto.crypto_one_time(:aes_256_ctr, ek, n2, message, true)
      pre_auth = Utils.pae([header, nonce, ciphertext, footer, assertion])
      t = :crypto.mac(:hmac, :sha384, ak, pre_auth)
      payload = nonce <> ciphertext <> t
      Utils.encode_token(header, payload, footer)
    end
  end

  def sign(%Key{} = key, message, footer \\ "", assertion \\ "") do
    with {:ok, k} <- Key.extract(key, :v5, :public) do
      case k do
        {pk, sk} ->
          header = "v5.public."
          m2 = Utils.pae([pk, header, message, footer, assertion])
          sig = :crypto.sign(:mldsa87, :none, m2, {:seed, sk})
          payload = message <> sig
          Utils.encode_token(header, payload, footer)

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def verify(%Key{} = key, token, footer \\ "", assertion \\ "") do
    with {:ok, k} <- Key.extract(key, :v5, :public),
         {:ok, data} <- Utils.decode_token(token, "v5", "public", footer) do
      case k do
        {pk, _} ->
          [m, s] = Utils.decompose(data, [byte_size(data) - 4627, 4627])
          m2 = Utils.pae([pk, "v5.public.", m, footer, assertion])

          case :crypto.verify(:mldsa87, :none, m2, s, pk) do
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
    okm = :crypto_ext.hkdf(:sha384, key, <<>>, msg, 48)
    <<ek::binary-size(32), n2::binary-size(16)>> = okm
    msg = "paseto-auth-key-for-aead" <> nonce
    ak = :crypto_ext.hkdf(:sha384, key, <<>>, msg, 48)
    {ek, n2, ak}
  end
end
