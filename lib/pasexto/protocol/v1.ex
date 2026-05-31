defmodule Pasexto.Protocol.V1 do
  @moduledoc false
  alias Pasexto.Key
  alias Pasexto.Utils

  def decrypt(%Key{} = key, token, footer \\ "") do
    with {:ok, k} <- Key.extract(key, :v1, :local),
         {:ok, data} <- Utils.decode_token(token, "v1", "local", footer) do
      [n, c, t] = Utils.decompose(data, [32, byte_size(data) - 80, 48])
      <<salt::binary-size(16), nonce::binary>> = n
      {ek, ak} = derive_keys(k, salt)
      pre_auth = Utils.pae(["v1.local.", n, c, footer])
      t2 = :crypto.mac(:hmac, :sha384, ak, pre_auth)

      case Utils.compare(t, t2) do
        false -> {:error, :invalid_hash}
        true -> {:ok, :crypto.crypto_one_time(:aes_256_ctr, ek, nonce, c, false)}
      end
    end
  end

  def encrypt(%Key{} = key, message, footer \\ "", nonce \\ nil) do
    with {:ok, k} <- Key.extract(key, :v1, :local) do
      header = "v1.local."
      b = nonce || :crypto.strong_rand_bytes(32)
      <<n::binary-size(32), _::binary>> = :crypto.mac(:hmac, :sha384, b, message)
      <<salt::binary-size(16), n2::binary>> = n
      {ek, ak} = derive_keys(k, salt)
      ciphertext = :crypto.crypto_one_time(:aes_256_ctr, ek, n2, message, true)
      pre_auth = Utils.pae([header, n, ciphertext, footer])
      t = :crypto.mac(:hmac, :sha384, ak, pre_auth)
      payload = n <> ciphertext <> t
      Utils.encode_token(header, payload, footer)
    end
  end

  def sign(%Key{} = key, message, footer \\ "") do
    with {:ok, k} <- Key.extract(key, :v1, :public) do
      case k do
        {_, sk} ->
          header = "v1.public."
          m2 = Utils.pae([header, message, footer])

          sig =
            :crypto.sign(:rsa, :sha384, m2, sk,
              rsa_padding: :rsa_pkcs1_pss_padding,
              rsa_mgf1_md: :sha384
            )

          payload = message <> sig
          Utils.encode_token(header, payload, footer)

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def verify(%Key{} = key, token, footer \\ "") do
    with {:ok, k} <- Key.extract(key, :v1, :public),
         {:ok, data} <- Utils.decode_token(token, "v1", "public", footer) do
      case k do
        {pk, _} ->
          [m, s] = Utils.decompose(data, [byte_size(data) - 256, 256])
          m2 = Utils.pae(["v1.public.", m, footer])

          case :crypto.verify(:rsa, :sha384, m2, s, pk,
                 rsa_padding: :rsa_pkcs1_pss_padding,
                 rsa_mgf1_md: :sha384
               ) do
            true -> {:ok, m}
            false -> {:error, :invalid_signature}
          end

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  ## Helpers

  defp derive_keys(key, salt) do
    msg = "paseto-encryption-key"
    ek = :crypto_ext.hkdf(:sha384, key, salt, msg, 32)
    msg = "paseto-auth-key-for-aead"
    ak = :crypto_ext.hkdf(:sha384, key, salt, msg, 32)
    {ek, ak}
  end
end
