defmodule Pasexto.Protocol.V3 do
  @moduledoc false
  alias Pasexto.Key
  alias Pasexto.Utils

  def decrypt(%Key{} = key, token, footer \\ "", assertion \\ "") do
    with {:ok, k} <- Key.extract(key, :v3, :local),
         {:ok, data} <- Utils.decode_token(token, "v3", "local", footer) do
      [n, c, t] = Utils.decompose(data, [32, byte_size(data) - 80, 48])
      {ek, n2, ak} = derive_keys(k, n)
      pre_auth = Utils.pae(["v3.local.", n, c, footer, assertion])
      t2 = :crypto.mac(:hmac, :sha384, ak, pre_auth)

      case Utils.compare(t, t2) do
        false -> {:error, :invalid_hash}
        true -> {:ok, :crypto.crypto_one_time(:aes_256_ctr, ek, n2, c, false)}
      end
    end
  end

  def encrypt(%Key{} = key, message, footer \\ "", assertion \\ "", nonce \\ nil) do
    with {:ok, k} <- Key.extract(key, :v3, :local) do
      header = "v3.local."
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
    with {:ok, k} <- Key.extract(key, :v3, :public) do
      case k do
        {pk, sk} ->
          cpk = Utils.compress_public_key(pk)
          header = "v3.public."
          m2 = Utils.pae([cpk, header, message, footer, assertion])
          sig = :crypto.sign(:ecdsa, :sha384, m2, [sk, :secp384r1])
          {:ok, {:"Ecdsa-Sig-Value", r, s}} = :Signatures.decode(:"Ecdsa-Sig-Value", sig)
          sig = :binary.encode_unsigned(r) <> :binary.encode_unsigned(s)
          payload = message <> sig
          Utils.encode_token(header, payload, footer)

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def verify(%Key{} = key, token, footer \\ "", assertion \\ "") do
    with {:ok, k} <- Key.extract(key, :v3, :public),
         {:ok, data} <- Utils.decode_token(token, "v3", "public", footer) do
      case k do
        {pk, _} ->
          [m, s] = Utils.decompose(data, [byte_size(data) - 96, 96])
          cpk = Utils.compress_public_key(pk)
          <<r::integer-big-size(48)-unit(8), s::integer-big-size(48)-unit(8)>> = s
          {:ok, sig} = :Signatures.encode(:"Ecdsa-Sig-Value", {:"Ecdsa-Sig-Value", r, s})
          m2 = Utils.pae([cpk, "v3.public.", m, footer, assertion])

          case :crypto.verify(:ecdsa, :sha384, m2, sig, [pk, :secp384r1]) do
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
