defmodule Pasexto.PKE do
  @moduledoc false

  alias Pasexto.Utils

  def decrypt(private_key, version, header, data) when version in [:v2, :v4] do
    h = header
    [tag, epk, edk] = Utils.decompose(data, [32, 32, byte_size(data) - 64])
    sk = :binary.part(private_key, 0, 32)
    xsk = :crypto_ext.ed25519_to_x25519(:secret, sk)
    {xpk, ^xsk} = :crypto.generate_key(:ecdh, :x25519, xsk)
    xk = :crypto.compute_key(:ecdh, epk, xsk, :x25519)
    ak = :crypto_ext.hash(:blake2b, <<0x02>> <> h <> xk <> epk <> xpk, length: 32)
    t2 = :crypto_ext.hash(:blake2b, h <> epk <> edk, key: ak, length: 32)

    case Utils.compare(tag, t2) do
      false ->
        {:error, :invalid_hash}

      true ->
        ek = :crypto_ext.hash(:blake2b, <<0x01>> <> h <> xk <> epk <> xpk, length: 32)
        n = :crypto_ext.hash(:blake2b, epk <> xpk, length: 24)
        ptk = :crypto_ext.crypto_one_time(:xchacha20, ek, n, edk, false)
        {:ok, ptk}
    end
  end

  def decrypt(private_key, :v3, header, data) do
    h = header
    [tag, epk, edk] = Utils.decompose(data, [48, 49, byte_size(data) - 97])
    {pk, ^private_key} = :crypto.generate_key(:ecdh, :secp384r1, private_key)
    cpk = Utils.compress_public_key(pk)
    dpk = :crypto_ext.decompress_key(:secp384r1, epk)
    xk = :crypto.compute_key(:ecdh, dpk, private_key, :secp384r1)
    ak = :crypto.hash(:sha384, <<0x02>> <> h <> xk <> epk <> cpk)
    t2 = :crypto.mac(:hmac, :sha384, ak, h <> epk <> edk)

    case Utils.compare(tag, t2) do
      false ->
        {:error, :invalid_hash}

      true ->
        <<ek::binary-size(32), n::binary-size(16)>> =
          :crypto.hash(:sha384, <<0x01>> <> h <> xk <> epk <> cpk)

        ptk = :crypto.crypto_one_time(:aes_256_ctr, ek, n, edk, false)
        {:ok, ptk}
    end
  end

  def decrypt(private_key, :v1, header, data) do
    h = header
    [tag, edk, c] = Utils.decompose(data, [48, 32, byte_size(data) - 80])
    r = :crypto.private_decrypt(:rsa, c, private_key, rsa_padding: :rsa_no_padding)
    ch = :crypto.hash(:sha384, c)
    ak = :crypto.mac(:hmac, :sha384, ch, <<0x02>> <> h <> r)
    t2 = :crypto.mac(:hmac, :sha384, ak, h <> c <> edk)

    case Utils.compare(tag, t2) do
      false ->
        {:error, :invalid_hash}

      true ->
        <<ek::binary-size(32), n::binary-size(16)>> =
          :crypto.mac(:hmac, :sha384, ch, <<0x01>> <> h <> r)

        ptk = :crypto.crypto_one_time(:aes_256_ctr, ek, n, edk, false)
        {:ok, ptk}
    end
  end

  def encrypt(public_key, version, header, material) when version in [:v2, :v4] do
    h = header
    xpk = :crypto_ext.ed25519_to_x25519(:public, public_key)
    {epk, esk} = :crypto.generate_key(:ecdh, :x25519)
    xk = :crypto.compute_key(:ecdh, xpk, esk, :x25519)
    ek = :crypto_ext.hash(:blake2b, <<0x01>> <> h <> xk <> epk <> xpk, length: 32)
    ak = :crypto_ext.hash(:blake2b, <<0x02>> <> h <> xk <> epk <> xpk, length: 32)
    n = :crypto_ext.hash(:blake2b, epk <> xpk, length: 24)
    edk = :crypto_ext.crypto_one_time(:xchacha20, ek, n, material, true)
    t = :crypto_ext.hash(:blake2b, h <> epk <> edk, key: ak, length: 32)
    h <> Base.url_encode64(t <> epk <> edk, padding: false)
  end

  def encrypt(public_key, :v3, header, material) do
    h = header
    cpk = Utils.compress_public_key(public_key)
    {epk, esk} = :crypto.generate_key(:ecdh, :secp384r1)
    epk = Utils.compress_public_key(epk)
    xk = :crypto.compute_key(:ecdh, public_key, esk, :secp384r1)

    <<ek::binary-size(32), n::binary-size(16)>> =
      :crypto.hash(:sha384, <<0x01>> <> h <> xk <> epk <> cpk)

    ak = :crypto.hash(:sha384, <<0x02>> <> h <> xk <> epk <> cpk)
    edk = :crypto.crypto_one_time(:aes_256_ctr, ek, n, material, true)
    t = :crypto.mac(:hmac, :sha384, ak, h <> epk <> edk)
    h <> Base.url_encode64(t <> epk <> edk, padding: false)
  end

  def encrypt(public_key, :v1, header, material) do
    h = header
    <<_::1, a::7, b::4088>> = :crypto.strong_rand_bytes(512)
    r = <<0::1, 1::1, a::6, b::4088>>
    c = :crypto.public_encrypt(:rsa, r, public_key, rsa_padding: :rsa_no_padding)
    ch = :crypto.hash(:sha384, c)

    <<ek::binary-size(32), n::binary-size(16)>> =
      :crypto.mac(:hmac, :sha384, ch, <<0x01>> <> h <> r)

    ak = :crypto.mac(:hmac, :sha384, ch, <<0x02>> <> h <> r)
    edk = :crypto.crypto_one_time(:aes_256_ctr, ek, n, material, true)
    t = :crypto.mac(:hmac, :sha384, ak, h <> c <> edk)
    h <> Base.url_encode64(t <> edk <> c, padding: false)
  end
end
