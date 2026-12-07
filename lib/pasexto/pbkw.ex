defmodule Pasexto.PBKW do
  @moduledoc false

  alias Pasexto.Utils

  def decrypt(password, version, header, data) when version in [:v2, :v4, :v6] do
    [s, m, t, pi, n, edk, tag] =
      Utils.decompose(data, [16, 8, 4, 4, 24, byte_size(data) - 88, 32])

    <<m_cost::integer-big-size(64)>> = m
    <<t_cost::integer-big-size(32)>> = t
    <<p_iter::integer-big-size(32)>> = pi

    case :crypto_ext.kdf(:argon2, :argon2id, password, s,
           time_cost: t_cost,
           memory_cost: m_cost,
           parallelism_degree: p_iter
         ) do
      :error ->
        {:error, :invalid_key}

      pre_key ->
        ak = :crypto_ext.hash(:blake2b, <<0xFE>> <> pre_key, length: 32)
        msg = header <> s <> m <> t <> pi <> n <> edk
        t2 = :crypto_ext.hash(:blake2b, msg, key: ak, length: 32)

        case Utils.compare(tag, t2) do
          false ->
            {:error, :invalid_hash}

          true ->
            ek = :crypto_ext.hash(:blake2b, <<0xFF>> <> pre_key, length: 32)
            ptk = :crypto_ext.crypto_one_time(:xchacha20, ek, n, edk, true)
            {:ok, ptk}
        end
    end
  end

  def decrypt(password, version, header, data) when version in [:v1, :v3, :v5] do
    [s, i, n, edk, t] = Utils.decompose(data, [32, 4, 16, byte_size(data) - 100, 48])
    <<iterations::integer-big-size(32)>> = i

    case iterations do
      0 ->
        {:error, :invalid_key}

      _ ->
        pre_key = :crypto.pbkdf2_hmac(:sha384, password, s, iterations, 32)
        ak = :crypto.hash(:sha384, <<0xFE>> <> pre_key)
        msg = header <> s <> i <> n <> edk
        t2 = :crypto.mac(:hmac, :sha384, ak, msg)

        case Utils.compare(t, t2) do
          false ->
            {:error, :invalid_hash}

          true ->
            <<ek::binary-size(32), _::binary>> = :crypto.hash(:sha384, <<0xFF>> <> pre_key)
            ptk = :crypto.crypto_one_time(:aes_256_ctr, ek, n, edk, false)
            {:ok, ptk}
        end
    end
  end

  def encrypt(password, version, header, material, opts) when version in [:v2, :v4, :v6] do
    {memory_cost, opts} = Keyword.pop(opts, :memory_cost, 67_108_864)
    {parallelism_degree, opts} = Keyword.pop(opts, :parallelism_degree, 1)
    {time_cost, opts} = Keyword.pop(opts, :time_cost, 2)

    case opts do
      [] -> :ok
      _ -> raise ArgumentError, "got invalid options: #{inspect(opts)}"
    end

    salt = :crypto.strong_rand_bytes(16)

    pre_key =
      :crypto_ext.kdf(:argon2, :argon2id, password, salt,
        time_cost: time_cost,
        memory_cost: memory_cost,
        parallelism_degree: parallelism_degree
      )

    ek = :crypto_ext.hash(:blake2b, <<0xFF>> <> pre_key, length: 32)
    ak = :crypto_ext.hash(:blake2b, <<0xFE>> <> pre_key, length: 32)
    nonce = :crypto.strong_rand_bytes(24)
    edk = :crypto_ext.crypto_one_time(:xchacha20, ek, nonce, material, true)

    msg =
      salt <>
        <<memory_cost::integer-big-size(64)>> <>
        <<time_cost::integer-big-size(32)>> <>
        <<parallelism_degree::integer-big-size(32)>> <> nonce <> edk

    tag = :crypto_ext.hash(:blake2b, header <> msg, key: ak, length: 32)
    header <> Base.url_encode64(msg <> tag, padding: false)
  end

  def encrypt(password, version, header, material, opts) when version in [:v1, :v3, :v5] do
    {iterations, opts} = Keyword.pop(opts, :iterations, 100_000)

    case opts do
      [] -> :ok
      _ -> raise ArgumentError, "got invalid options: #{inspect(opts)}"
    end

    salt = :crypto.strong_rand_bytes(32)
    pre_key = :crypto.pbkdf2_hmac(:sha384, password, salt, iterations, 32)
    <<ek::binary-size(32), _::binary>> = :crypto.hash(:sha384, <<0xFF>> <> pre_key)
    ak = :crypto.hash(:sha384, <<0xFE>> <> pre_key)
    nonce = :crypto.strong_rand_bytes(16)
    edk = :crypto.crypto_one_time(:aes_256_ctr, ek, nonce, material, true)
    msg = salt <> <<iterations::integer-big-size(32)>> <> nonce <> edk
    t = :crypto.mac(:hmac, :sha384, ak, header <> msg)
    header <> Base.url_encode64(msg <> t, padding: false)
  end
end
