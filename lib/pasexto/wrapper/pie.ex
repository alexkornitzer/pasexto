defmodule Pasexto.Wrap.PIE do
  @moduledoc """
  The PASERK standard wrapping protocol.

  This wrapper expects the following options:

  * `key` - The local key used to wrap and unwrap a key.

  This allows for the wrapping of keys like so:

  ```elixir
  iex> key = Key.new(:v4, :local)
  iex> wrapping_key = Key.new(:v4, :local)
  iex> opts = [wrapper: Wrapper.new(Pasexto.Wrap.PIE, key: wrapping_key)]
  iex> {:ok, paserk} = Paserk.build(:k4, :local_wrap, key, opts)
  ```
  """
  @behaviour Pasexto.Wrapper

  alias Pasexto.Key
  alias Pasexto.Utils

  @impl true
  def init(opts) do
    {key, opts} = Keyword.pop!(opts, :key)

    case opts do
      [] -> :ok
      _ -> raise ArgumentError, "got invalid options: #{inspect(opts)}"
    end

    case key do
      %Key{purpose: :local} -> :ok
      %Key{purpose: :public} -> raise ArgumentError, "the wrapping key purpose must be local"
    end

    key
  end

  @impl true
  def prefix(), do: :pie

  @impl true
  def decrypt(key, version, header, message) when version in [:v6, :v4, :v2] do
    with {:ok, secret} <- Key.extract(key, version, :local),
         {:ok, data} <- Utils.decode_message(message) do
      [t, n, c] = Utils.decompose(data, [32, 32, byte_size(data) - 64])
      ak = :crypto_ext.hash(:blake2b, <<0x81>> <> n, key: secret, length: 32)
      msg = header <> n <> c
      t2 = :crypto_ext.hash(:blake2b, msg, key: ak, length: 32)

      case Utils.compare(t, t2) do
        false ->
          {:error, :invalid_hash}

        true ->
          digest = :crypto_ext.hash(:blake2b, <<0x80>> <> n, key: secret, length: 56)
          <<ek::binary-size(32), n2::binary-size(24)>> = digest
          ptk = :crypto_ext.crypto_one_time(:xchacha20, ek, n2, c, true)
          {:ok, ptk}
      end
    end
  end

  @impl true
  def decrypt(key, version, header, message) when version in [:v5, :v3, :v1] do
    with {:ok, secret} <- Key.extract(key, version, :local),
         {:ok, data} <- Utils.decode_message(message) do
      [t, n, c] = Utils.decompose(data, [48, 32, byte_size(data) - 80])
      length = if version in [:v5], do: 48, else: 32
      <<ak::binary-size(^length), _::binary>> = :crypto.mac(:hmac, :sha384, secret, <<0x81>> <> n)
      msg = header <> n <> c
      t2 = :crypto.mac(:hmac, :sha384, ak, msg)

      case Utils.compare(t, t2) do
        false ->
          {:error, :invalid_hash}

        true ->
          digest = :crypto.mac(:hmac, :sha384, secret, <<0x80>> <> n)
          <<ek::binary-size(32), n2::binary-size(16)>> = digest
          ptk = :crypto.crypto_one_time(:aes_256_ctr, ek, n2, c, false)
          {:ok, ptk}
      end
    end
  end

  @impl true
  def encrypt(key, version, header, material) when version in [:v6, :v4, :v2] do
    with {:ok, secret} <- Key.extract(key, version, :local) do
      key =
        case material do
          {_, sk} when version in [:v6] -> sk
          {pk, sk} -> sk <> pk
          material -> material
        end

      nonce = :crypto.strong_rand_bytes(32)
      digest = :crypto_ext.hash(:blake2b, <<0x80>> <> nonce, key: secret, length: 56)
      <<ek::binary-size(32), n2::binary-size(24)>> = digest
      ak = :crypto_ext.hash(:blake2b, <<0x81>> <> nonce, key: secret, length: 32)
      c = :crypto_ext.crypto_one_time(:xchacha20, ek, n2, key, true)
      msg = nonce <> c
      tag = :crypto_ext.hash(:blake2b, header <> msg, key: ak, length: 32)
      {:ok, Base.url_encode64(tag <> msg, padding: false)}
    end
  end

  @impl true
  def encrypt(key, version, header, material) when version in [:v5, :v3, :v1] do
    with {:ok, secret} <- Key.extract(key, version, :local) do
      key =
        case material do
          {_, sk} -> sk
          material -> material
        end

      nonce = :crypto.strong_rand_bytes(32)
      digest = :crypto.mac(:hmac, :sha384, secret, <<0x80>> <> nonce)
      <<ek::binary-size(32), n2::binary-size(16)>> = digest
      length = if version in [:v5], do: 48, else: 32

      <<ak::binary-size(^length), _::binary>> =
        :crypto.mac(:hmac, :sha384, secret, <<0x81>> <> nonce)

      c = :crypto.crypto_one_time(:aes_256_ctr, ek, n2, key, false)
      msg = nonce <> c
      tag = :crypto.mac(:hmac, :sha384, ak, header <> msg)
      {:ok, Base.url_encode64(tag <> msg, padding: false)}
    end
  end
end
