defmodule Pasexto.Paserk do
  @moduledoc """
  PASERK is an extension to PASETO that provides key-wrapping and serialization.

  PASERK supports the following purposes:

    * `lid` - Unique Identifier for a separate PASERK for local PASETOs.

    * `local` - Symmetric key for local tokens.

    * `local_pw` - Symmetric key wrapped using password-based encryption.

    * `local_wrap` - Symmetric key wrapped by another symmetric key.

    * `pid` - Unique Identifier for a separate PASERK for public PASETOs.

    * `public` - Public key for verifying public tokens.

    * `seal` - Symmetric key wrapped using asymmetric encryption.

    * `secret` - Secret key for signing public tokens.

    * `secret_pw` - Asymmetric secret key wrapped using password-based encryption.

    * `secret_wrap` - Asymmetric secret key wrapped by another symmetric key.

    * `sid` - Unique Identifier for a separate PASERK for public PASETOs.

  A PASERK can be created like so:

  ```elixir
  iex> key = Pasexto.Key.new(:v4, :local)
  iex> {:ok, paserk} = Pasexto.Paserk.build(:k4, :lid, key)
  ```
  """

  alias Pasexto.Key
  alias Pasexto.PBKW
  alias Pasexto.PKE
  alias Pasexto.Utils
  alias Pasexto.Wrapper

  @type kind :: :k1 | :k2 | :k3 | :k4 | :k5 | :k6
  @type purpose ::
          :lid
          | :local
          | :local_pw
          | :local_wrap
          | :pid
          | :public
          | :seal
          | :secret
          | :secret_pw
          | :secret_wrap
          | :sid

  @doc """
  Returns a PASERK for the given kind, purpose and key.

  Some purposes require additional information to successfully build, these can
  be provided as options.

  ## Options

  * `password` - A password for use with `:local_pw` and `:secret_pw`.

  * `public_key` - A public key for use with `:seal`.
    * for `v1` this must be a 4096-bit RSA public key.
    * for `v2` this must be a Ed25519 public key.
    * for `v3` this must be a P-384 public key.
    * for `v4` this must be a Ed25519 public key.
    * for `v5` this must be a ML-KEM-1024 public key.
    * for `v6` this must be a X-Wing public key.

  * `wrapper` - A `Pasexto.Wrapper` for use with `:local_wrap` and
    `:secret_wrap`.

  In addition to the above options `:local_pw` and `:secret_pw` also accept the
  following options for their key derivation functions:

  * `iterations` - defines how many iterations to perform, defaults to
    `100_000`. Versions `v1`, `v3` and `v5` only.

  * `memory_cost` - defines how much memory to use in bytes, defaults to
    `67_108_864`. Versions `v2`, `v4` and `v6` only.

  * `parallelism_degree` - defines the independent number of tasks, defaults to
    `1`. Versions `v2`, `v4` and `v6` only.

  * `time_cost` - defines the execution time as a number of iterations,
    defaults to `2`. Versions `v2`, `v4` and `v6` only.
  """
  @spec build(kind(), purpose(), Key.t(), keyword) :: {:ok, binary()} | {:error, term()}
  def build(kind, purpose, key, opts \\ [])

  def build(:k6, :lid, %Key{} = key, []) do
    with {:ok, local} = build(:k6, :local, key) do
      hash = :crypto_ext.hash(:blake2b, "k6.lid." <> local, length: 33)
      {:ok, "k6.lid." <> Base.url_encode64(hash, padding: false)}
    end
  end

  def build(:k6, :local, %Key{} = key, []) do
    with {:ok, material} <- Key.extract(key, :v6, :local) do
      {:ok, "k6.local." <> Base.url_encode64(material, padding: false)}
    end
  end

  def build(:k6, :local_pw, %Key{} = key, opts) do
    {password, opts} = Keyword.pop!(opts, :password)

    with {:ok, material} <- Key.extract(key, :v6, :local) do
      {:ok, PBKW.encrypt(password, :v6, "k6.local-pw.", material, opts)}
    end
  end

  def build(:k6, :local_wrap, %Key{} = key, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)
    header = "k6.local-wrap.#{prefix}."

    with {:ok, material} <- Key.extract(key, :v6, :local),
         {:ok, data} <- Wrapper.wrap(wrapper, :v6, header, material) do
      {:ok, header <> data}
    end
  end

  def build(:k6, :pid, %Key{} = key, []) do
    with {:ok, public} = build(:k6, :public, key) do
      hash = :crypto_ext.hash(:blake2b, "k6.pid." <> public, length: 33)
      {:ok, "k6.pid." <> Base.url_encode64(hash, padding: false)}
    end
  end

  def build(:k6, :public, %Key{} = key, []) do
    with {:ok, {pk, nil}} <- Key.extract(key, :v6, :public) do
      {:ok, "k6.public." <> Base.url_encode64(pk, padding: false)}
    end
  end

  def build(:k6, :seal, %Key{} = key, opts) do
    public_key = Keyword.fetch!(opts, :public_key)

    case public_key do
      pk when byte_size(pk) == 1216 -> :ok
      _ -> raise ArgumentError, "public_key must be a valid X-Wing public key"
    end

    with {:ok, material} <- Key.extract(key, :v6, :local) do
      {:ok, PKE.encrypt(public_key, :v6, "k6.seal.", material)}
    end
  end

  def build(:k6, :secret, %Key{} = key, []) do
    with {:ok, {_pk, sk}} <- Key.extract(key, :v6, :public) do
      {:ok, "k6.secret." <> Base.url_encode64(sk, padding: false)}
    end
  end

  def build(:k6, :secret_pw, %Key{} = key, opts) do
    {password, opts} = Keyword.pop!(opts, :password)

    with {:ok, {_pk, sk}} <- Key.extract(key, :v6, :public) do
      {:ok, PBKW.encrypt(password, :v6, "k6.secret-pw.", sk, opts)}
    end
  end

  def build(:k6, :secret_wrap, %Key{} = key, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)
    header = "k6.secret-wrap.#{prefix}."

    with {:ok, material} <- Key.extract(key, :v6, :public),
         {:ok, data} <- Wrapper.wrap(wrapper, :v6, header, material) do
      {:ok, header <> data}
    end
  end

  def build(:k6, :sid, %Key{} = key, []) do
    with {:ok, secret} = build(:k6, :secret, key) do
      hash = :crypto_ext.hash(:blake2b, "k6.sid." <> secret, length: 33)
      {:ok, "k6.sid." <> Base.url_encode64(hash, padding: false)}
    end
  end

  def build(:k5, :lid, %Key{} = key, []) do
    with {:ok, local} = build(:k5, :local, key) do
      <<hash::binary-size(33), _::binary>> = :crypto.hash(:sha384, "k5.lid." <> local)
      {:ok, "k5.lid." <> Base.url_encode64(hash, padding: false)}
    end
  end

  def build(:k5, :local, %Key{} = key, []) do
    with {:ok, material} <- Key.extract(key, :v5, :local) do
      {:ok, "k5.local." <> Base.url_encode64(material, padding: false)}
    end
  end

  def build(:k5, :local_pw, %Key{} = key, opts) do
    {password, opts} = Keyword.pop!(opts, :password)

    with {:ok, material} <- Key.extract(key, :v5, :local) do
      {:ok, PBKW.encrypt(password, :v5, "k5.local-pw.", material, opts)}
    end
  end

  def build(:k5, :local_wrap, %Key{} = key, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)
    header = "k5.local-wrap.#{prefix}."

    with {:ok, material} <- Key.extract(key, :v5, :local),
         {:ok, data} <- Wrapper.wrap(wrapper, :v5, header, material) do
      {:ok, header <> data}
    end
  end

  def build(:k5, :pid, %Key{} = key, []) do
    with {:ok, public} = build(:k5, :public, key) do
      <<hash::binary-size(33), _::binary>> = :crypto.hash(:sha384, "k5.pid." <> public)
      {:ok, "k5.pid." <> Base.url_encode64(hash, padding: false)}
    end
  end

  def build(:k5, :public, %Key{} = key, []) do
    with {:ok, {pk, nil}} <- Key.extract(key, :v5, :public) do
      {:ok, "k5.public." <> Base.url_encode64(pk, padding: false)}
    end
  end

  def build(:k5, :seal, %Key{} = key, opts) do
    public_key = Keyword.fetch!(opts, :public_key)

    case public_key do
      pk when byte_size(pk) == 1568 -> :ok
      _ -> raise ArgumentError, "public_key must be a valid ML-KEM-1024 public key"
    end

    with {:ok, material} <- Key.extract(key, :v5, :local) do
      {:ok, PKE.encrypt(public_key, :v5, "k5.seal.", material)}
    end
  end

  def build(:k5, :secret, %Key{} = key, []) do
    with {:ok, {_, sk}} <- Key.extract(key, :v5, :public) do
      case sk do
        nil ->
          {:error, :invalid_key}

        _ ->
          {:ok, "k5.secret." <> Base.url_encode64(sk, padding: false)}
      end
    end
  end

  def build(:k5, :secret_pw, %Key{} = key, opts) do
    {password, opts} = Keyword.pop!(opts, :password)

    with {:ok, {_, sk}} <- Key.extract(key, :v5, :public) do
      {:ok, PBKW.encrypt(password, :v5, "k5.secret-pw.", sk, opts)}
    end
  end

  def build(:k5, :secret_wrap, %Key{} = key, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)
    header = "k5.secret-wrap.#{prefix}."

    with {:ok, material} <- Key.extract(key, :v5, :public),
         {:ok, data} <- Wrapper.wrap(wrapper, :v5, header, material) do
      {:ok, header <> data}
    end
  end

  def build(:k5, :sid, %Key{} = key, []) do
    with {:ok, secret} = build(:k5, :secret, key) do
      <<hash::binary-size(33), _::binary>> = :crypto.hash(:sha384, "k5.sid." <> secret)
      {:ok, "k5.sid." <> Base.url_encode64(hash, padding: false)}
    end
  end

  def build(:k4, :lid, %Key{} = key, []) do
    with {:ok, local} = build(:k4, :local, key) do
      hash = :crypto_ext.hash(:blake2b, "k4.lid." <> local, length: 33)
      {:ok, "k4.lid." <> Base.url_encode64(hash, padding: false)}
    end
  end

  def build(:k4, :local, %Key{} = key, []) do
    with {:ok, material} <- Key.extract(key, :v4, :local) do
      {:ok, "k4.local." <> Base.url_encode64(material, padding: false)}
    end
  end

  def build(:k4, :local_pw, %Key{} = key, opts) do
    {password, opts} = Keyword.pop!(opts, :password)

    with {:ok, material} <- Key.extract(key, :v4, :local) do
      {:ok, PBKW.encrypt(password, :v4, "k4.local-pw.", material, opts)}
    end
  end

  def build(:k4, :local_wrap, %Key{} = key, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)
    header = "k4.local-wrap.#{prefix}."

    with {:ok, material} <- Key.extract(key, :v4, :local),
         {:ok, data} <- Wrapper.wrap(wrapper, :v4, header, material) do
      {:ok, header <> data}
    end
  end

  def build(:k4, :pid, %Key{} = key, []) do
    with {:ok, public} = build(:k4, :public, key) do
      hash = :crypto_ext.hash(:blake2b, "k4.pid." <> public, length: 33)
      {:ok, "k4.pid." <> Base.url_encode64(hash, padding: false)}
    end
  end

  def build(:k4, :public, %Key{} = key, []) do
    with {:ok, {pk, nil}} <- Key.extract(key, :v4, :public) do
      {:ok, "k4.public." <> Base.url_encode64(pk, padding: false)}
    end
  end

  def build(:k4, :seal, %Key{} = key, opts) do
    public_key = Keyword.fetch!(opts, :public_key)

    case public_key do
      pk when byte_size(pk) == 32 -> :ok
      _ -> raise ArgumentError, "public_key must be a valid Ed25519 public key"
    end

    with {:ok, material} <- Key.extract(key, :v4, :local) do
      {:ok, PKE.encrypt(public_key, :v4, "k4.seal.", material)}
    end
  end

  def build(:k4, :secret, %Key{} = key, []) do
    with {:ok, {pk, sk}} <- Key.extract(key, :v4, :public) do
      {:ok, "k4.secret." <> Base.url_encode64(sk <> pk, padding: false)}
    end
  end

  def build(:k4, :secret_pw, %Key{} = key, opts) do
    {password, opts} = Keyword.pop!(opts, :password)

    with {:ok, {pk, sk}} <- Key.extract(key, :v4, :public) do
      {:ok, PBKW.encrypt(password, :v4, "k4.secret-pw.", sk <> pk, opts)}
    end
  end

  def build(:k4, :secret_wrap, %Key{} = key, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)
    header = "k4.secret-wrap.#{prefix}."

    with {:ok, material} <- Key.extract(key, :v4, :public),
         {:ok, data} <- Wrapper.wrap(wrapper, :v4, header, material) do
      {:ok, header <> data}
    end
  end

  def build(:k4, :sid, %Key{} = key, []) do
    with {:ok, secret} = build(:k4, :secret, key) do
      hash = :crypto_ext.hash(:blake2b, "k4.sid." <> secret, length: 33)
      {:ok, "k4.sid." <> Base.url_encode64(hash, padding: false)}
    end
  end

  def build(:k3, :lid, %Key{} = key, []) do
    with {:ok, local} = build(:k3, :local, key) do
      <<hash::binary-size(33), _::binary>> = :crypto.hash(:sha384, "k3.lid." <> local)
      {:ok, "k3.lid." <> Base.url_encode64(hash, padding: false)}
    end
  end

  def build(:k3, :local, %Key{} = key, []) do
    with {:ok, material} <- Key.extract(key, :v3, :local) do
      {:ok, "k3.local." <> Base.url_encode64(material, padding: false)}
    end
  end

  def build(:k3, :local_pw, %Key{} = key, opts) do
    {password, opts} = Keyword.pop!(opts, :password)

    with {:ok, material} <- Key.extract(key, :v3, :local) do
      {:ok, PBKW.encrypt(password, :v3, "k3.local-pw.", material, opts)}
    end
  end

  def build(:k3, :local_wrap, %Key{} = key, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)
    header = "k3.local-wrap.#{prefix}."

    with {:ok, material} <- Key.extract(key, :v3, :local),
         {:ok, data} <- Wrapper.wrap(wrapper, :v3, header, material) do
      {:ok, header <> data}
    end
  end

  def build(:k3, :pid, %Key{} = key, []) do
    with {:ok, public} = build(:k3, :public, key) do
      <<hash::binary-size(33), _::binary>> = :crypto.hash(:sha384, "k3.pid." <> public)
      {:ok, "k3.pid." <> Base.url_encode64(hash, padding: false)}
    end
  end

  def build(:k3, :public, %Key{} = key, []) do
    with {:ok, {pk, nil}} <- Key.extract(key, :v3, :public) do
      {:ok, "k3.public." <> Base.url_encode64(pk, padding: false)}
    end
  end

  def build(:k3, :seal, %Key{} = key, opts) do
    public_key = Keyword.fetch!(opts, :public_key)

    case public_key do
      pk when byte_size(pk) == 49 -> :ok
      _ -> raise ArgumentError, "public_key must be a valid P-384 public key"
    end

    with {:ok, material} <- Key.extract(key, :v3, :local) do
      {:ok, PKE.encrypt(public_key, :v3, "k3.seal.", material)}
    end
  end

  def build(:k3, :secret, %Key{} = key, []) do
    with {:ok, {_, sk}} <- Key.extract(key, :v3, :public) do
      case sk do
        nil ->
          {:error, :invalid_key}

        _ ->
          {:ok, "k3.secret." <> Base.url_encode64(sk, padding: false)}
      end
    end
  end

  def build(:k3, :secret_pw, %Key{} = key, opts) do
    {password, opts} = Keyword.pop!(opts, :password)

    with {:ok, {_, sk}} <- Key.extract(key, :v3, :public) do
      {:ok, PBKW.encrypt(password, :v3, "k3.secret-pw.", sk, opts)}
    end
  end

  def build(:k3, :secret_wrap, %Key{} = key, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)
    header = "k3.secret-wrap.#{prefix}."

    with {:ok, material} <- Key.extract(key, :v3, :public),
         {:ok, data} <- Wrapper.wrap(wrapper, :v3, header, material) do
      {:ok, header <> data}
    end
  end

  def build(:k3, :sid, %Key{} = key, []) do
    with {:ok, secret} = build(:k3, :secret, key) do
      <<hash::binary-size(33), _::binary>> = :crypto.hash(:sha384, "k3.sid." <> secret)
      {:ok, "k3.sid." <> Base.url_encode64(hash, padding: false)}
    end
  end

  def build(:k2, :lid, %Key{} = key, []) do
    with {:ok, local} = build(:k2, :local, key) do
      hash = :crypto_ext.hash(:blake2b, "k2.lid." <> local, length: 33)
      {:ok, "k2.lid." <> Base.url_encode64(hash, padding: false)}
    end
  end

  def build(:k2, :local, %Key{} = key, []) do
    with {:ok, material} <- Key.extract(key, :v2, :local) do
      {:ok, "k2.local." <> Base.url_encode64(material, padding: false)}
    end
  end

  def build(:k2, :local_pw, %Key{} = key, opts) do
    {password, opts} = Keyword.pop!(opts, :password)

    with {:ok, material} <- Key.extract(key, :v2, :local) do
      {:ok, PBKW.encrypt(password, :v2, "k2.local-pw.", material, opts)}
    end
  end

  def build(:k2, :local_wrap, %Key{} = key, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)
    header = "k2.local-wrap.#{prefix}."

    with {:ok, material} <- Key.extract(key, :v2, :local),
         {:ok, data} <- Wrapper.wrap(wrapper, :v2, header, material) do
      {:ok, header <> data}
    end
  end

  def build(:k2, :pid, %Key{} = key, []) do
    with {:ok, public} = build(:k2, :public, key) do
      hash = :crypto_ext.hash(:blake2b, "k2.pid." <> public, length: 33)
      {:ok, "k2.pid." <> Base.url_encode64(hash, padding: false)}
    end
  end

  def build(:k2, :public, %Key{} = key, []) do
    with {:ok, {pk, nil}} <- Key.extract(key, :v2, :public) do
      {:ok, "k2.public." <> Base.url_encode64(pk, padding: false)}
    end
  end

  def build(:k2, :seal, %Key{} = key, opts) do
    public_key = Keyword.fetch!(opts, :public_key)

    case public_key do
      pk when byte_size(pk) == 32 -> :ok
      _ -> raise ArgumentError, "public_key must be a valid Ed25519 public key"
    end

    with {:ok, material} <- Key.extract(key, :v2, :local) do
      {:ok, PKE.encrypt(public_key, :v2, "k2.seal.", material)}
    end
  end

  def build(:k2, :secret, %Key{} = key, []) do
    with {:ok, {pk, sk}} <- Key.extract(key, :v2, :public) do
      case sk do
        nil ->
          {:error, :invalid_key}

        _ ->
          {:ok, "k2.secret." <> Base.url_encode64(sk <> pk, padding: false)}
      end
    end
  end

  def build(:k2, :secret_pw, %Key{} = key, opts) do
    {password, opts} = Keyword.pop!(opts, :password)

    with {:ok, {pk, sk}} <- Key.extract(key, :v2, :public) do
      {:ok, PBKW.encrypt(password, :v2, "k2.secret-pw.", sk <> pk, opts)}
    end
  end

  def build(:k2, :secret_wrap, %Key{} = key, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)
    header = "k2.secret-wrap.#{prefix}."

    with {:ok, material} <- Key.extract(key, :v2, :public),
         {:ok, data} <- Wrapper.wrap(wrapper, :v2, header, material) do
      {:ok, header <> data}
    end
  end

  def build(:k2, :sid, %Key{} = key, []) do
    with {:ok, secret} = build(:k2, :secret, key) do
      hash = :crypto_ext.hash(:blake2b, "k2.sid." <> secret, length: 33)
      {:ok, "k2.sid." <> Base.url_encode64(hash, padding: false)}
    end
  end

  def build(:k1, :lid, %Key{} = key, []) do
    with {:ok, local} = build(:k1, :local, key) do
      <<hash::binary-size(33), _::binary>> = :crypto.hash(:sha384, "k1.lid." <> local)
      {:ok, "k1.lid." <> Base.url_encode64(hash, padding: false)}
    end
  end

  def build(:k1, :local, %Key{} = key, []) do
    with {:ok, material} <- Key.extract(key, :v1, :local) do
      {:ok, "k1.local." <> Base.url_encode64(material, padding: false)}
    end
  end

  def build(:k1, :local_pw, %Key{} = key, opts) do
    {password, opts} = Keyword.pop!(opts, :password)

    with {:ok, material} <- Key.extract(key, :v1, :local) do
      {:ok, PBKW.encrypt(password, :v1, "k1.local-pw.", material, opts)}
    end
  end

  def build(:k1, :local_wrap, %Key{} = key, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)
    header = "k1.local-wrap.#{prefix}."

    with {:ok, material} <- Key.extract(key, :v1, :local),
         {:ok, data} <- Wrapper.wrap(wrapper, :v1, header, material) do
      {:ok, header <> data}
    end
  end

  def build(:k1, :pid, %Key{} = key, []) do
    with {:ok, public} = build(:k1, :public, key) do
      <<hash::binary-size(33), _::binary>> = :crypto.hash(:sha384, "k1.pid." <> public)
      {:ok, "k1.pid." <> Base.url_encode64(hash, padding: false)}
    end
  end

  def build(:k1, :public, %Key{} = key, []) do
    with {:ok, {pk, nil}} <- Key.extract(key, :v1, :public) do
      [m, pe] = pk
      m = :crypto.bytes_to_integer(m)
      pe = :crypto.bytes_to_integer(pe)
      entity = {:RSAPublicKey, pe, m}
      der = :public_key.der_encode(:RSAPublicKey, entity)
      {:ok, "k1.public." <> Base.url_encode64(der, padding: false)}
    end
  end

  def build(:k1, :seal, %Key{} = key, opts) do
    public_key = Keyword.fetch!(opts, :public_key)

    case public_key do
      [<<1, 0, 1>>, pe] when byte_size(pe) == 512 -> :ok
      _ -> raise ArgumentError, "public_key must be a valid 4096-bit RSA public key"
    end

    with {:ok, material} <- Key.extract(key, :v1, :local) do
      {:ok, PKE.encrypt(public_key, :v1, "k1.seal.", material)}
    end
  end

  def build(:k1, :secret, %Key{} = key, []) do
    with {:ok, {_, sk}} <- Key.extract(key, :v1, :public) do
      case sk do
        nil ->
          {:error, :invalid_key}

        _ ->
          [m, pe, se, p1, p2, e1, e2, c] = sk
          m = :crypto.bytes_to_integer(m)
          pe = :crypto.bytes_to_integer(pe)
          se = :crypto.bytes_to_integer(se)
          p1 = :crypto.bytes_to_integer(p1)
          p2 = :crypto.bytes_to_integer(p2)
          e1 = :crypto.bytes_to_integer(e1)
          e2 = :crypto.bytes_to_integer(e2)
          c = :crypto.bytes_to_integer(c)
          entity = {:RSAPrivateKey, :"two-prime", pe, m, se, p1, p2, e1, e2, c, :asn1_NOVALUE}
          der = :public_key.der_encode(:RSAPrivateKey, entity)
          {:ok, "k1.secret." <> Base.url_encode64(der, padding: false)}
      end
    end
  end

  def build(:k1, :secret_pw, %Key{} = key, opts) do
    {password, opts} = Keyword.pop!(opts, :password)

    with {:ok, {_, sk}} <- Key.extract(key, :v1, :public) do
      [m, pe, se, p1, p2, e1, e2, c] = sk
      m = :crypto.bytes_to_integer(m)
      pe = :crypto.bytes_to_integer(pe)
      se = :crypto.bytes_to_integer(se)
      p1 = :crypto.bytes_to_integer(p1)
      p2 = :crypto.bytes_to_integer(p2)
      e1 = :crypto.bytes_to_integer(e1)
      e2 = :crypto.bytes_to_integer(e2)
      c = :crypto.bytes_to_integer(c)
      entity = {:RSAPrivateKey, :"two-prime", pe, m, se, p1, p2, e1, e2, c, :asn1_NOVALUE}
      entry = :public_key.pem_entry_encode(:RSAPrivateKey, entity)
      pem = :public_key.pem_encode([entry])
      {:ok, PBKW.encrypt(password, :v1, "k1.secret-pw.", pem, opts)}
    end
  end

  def build(:k1, :secret_wrap, %Key{} = key, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)
    header = "k1.secret-wrap.#{prefix}."

    with {:ok, {_, sk}} <- Key.extract(key, :v1, :public) do
      case sk do
        nil ->
          {:error, :invalid_key}

        _ ->
          [m, pe, se, p1, p2, e1, e2, c] = sk
          m = :crypto.bytes_to_integer(m)
          pe = :crypto.bytes_to_integer(pe)
          se = :crypto.bytes_to_integer(se)
          p1 = :crypto.bytes_to_integer(p1)
          p2 = :crypto.bytes_to_integer(p2)
          e1 = :crypto.bytes_to_integer(e1)
          e2 = :crypto.bytes_to_integer(e2)
          c = :crypto.bytes_to_integer(c)
          entity = {:RSAPrivateKey, :"two-prime", pe, m, se, p1, p2, e1, e2, c, :asn1_NOVALUE}
          der = :public_key.der_encode(:RSAPrivateKey, entity)

          with {:ok, data} <- Wrapper.wrap(wrapper, :v1, header, der) do
            {:ok, header <> data}
          end
      end
    end
  end

  def build(:k1, :sid, %Key{} = key, []) do
    with {:ok, secret} = build(:k1, :secret, key) do
      <<hash::binary-size(33), _::binary>> = :crypto.hash(:sha384, "k1.sid." <> secret)
      {:ok, "k1.sid." <> Base.url_encode64(hash, padding: false)}
    end
  end

  @doc """
  Parses a PASERK for the given kind and purpose.

  Some purposes require additional information to successfully build, these can
  be provided as options.

  ## Options

  * `password` - A password for use with `:local_pw` and `:secret_pw`.

  * `private_key` - A private key for use with `:seal`.
    * for `v1` this must be a 4096-bit RSA private key.
    * for `v2` this must be a Ed25519 private key.
    * for `v3` this must be a P-384 private key.
    * for `v4` this must be a Ed25519 private key.
    * for `v5` this must be a ML-KEM-1024 private key.
    * for `v6` this must be a X-Wing private key.

  * `wrapper` - A `Pasexto.Wrapper` for use with `:local_wrap` and `:secret_wrap`.

  As `:lid`, `:pid` and `:sid` can only be serialised, trying to set this
  purpose will raise an argument error.
  """
  @spec parse(kind(), purpose(), binary(), keyword) :: {:ok, binary()} | {:error, term()}
  def parse(kind, purpose, paserk, opts \\ [])

  def parse(:k6, :lid, _paserk, []) do
    raise ArgumentError, "PASERK IDs are a one-way transformation"
  end

  def parse(:k6, :local, paserk, []) do
    with {:ok, payload} <- strip_header("k6", "local", paserk),
         {:ok, message} <- Utils.decode_message(payload) do
      case message do
        key when byte_size(key) == 32 ->
          {:ok, Key.new(:v6, :local, key)}

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def parse(:k6, :local_pw, paserk, opts) do
    password = Keyword.fetch!(opts, :password)

    with {:ok, payload} <- strip_header("k6", "local-pw", paserk),
         {:ok, message} <- Utils.decode_message(payload),
         {:ok, material} <- PBKW.decrypt(password, :v6, "k6.local-pw.", message) do
      {:ok, Key.new(:v6, :local, material)}
    end
  end

  def parse(:k6, :local_wrap, paserk, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)

    with {:ok, data} <- strip_header("k6", "local-wrap", paserk),
         {:ok, payload} <- strip_prefix(prefix, data),
         {:ok, material} <- Wrapper.unwrap(wrapper, :v6, "k6.local-wrap.#{prefix}.", payload) do
      {:ok, Key.new(:v6, :local, material)}
    end
  end

  def parse(:k6, :pid, _paserk, []) do
    raise ArgumentError, "PASERK IDs are a one-way transformation"
  end

  def parse(:k6, :public, paserk, []) do
    with {:ok, payload} <- strip_header("k6", "public", paserk),
         {:ok, message} <- Utils.decode_message(payload) do
      case message do
        public_key when byte_size(public_key) == 1312 ->
          {:ok, Key.new(:v6, :public, {public_key, nil})}

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def parse(:k6, :seal, paserk, opts) do
    private_key = Keyword.fetch!(opts, :private_key)

    case private_key do
      sk when byte_size(sk) == 32 -> :ok
      _ -> raise ArgumentError, "private_key must be a valid X-Wing private key"
    end

    with {:ok, payload} <- strip_header("k6", "seal", paserk),
         {:ok, message} <- Utils.decode_message(payload),
         {:ok, material} <- PKE.decrypt(private_key, :v6, "k6.seal.", message) do
      {:ok, Key.new(:v6, :local, material)}
    end
  end

  def parse(:k6, :secret, paserk, []) do
    with {:ok, payload} <- strip_header("k6", "secret", paserk),
         {:ok, message} <- Utils.decode_message(payload) do
      case message do
        <<sk::binary-size(32)>> ->
          {:ok, Key.new(:v6, :public, sk)}

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def parse(:k6, :secret_pw, paserk, opts) do
    password = Keyword.fetch!(opts, :password)

    with {:ok, payload} <- strip_header("k6", "secret-pw", paserk),
         {:ok, message} <- Utils.decode_message(payload),
         {:ok, material} <- PBKW.decrypt(password, :v6, "k6.secret-pw.", message) do
      {:ok, Key.new(:v6, :public, material)}
    end
  end

  def parse(:k6, :secret_wrap, paserk, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)

    with {:ok, data} <- strip_header("k6", "secret-wrap", paserk),
         {:ok, payload} <- strip_prefix(prefix, data),
         {:ok, material} <- Wrapper.unwrap(wrapper, :v6, "k6.secret-wrap.#{prefix}.", payload) do
      {:ok, Key.new(:v6, :public, material)}
    end
  end

  def parse(:k6, :sid, _paserk, []) do
    raise ArgumentError, "PASERK IDs are a one-way transformation"
  end

  def parse(:k5, :lid, _paserk, []) do
    raise ArgumentError, "PASERK IDs are a one-way transformation"
  end

  def parse(:k5, :local, paserk, []) do
    with {:ok, payload} <- strip_header("k5", "local", paserk),
         {:ok, message} <- Utils.decode_message(payload) do
      case message do
        key when byte_size(key) == 32 ->
          {:ok, Key.new(:v5, :local, key)}

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def parse(:k5, :local_pw, paserk, opts) do
    password = Keyword.fetch!(opts, :password)

    with {:ok, payload} <- strip_header("k5", "local-pw", paserk),
         {:ok, message} <- Utils.decode_message(payload),
         {:ok, material} <- PBKW.decrypt(password, :v5, "k5.local-pw.", message) do
      {:ok, Key.new(:v5, :local, material)}
    end
  end

  def parse(:k5, :local_wrap, paserk, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)

    with {:ok, data} <- strip_header("k5", "local-wrap", paserk),
         {:ok, payload} <- strip_prefix(prefix, data),
         {:ok, material} <- Wrapper.unwrap(wrapper, :v5, "k5.local-wrap.#{prefix}.", payload) do
      {:ok, Key.new(:v5, :local, material)}
    end
  end

  def parse(:k5, :pid, _paserk, []) do
    raise ArgumentError, "PASERK IDs are a one-way transformation"
  end

  def parse(:k5, :public, paserk, []) do
    with {:ok, payload} <- strip_header("k5", "public", paserk),
         {:ok, message} <- Utils.decode_message(payload) do
      case message do
        public_key when byte_size(public_key) == 2592 ->
          {:ok, Key.new(:v5, :public, {public_key, nil})}

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def parse(:k5, :seal, paserk, opts) do
    private_key = Keyword.fetch!(opts, :private_key)

    case private_key do
      sk when byte_size(sk) == 64 -> :ok
      _ -> raise ArgumentError, "private_key must be a valid ML-KEM-1024 private key"
    end

    with {:ok, payload} <- strip_header("k5", "seal", paserk),
         {:ok, message} <- Utils.decode_message(payload),
         {:ok, material} <- PKE.decrypt(private_key, :v5, "k5.seal.", message) do
      {:ok, Key.new(:v5, :local, material)}
    end
  end

  def parse(:k5, :secret, paserk, []) do
    with {:ok, payload} <- strip_header("k5", "secret", paserk),
         {:ok, message} <- Utils.decode_message(payload) do
      case message do
        sk when byte_size(sk) == 32 ->
          {:ok, Key.new(:v5, :public, sk)}

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def parse(:k5, :secret_pw, paserk, opts) do
    password = Keyword.fetch!(opts, :password)

    with {:ok, payload} <- strip_header("k5", "secret-pw", paserk),
         {:ok, message} <- Utils.decode_message(payload),
         {:ok, material} <- PBKW.decrypt(password, :v5, "k5.secret-pw.", message) do
      {:ok, Key.new(:v5, :public, material)}
    end
  end

  def parse(:k5, :secret_wrap, paserk, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)

    with {:ok, data} <- strip_header("k5", "secret-wrap", paserk),
         {:ok, payload} <- strip_prefix(prefix, data),
         {:ok, material} <- Wrapper.unwrap(wrapper, :v5, "k5.secret-wrap.#{prefix}.", payload) do
      {:ok, Key.new(:v5, :public, material)}
    end
  end

  def parse(:k5, :sid, _paserk, []) do
    raise ArgumentError, "PASERK IDs are a one-way transformation"
  end

  def parse(:k4, :lid, _paserk, []) do
    raise ArgumentError, "PASERK IDs are a one-way transformation"
  end

  def parse(:k4, :local, paserk, []) do
    with {:ok, payload} <- strip_header("k4", "local", paserk),
         {:ok, message} <- Utils.decode_message(payload) do
      case message do
        key when byte_size(key) == 32 ->
          {:ok, Key.new(:v4, :local, key)}

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def parse(:k4, :local_pw, paserk, opts) do
    password = Keyword.fetch!(opts, :password)

    with {:ok, payload} <- strip_header("k4", "local-pw", paserk),
         {:ok, message} <- Utils.decode_message(payload),
         {:ok, material} <- PBKW.decrypt(password, :v4, "k4.local-pw.", message) do
      {:ok, Key.new(:v4, :local, material)}
    end
  end

  def parse(:k4, :local_wrap, paserk, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)

    with {:ok, data} <- strip_header("k4", "local-wrap", paserk),
         {:ok, payload} <- strip_prefix(prefix, data),
         {:ok, material} <- Wrapper.unwrap(wrapper, :v4, "k4.local-wrap.#{prefix}.", payload) do
      {:ok, Key.new(:v4, :local, material)}
    end
  end

  def parse(:k4, :pid, _paserk, []) do
    raise ArgumentError, "PASERK IDs are a one-way transformation"
  end

  def parse(:k4, :public, paserk, []) do
    with {:ok, payload} <- strip_header("k4", "public", paserk),
         {:ok, message} <- Utils.decode_message(payload) do
      case message do
        public_key when byte_size(public_key) == 32 ->
          {:ok, Key.new(:v4, :public, {public_key, nil})}

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def parse(:k4, :seal, paserk, opts) do
    private_key = Keyword.fetch!(opts, :private_key)

    case private_key do
      sk when byte_size(sk) == 64 -> :ok
      _ -> raise ArgumentError, "private_key must be a valid Ed25519 private key"
    end

    with {:ok, payload} <- strip_header("k4", "seal", paserk),
         {:ok, message} <- Utils.decode_message(payload),
         {:ok, material} <- PKE.decrypt(private_key, :v4, "k4.seal.", message) do
      {:ok, Key.new(:v4, :local, material)}
    end
  end

  def parse(:k4, :secret, paserk, []) do
    with {:ok, payload} <- strip_header("k4", "secret", paserk),
         {:ok, message} <- Utils.decode_message(payload) do
      case message do
        <<sk::binary-size(32), pk::binary-size(32)>> ->
          {:ok, Key.new(:v4, :public, {pk, sk})}

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def parse(:k4, :secret_pw, paserk, opts) do
    password = Keyword.fetch!(opts, :password)

    with {:ok, payload} <- strip_header("k4", "secret-pw", paserk),
         {:ok, message} <- Utils.decode_message(payload),
         {:ok, material} <- PBKW.decrypt(password, :v4, "k4.secret-pw.", message) do
      {:ok, Key.new(:v4, :public, material)}
    end
  end

  def parse(:k4, :secret_wrap, paserk, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)

    with {:ok, data} <- strip_header("k4", "secret-wrap", paserk),
         {:ok, payload} <- strip_prefix(prefix, data),
         {:ok, material} <- Wrapper.unwrap(wrapper, :v4, "k4.secret-wrap.#{prefix}.", payload) do
      {:ok, Key.new(:v4, :public, material)}
    end
  end

  def parse(:k4, :sid, _paserk, []) do
    raise ArgumentError, "PASERK IDs are a one-way transformation"
  end

  def parse(:k3, :lid, _paserk, []) do
    raise ArgumentError, "PASERK IDs are a one-way transformation"
  end

  def parse(:k3, :local, paserk, []) do
    with {:ok, payload} <- strip_header("k3", "local", paserk),
         {:ok, message} <- Utils.decode_message(payload) do
      case message do
        key when byte_size(key) == 32 ->
          {:ok, Key.new(:v3, :local, key)}

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def parse(:k3, :local_pw, paserk, opts) do
    password = Keyword.fetch!(opts, :password)

    with {:ok, payload} <- strip_header("k3", "local-pw", paserk),
         {:ok, message} <- Utils.decode_message(payload),
         {:ok, material} <- PBKW.decrypt(password, :v3, "k3.local-pw.", message) do
      {:ok, Key.new(:v3, :local, material)}
    end
  end

  def parse(:k3, :local_wrap, paserk, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)

    with {:ok, data} <- strip_header("k3", "local-wrap", paserk),
         {:ok, payload} <- strip_prefix(prefix, data),
         {:ok, material} <- Wrapper.unwrap(wrapper, :v3, "k3.local-wrap.#{prefix}.", payload) do
      {:ok, Key.new(:v3, :local, material)}
    end
  end

  def parse(:k3, :pid, _paserk, []) do
    raise ArgumentError, "PASERK IDs are a one-way transformation"
  end

  def parse(:k3, :public, paserk, []) do
    with {:ok, payload} <- strip_header("k3", "public", paserk),
         {:ok, message} <- Utils.decode_message(payload) do
      case message do
        public_key when byte_size(public_key) == 49 ->
          {:ok, Key.new(:v3, :public, {public_key, nil})}

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def parse(:k3, :seal, paserk, opts) do
    private_key = Keyword.fetch!(opts, :private_key)

    case private_key do
      sk when byte_size(sk) == 48 -> :ok
      _ -> raise ArgumentError, "private_key must be a valid P-384 private key"
    end

    with {:ok, payload} <- strip_header("k3", "seal", paserk),
         {:ok, message} <- Utils.decode_message(payload),
         {:ok, material} <- PKE.decrypt(private_key, :v3, "k3.seal.", message) do
      {:ok, Key.new(:v3, :local, material)}
    end
  end

  def parse(:k3, :secret, paserk, []) do
    with {:ok, payload} <- strip_header("k3", "secret", paserk),
         {:ok, message} <- Utils.decode_message(payload) do
      case message do
        sk when byte_size(sk) == 48 ->
          {:ok, Key.new(:v3, :public, sk)}

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def parse(:k3, :secret_pw, paserk, opts) do
    password = Keyword.fetch!(opts, :password)

    with {:ok, payload} <- strip_header("k3", "secret-pw", paserk),
         {:ok, message} <- Utils.decode_message(payload),
         {:ok, material} <- PBKW.decrypt(password, :v3, "k3.secret-pw.", message) do
      {:ok, Key.new(:v3, :public, material)}
    end
  end

  def parse(:k3, :secret_wrap, paserk, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)

    with {:ok, data} <- strip_header("k3", "secret-wrap", paserk),
         {:ok, payload} <- strip_prefix(prefix, data),
         {:ok, material} <- Wrapper.unwrap(wrapper, :v3, "k3.secret-wrap.#{prefix}.", payload) do
      {:ok, Key.new(:v3, :public, material)}
    end
  end

  def parse(:k3, :sid, _paserk, []) do
    raise ArgumentError, "PASERK IDs are a one-way transformation"
  end

  def parse(:k2, :lid, _paserk, []) do
    raise ArgumentError, "PASERK IDs are a one-way transformation"
  end

  def parse(:k2, :local, paserk, []) do
    with {:ok, payload} <- strip_header("k2", "local", paserk),
         {:ok, message} <- Utils.decode_message(payload) do
      case message do
        key when byte_size(key) == 32 ->
          {:ok, Key.new(:v2, :local, key)}

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def parse(:k2, :local_pw, paserk, opts) do
    password = Keyword.fetch!(opts, :password)

    with {:ok, payload} <- strip_header("k2", "local-pw", paserk),
         {:ok, message} <- Utils.decode_message(payload),
         {:ok, material} <- PBKW.decrypt(password, :v2, "k2.local-pw.", message) do
      {:ok, Key.new(:v2, :local, material)}
    end
  end

  def parse(:k2, :local_wrap, paserk, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)

    with {:ok, data} <- strip_header("k2", "local-wrap", paserk),
         {:ok, payload} <- strip_prefix(prefix, data),
         {:ok, material} <- Wrapper.unwrap(wrapper, :v2, "k2.local-wrap.#{prefix}.", payload) do
      {:ok, Key.new(:v2, :local, material)}
    end
  end

  def parse(:k2, :pid, _paserk, []) do
    raise ArgumentError, "PASERK IDs are a one-way transformation"
  end

  def parse(:k2, :public, paserk, []) do
    with {:ok, payload} <- strip_header("k2", "public", paserk),
         {:ok, message} <- Utils.decode_message(payload) do
      case message do
        public_key when byte_size(public_key) == 32 ->
          {:ok, Key.new(:v2, :public, {public_key, nil})}

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def parse(:k2, :seal, paserk, opts) do
    private_key = Keyword.fetch!(opts, :private_key)

    case private_key do
      sk when byte_size(sk) == 64 -> :ok
      _ -> raise ArgumentError, "private_key must be a valid Ed25519 private key"
    end

    with {:ok, payload} <- strip_header("k2", "seal", paserk),
         {:ok, message} <- Utils.decode_message(payload),
         {:ok, material} <- PKE.decrypt(private_key, :v2, "k2.seal.", message) do
      {:ok, Key.new(:v2, :local, material)}
    end
  end

  def parse(:k2, :secret, paserk, []) do
    with {:ok, payload} <- strip_header("k2", "secret", paserk),
         {:ok, message} <- Utils.decode_message(payload) do
      case message do
        <<sk::binary-size(32), pk::binary-size(32)>> ->
          {:ok, Key.new(:v2, :public, {pk, sk})}

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def parse(:k2, :secret_pw, paserk, opts) do
    password = Keyword.fetch!(opts, :password)

    with {:ok, payload} <- strip_header("k2", "secret-pw", paserk),
         {:ok, message} <- Utils.decode_message(payload),
         {:ok, material} <- PBKW.decrypt(password, :v2, "k2.secret-pw.", message) do
      {:ok, Key.new(:v2, :public, material)}
    end
  end

  def parse(:k2, :secret_wrap, paserk, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)

    with {:ok, data} <- strip_header("k2", "secret-wrap", paserk),
         {:ok, payload} <- strip_prefix(prefix, data),
         {:ok, material} <- Wrapper.unwrap(wrapper, :v2, "k2.secret-wrap.#{prefix}.", payload) do
      {:ok, Key.new(:v2, :public, material)}
    end
  end

  def parse(:k2, :sid, _paserk, []) do
    raise ArgumentError, "PASERK IDs are a one-way transformation"
  end

  def parse(:k1, :lid, _paserk, []) do
    raise ArgumentError, "PASERK IDs are a one-way transformation"
  end

  def parse(:k1, :local, paserk, []) do
    with {:ok, payload} <- strip_header("k1", "local", paserk),
         {:ok, message} <- Utils.decode_message(payload) do
      case message do
        key when byte_size(key) == 32 ->
          {:ok, Key.new(:v1, :local, key)}

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def parse(:k1, :local_pw, paserk, opts) do
    password = Keyword.fetch!(opts, :password)

    with {:ok, payload} <- strip_header("k1", "local-pw", paserk),
         {:ok, message} <- Utils.decode_message(payload),
         {:ok, material} <- PBKW.decrypt(password, :v1, "k1.local-pw.", message) do
      {:ok, Key.new(:v1, :local, material)}
    end
  end

  def parse(:k1, :local_wrap, paserk, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)

    with {:ok, data} <- strip_header("k1", "local-wrap", paserk),
         {:ok, payload} <- strip_prefix(prefix, data),
         {:ok, material} <- Wrapper.unwrap(wrapper, :v1, "k1.local-wrap.#{prefix}.", payload) do
      {:ok, Key.new(:v1, :local, material)}
    end
  end

  def parse(:k1, :pid, _paserk, []) do
    raise ArgumentError, "PASERK IDs are a one-way transformation"
  end

  def parse(:k1, :public, paserk, []) do
    with {:ok, payload} <- strip_header("k1", "public", paserk),
         {:ok, message} <- Utils.decode_message(payload) do
      case :public_key.der_decode(:RSAPublicKey, message) do
        {:RSAPublicKey, pe, m} ->
          m = :binary.encode_unsigned(m)
          pe = :binary.encode_unsigned(pe)
          {:ok, Key.new(:v1, :public, {[m, pe], nil})}

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def parse(:k1, :seal, paserk, opts) do
    private_key = Keyword.fetch!(opts, :private_key)

    case private_key do
      [<<1, 0, 1>>, pe, se | _] when byte_size(pe) == 512 and byte_size(se) == 512 -> :ok
      _ -> raise ArgumentError, "private_key must be a valid 4096-bit RSA private key"
    end

    with {:ok, payload} <- strip_header("k1", "seal", paserk),
         {:ok, message} <- Utils.decode_message(payload),
         {:ok, material} <- PKE.decrypt(private_key, :v1, "k1.seal.", message) do
      {:ok, Key.new(:v1, :local, material)}
    end
  end

  def parse(:k1, :secret, paserk, []) do
    with {:ok, payload} <- strip_header("k1", "secret", paserk),
         {:ok, message} <- Utils.decode_message(payload) do
      case :public_key.der_decode(:RSAPrivateKey, message) do
        {:RSAPrivateKey, :"two-prime", pe, m, se, p1, p2, e1, e2, c, :asn1_NOVALUE} ->
          m = :binary.encode_unsigned(m)
          pe = :binary.encode_unsigned(pe)
          se = :binary.encode_unsigned(se)
          p1 = :binary.encode_unsigned(p1)
          p2 = :binary.encode_unsigned(p2)
          e1 = :binary.encode_unsigned(e1)
          e2 = :binary.encode_unsigned(e2)
          c = :binary.encode_unsigned(c)
          material = {[m, pe], [m, pe, se, p1, p2, e1, e2, c]}
          {:ok, Key.new(:v1, :public, material)}

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def parse(:k1, :secret_pw, paserk, opts) do
    password = Keyword.fetch!(opts, :password)

    with {:ok, payload} <- strip_header("k1", "secret-pw", paserk),
         {:ok, message} <- Utils.decode_message(payload),
         {:ok, pem} <- PBKW.decrypt(password, :v1, "k1.secret-pw.", message) do
      material = Key.material_from_pem(pem)
      {:ok, Key.new(:v1, :public, material)}
    end
  end

  def parse(:k1, :secret_wrap, paserk, opts) do
    wrapper = Keyword.fetch!(opts, :wrapper)
    prefix = Wrapper.prefix(wrapper)

    with {:ok, data} <- strip_header("k1", "secret-wrap", paserk),
         {:ok, payload} <- strip_prefix(prefix, data),
         {:ok, der} <- Wrapper.unwrap(wrapper, :v1, "k1.secret-wrap.#{prefix}.", payload) do
      case :public_key.der_decode(:RSAPrivateKey, der) do
        {:RSAPrivateKey, :"two-prime", pe, m, se, p1, p2, e1, e2, c, :asn1_NOVALUE} ->
          m = :binary.encode_unsigned(m)
          pe = :binary.encode_unsigned(pe)
          se = :binary.encode_unsigned(se)
          p1 = :binary.encode_unsigned(p1)
          p2 = :binary.encode_unsigned(p2)
          e1 = :binary.encode_unsigned(e1)
          e2 = :binary.encode_unsigned(e2)
          c = :binary.encode_unsigned(c)
          material = {[m, pe], [m, pe, se, p1, p2, e1, e2, c]}
          {:ok, Key.new(:v1, :public, material)}

        _ ->
          {:error, :invalid_key}
      end
    end
  end

  def parse(:k1, :sid, _paserk, []) do
    raise ArgumentError, "PASERK IDs are a one-way transformation"
  end

  ##  Helpers

  defp strip_header(version, purpose, paserk) do
    case paserk do
      <<^version::binary, ".", rest::binary>> ->
        case rest do
          <<^purpose::binary, ".", payload::binary>> ->
            {:ok, payload}

          _ ->
            {:error, :invalid_purpose}
        end

      _ ->
        {:error, :invalid_version}
    end
  end

  defp strip_prefix(prefix, wrapped) do
    case String.split(wrapped, ".", parts: 2) do
      [^prefix, data] -> {:ok, data}
      _ -> {:error, :invalid_prefix}
    end
  end
end
