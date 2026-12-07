defmodule Pasexto.Key do
  @moduledoc """
  Keys are used to build and parse tokens, which are always scoped to a
  specific PASETO version and purpose.

  A Key can be created like so:

  ```elixir
  iex> key = Pasexto.Key.new(:v4, :local)
  ```

  If the key material has been created elsewhere it can be provided to
  `Pasexto.Key.new/3`:

  ```elixir
  iex> material = <<201, 3, 44, 87, 98, 136, 53, 5, 211, 173, 138, 220, 3, 167, 157,
    215, 185, 137, 185, 48, 48, 162, 235, 83, 44, 168, 166, 118, 59, 241, 154,
    117>>
  iex> key = Pasexto.Key.new(:v4, :local, material)
  ```
  """

  alias Pasexto.Utils

  @type t :: %__MODULE__{
          material: material(),
          purpose: purpose(),
          version: version()
        }

  @typedoc "The key material."
  @type material :: term()

  @typedoc "The protocol purpose for the key."
  @type purpose :: :local | :public

  @typedoc "The protocol version for the key."
  @type version :: :v1 | :v2 | :v3 | :v4 | :v5 | :v6

  defstruct [:material, :purpose, :version]

  @doc """
  Returns a key for use with the given protocol version and purpose.

  If the key material is not provided then new material will be made for the
  selected protocol.

  Raises an argument error if invalid key material is provided for a given
  protocol.
  """
  @spec new(version(), purpose(), material() | nil) :: t()
  def new(version, purpose, material \\ nil)

  def new(:v6, :local, nil) do
    new(:v6, :local, :crypto.strong_rand_bytes(32))
  end

  def new(:v6, :local, material) when byte_size(material) == 32 do
    %__MODULE__{material: material, purpose: :local, version: :v6}
  end

  def new(:v6, :local, _), do: raise_invalid_material(:v6, :local)

  def new(:v6, :public, nil) do
    new(:v6, :public, :crypto.strong_rand_bytes(32))
  end

  def new(:v6, :public, {pk, nil} = material) when byte_size(pk) == 1312 do
    %__MODULE__{material: material, purpose: :public, version: :v6}
  end

  def new(:v6, :public, {pk, seed} = material)
      when byte_size(pk) == 1312 and byte_size(seed) == 32 do
    %__MODULE__{material: material, purpose: :public, version: :v6}
  end

  def new(:v6, :public, <<pk::binary-size(1312)>>) do
    %__MODULE__{material: {pk, nil}, purpose: :public, version: :v6}
  end

  def new(:v6, :public, seed) when byte_size(seed) == 32 do
    # NOTE: Only supported in OTP 30 or above so just using Zig for now
    # {pk, _sk} = :crypto.generate_key(:mldsa44, [], {:seed, seed})
    {pk, _sk} = :crypto_ext.generate_key(:mldsa44, [], {:seed, seed})
    %__MODULE__{material: {pk, seed}, purpose: :public, version: :v6}
  end

  def new(:v6, :public, _), do: raise_invalid_material(:v6, :public)

  def new(:v6, purpose, _), do: raise_invalid_purpose(purpose)

  def new(:v5, :local, nil) do
    new(:v5, :local, :crypto.strong_rand_bytes(32))
  end

  def new(:v5, :local, material) when byte_size(material) == 32 do
    %__MODULE__{material: material, purpose: :local, version: :v5}
  end

  def new(:v5, :local, _), do: raise_invalid_material(:v5, :local)

  def new(:v5, :public, nil) do
    new(:v5, :public, :crypto.strong_rand_bytes(32))
  end

  def new(:v5, :public, {pk, nil} = material) when byte_size(pk) == 2592 do
    %__MODULE__{material: material, purpose: :public, version: :v5}
  end

  def new(:v5, :public, {pk, seed} = material)
      when byte_size(pk) == 2592 and byte_size(seed) == 32 do
    %__MODULE__{material: material, purpose: :public, version: :v5}
  end

  def new(:v5, :public, pk) when byte_size(pk) == 2592 do
    %__MODULE__{material: {pk, nil}, purpose: :public, version: :v5}
  end

  def new(:v5, :public, seed) when byte_size(seed) == 32 do
    # NOTE: Only supported in OTP 30 or above so just using Zig for now
    # {pk, _sk} = :crypto.generate_key(:mldsa87, [], {:seed, seed})
    {pk, _sk} = :crypto_ext.generate_key(:mldsa87, [], {:seed, seed})
    %__MODULE__{material: {pk, seed}, purpose: :public, version: :v5}
  end

  def new(:v5, :public, _), do: raise_invalid_material(:v5, :public)

  def new(:v5, purpose, _), do: raise_invalid_purpose(purpose)

  def new(:v4, :local, nil) do
    new(:v4, :local, :crypto.strong_rand_bytes(32))
  end

  def new(:v4, :local, material) when byte_size(material) == 32 do
    %__MODULE__{material: material, purpose: :local, version: :v4}
  end

  def new(:v4, :local, _), do: raise_invalid_material(:v4, :local)

  def new(:v4, :public, nil) do
    new(:v4, :public, :crypto.generate_key(:eddsa, :ed25519))
  end

  def new(:v4, :public, {pk, nil} = material) when byte_size(pk) == 32 do
    %__MODULE__{material: material, purpose: :public, version: :v4}
  end

  def new(:v4, :public, {pk, sk} = material) when byte_size(pk) == 32 and byte_size(sk) == 32 do
    %__MODULE__{material: material, purpose: :public, version: :v4}
  end

  def new(:v4, :public, <<sk::binary-size(32), pk::binary-size(32)>>) do
    %__MODULE__{material: {pk, sk}, purpose: :public, version: :v4}
  end

  def new(:v4, :public, <<pk::binary-size(32)>>) do
    %__MODULE__{material: {pk, nil}, purpose: :public, version: :v4}
  end

  def new(:v4, :public, _), do: raise_invalid_material(:v4, :public)

  def new(:v4, purpose, _), do: raise_invalid_purpose(purpose)

  def new(:v3, :local, nil) do
    new(:v3, :local, :crypto.strong_rand_bytes(32))
  end

  def new(:v3, :local, material) when byte_size(material) == 32 do
    %__MODULE__{material: material, purpose: :local, version: :v3}
  end

  def new(:v3, :local, _), do: raise_invalid_material(:v3, :local)

  def new(:v3, :public, nil) do
    new(:v3, :public, :crypto.generate_key(:ecdsa, :secp384r1))
  end

  def new(:v3, :public, {pk, nil} = material) when byte_size(pk) == 49 do
    %__MODULE__{material: material, purpose: :public, version: :v3}
  end

  def new(:v3, :public, {pk, sk} = material) when byte_size(pk) == 49 and byte_size(sk) == 48 do
    %__MODULE__{material: material, purpose: :public, version: :v3}
  end

  def new(:v3, :public, pk) when byte_size(pk) == 49 do
    %__MODULE__{material: {pk, nil}, purpose: :public, version: :v3}
  end

  def new(:v3, :public, sk) when byte_size(sk) == 48 do
    {pk, ^sk} = :crypto.generate_key(:ecdh, :secp384r1, sk)
    cpk = Utils.compress_public_key(pk)
    %__MODULE__{material: {cpk, sk}, purpose: :public, version: :v3}
  end

  def new(:v3, :public, _), do: raise_invalid_material(:v3, :public)

  def new(:v3, purpose, _), do: raise_invalid_purpose(purpose)

  def new(:v2, :local, nil) do
    new(:v2, :local, :crypto.strong_rand_bytes(32))
  end

  def new(:v2, :local, material) when byte_size(material) == 32 do
    %__MODULE__{material: material, purpose: :local, version: :v2}
  end

  def new(:v2, :local, _), do: raise_invalid_material(:v2, :local)

  def new(:v2, :public, nil) do
    new(:v2, :public, :crypto.generate_key(:eddsa, :ed25519))
  end

  def new(:v2, :public, {pk, nil} = material) when byte_size(pk) == 32 do
    %__MODULE__{material: material, purpose: :public, version: :v2}
  end

  def new(:v2, :public, {pk, sk} = material) when byte_size(pk) == 32 and byte_size(sk) == 32 do
    %__MODULE__{material: material, purpose: :public, version: :v2}
  end

  def new(:v2, :public, <<sk::binary-size(32), pk::binary-size(32)>>) do
    %__MODULE__{material: {pk, sk}, purpose: :public, version: :v2}
  end

  def new(:v2, :public, <<pk::binary-size(32)>>) do
    %__MODULE__{material: {pk, nil}, purpose: :public, version: :v2}
  end

  def new(:v2, :public, _), do: raise_invalid_material(:v2, :public)

  def new(:v2, purpose, _), do: raise_invalid_purpose(purpose)

  def new(:v1, :local, nil) do
    new(:v1, :local, :crypto.strong_rand_bytes(32))
  end

  def new(:v1, :local, material) when byte_size(material) == 32 do
    %__MODULE__{material: material, purpose: :local, version: :v1}
  end

  def new(:v1, :local, _), do: raise_invalid_material(:v1, :local)

  def new(:v1, :public, nil) do
    new(:v1, :public, :crypto.generate_key(:rsa, {2048, 65537}))
  end

  def new(:v1, :public, {[<<1, 0, 1>>, pe], nil} = material) when byte_size(pe) == 256 do
    %__MODULE__{material: material, purpose: :public, version: :v1}
  end

  def new(:v1, :public, {[<<1, 0, 1>>, pe], [<<1, 0, 1>>, pe, se]} = material)
      when byte_size(pe) == 256 and byte_size(se) == 256 do
    %__MODULE__{material: material, purpose: :public, version: :v1}
  end

  def new(
        :v1,
        :public,
        {[<<1, 0, 1>>, pe], [<<1, 0, 1>>, pe, se, _p1, _p2, _e1, _e2, _c]} = material
      )
      when byte_size(pe) == 256 and byte_size(se) == 256 do
    %__MODULE__{material: material, purpose: :public, version: :v1}
  end

  def new(:v1, :public, _), do: raise_invalid_material(:v1, :public)

  def new(:v1, purpose, _), do: raise_invalid_purpose(purpose)

  def new(version, _, _), do: raise_invalid_version(version)

  @doc """
  Extracts the key material for a given protocol version and purpose.

  Returns an error if the version or purpose do not match that of the key.
  """
  @spec extract(t(), version(), purpose()) ::
          {:ok, material()} | {:error, :invalid_purpose | :invalid_version}
  def extract(%__MODULE__{material: d, purpose: p, version: v}, version, purpose) do
    case version do
      ^v ->
        case purpose do
          ^p -> {:ok, d}
          _ -> {:error, :invalid_purpose}
        end

      _ ->
        {:error, :invalid_version}
    end
  end

  @doc """
  Returns key matrial from the provided PEM.

  ## Options

  * `password` - The password for use with encrypted PEMs.

  Raises an argument error if the PEM does not contain material that is valid
  for PASETO protocols.
  """
  @spec material_from_pem(binary(), keyword()) :: material()
  def material_from_pem(pem, opts \\ []) when is_binary(pem) do
    password = Keyword.get(opts, :password)

    curve = {:namedCurve, {1, 3, 132, 0, 34}}

    try do
      case :public_key.pem_decode(pem) do
        [{_, _, :not_encrypted} = entry] -> :public_key.pem_entry_decode(entry)
        [entry] -> :public_key.pem_entry_decode(entry, password)
        _ -> raise ArgumentError, "unsupported PEM"
      end
      |> case do
        {{:ECPoint, point}, ^curve} ->
          cpk = Utils.compress_public_key(point)
          {cpk, nil}

        {:ECPrivateKey, :ecPrivkeyVer1, sk, ^curve, point, :asn1_NOVALUE} ->
          cpk = Utils.compress_public_key(point)
          {cpk, sk}

        {:"ML-DSAPrivateKey", :mldsa44, seed, sk} when byte_size(seed) == 32 ->
          # NOTE: Only supported in OTP 30 or above so just using Zig for now
          # {pk, ^sk} = :crypto.generate_key(:mldsa44, [], {:seed, seed})
          {pk, ^sk} = :crypto_ext.generate_key(:mldsa44, [], {:seed, seed})
          {pk, seed}

        {:"ML-DSAPrivateKey", :mldsa87, seed, sk} when byte_size(seed) == 32 ->
          # NOTE: Only supported in OTP 30 or above so just using Zig for now
          # {pk, ^sk} = :crypto.generate_key(:mldsa87, [], {:seed, seed})
          {pk, ^sk} = :crypto_ext.generate_key(:mldsa87, [], {:seed, seed})
          {pk, seed}

        {:"ML-DSAPublicKey", :mldsa44, pk} ->
          {pk, nil}

        {:"ML-DSAPublicKey", :mldsa87, pk} ->
          {pk, nil}

        {:RSAPrivateKey, :"two-prime", pe, 65537, se, p1, p2, e1, e2, c, :asn1_NOVALUE} ->
          case {:binary.encode_unsigned(pe), :binary.encode_unsigned(se)} do
            {pe, se} when byte_size(pe) == 256 and byte_size(se) == 256 ->
              p1 = :binary.encode_unsigned(p1)
              p2 = :binary.encode_unsigned(p2)
              e1 = :binary.encode_unsigned(e1)
              e2 = :binary.encode_unsigned(e2)
              c = :binary.encode_unsigned(c)
              {[<<1, 0, 1>>, pe], [<<1, 0, 1>>, pe, se, p1, p2, e1, e2, c]}

            _ ->
              raise ArgumentError, "unsupported PEM"
          end

        {:RSAPublicKey, pe, 65537} ->
          case :binary.encode_unsigned(pe) do
            pe when byte_size(pe) == 256 -> {[<<1, 0, 1>>, pe], nil}
            _ -> raise ArgumentError, "unsupported PEM"
          end

        _ ->
          raise ArgumentError, "unsupported PEM"
      end
    rescue
      _ ->
        raise ArgumentError, "unsupported PEM"
    end
  end

  ## Helpers

  defp raise_invalid_material(version, purpose) do
    raise ArgumentError, "invalid key material for version #{version} with purpose #{purpose}"
  end

  defp raise_invalid_purpose(purpose) do
    raise ArgumentError, "purpose must be :local or :public, got: #{inspect(purpose)}"
  end

  defp raise_invalid_version(version) do
    raise ArgumentError, "version must be :v1, :v2, :v3 or :v4, got: #{inspect(version)}"
  end
end
