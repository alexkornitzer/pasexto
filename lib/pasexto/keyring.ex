defmodule Pasexto.Keyring do
  @moduledoc """
  A keyring can be used to store a collection of keys for use in the building
  and parsing of tokens.

  Just like a `Pasexto.Key`, a keyring is also scoped to a protocol's
  version and purpose. Keys added to the keyring must have an identifier
  assigned to them, it is recommended to use `Pasexto.Paserk` to achieve
  this.

  A key can be added to the keyring like so:

  ```elixir
  iex> key = Key.new(:v4, :local)
  iex> keyring = Keyring.new(:v4, :local) |> Keyring.put("key1", key)
  ```
  """

  alias Pasexto.Key

  @type t :: %__MODULE__{
          purpose: Key.purpose(),
          version: Key.version()
        }

  defstruct [:keys, :purpose, :version]

  @doc """
  Creates an empty keyring for use with the given protocol version and purpose.
  """
  @spec new(Key.version(), Key.purpose()) :: t()
  def new(version, purpose)
      when version in [:v1, :v2, :v3, :v4, :v5, :v6] and purpose in [:local, :public] do
    %__MODULE__{keys: %{}, purpose: purpose, version: version}
  end

  @doc """
  Get the key for a given key identifier.
  """
  @spec get(t(), binary()) :: Key.t() | nil
  def get(%__MODULE__{keys: keys}, id) when is_binary(id) do
    Map.get(keys, id)
  end

  @doc """
  Put a key in the keyring for the given key identifier.

  If the key does not have the protocol version and purpose then the key is
  not added.
  """
  @spec put(t(), binary(), Key.t()) :: t()
  def put(%__MODULE__{} = keyring, id, %Key{} = key) when is_binary(id) do
    p = keyring.purpose
    v = keyring.version

    case key do
      %Key{version: ^v, purpose: ^p} ->
        %{keyring | keys: Map.put(keyring.keys, id, key)}

      _ ->
        keyring
    end
  end
end
