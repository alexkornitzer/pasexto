defmodule Pasexto.Wrapper do
  @moduledoc """
  PASERK uses symmetric-key encryption to wrap PASETO keys.

  This is the most flexible mode in PASERK, as it offers a way to integrate
  PASERK with multiple key management solutions.
  """
  alias Pasexto.Key

  defstruct [:config, :module]

  @type t :: %__MODULE__{config: config(), module: module()}

  @typedoc """
  The configuration created by the wrapper module used to hold that state
  required to encrypt and decrypt.
  """
  @type config :: term()

  @doc """
  The prefix for the custom wrapping protocol.
  """
  @callback prefix() :: atom()

  @doc """
  Invoked when a wrapper is created to initialise its state.
  """
  @callback init(keyword()) :: config()

  @doc """
  Invoked to decrypt the wrapped data into its original key material.
  """
  @callback decrypt(config(), Key.version(), header :: binary(), wrapped :: binary()) ::
              {:ok, Key.material()} | {:error, term()}

  @doc """
  Invoked to encrypt the key material into an opaque binary blob through wrapping.
  """
  @callback encrypt(config(), Key.version(), header :: binary(), material :: Key.material()) ::
              {:ok, binary()} | {:error, term()}

  @doc """
  Creates a wrapper using the given module and options.

  The options are specific to the wrapper module chosen, and thus their
  documentation should be referred to for the specifics.
  """
  @spec new(module(), keyword()) :: t()
  def new(wrapper, opts) do
    %__MODULE__{config: wrapper.init(opts), module: wrapper}
  end

  @doc false
  def prefix(%__MODULE__{} = wrapper) do
    wrapper.module.prefix() |> Atom.to_string()
  end

  @doc false
  def wrap(%__MODULE__{} = wrapper, version, header, material) do
    wrapper.module.encrypt(wrapper.config, version, header, material)
  end

  @doc false
  def unwrap(%__MODULE__{} = wrapper, version, header, payload) do
    wrapper.module.decrypt(wrapper.config, version, header, payload)
  end
end
