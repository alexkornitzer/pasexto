defmodule Pasexto.Rules do
  @moduledoc """
  Default rules that can be used during the building and/or parsing of PASETO
  tokens.

  A rule is just a function that accepts a claim as its first argument and
  returns `:ok` or an error reason tuple. For example, build applies the
  following rules by default:

  ```elixir
  iex> key = Pasexto.Key.new(:v4, :local)
  iex> claims = %{"hello": "world"}
  iex> footer = <<>>
  iex> {:ok, paseto, claims} = Pasexto.build(:v4, :local, key, claims, footer)
  iex> {:ok, ^claims, ^footer} = Pasexto.parse(:v4, :local, key, paseto, rules: [
  ...>   &Pasexto.Rules.validate_required(&1),
  ...>   &Pasexto.Rules.validate_exp(&1),
  ...>   &Pasexto.Rules.validate_iat(&1),
  ...>   &Pasexto.Rules.validate_nbf(&1)
  ...> ])
  ```
  """

  @type claims :: map()

  @doc """
  Validates that the expiry claim has not expired.

  The jitter can be set in seconds for how much grace to give to the time
  check, it defaults to `60`.

  > #### Note {: .warning}
  > This function does not enforce requirement, for that `validate_required/2`
  should be used.
  """
  @spec validate_exp(claims(), pos_integer()) ::
          :ok | {:error, {:invalid_claim, :exp, DateTime.t()}}
  def validate_exp(claims, jitter \\ 60) do
    case Map.get(claims, "exp") do
      nil ->
        :ok

      exp ->
        case DateTime.from_iso8601(exp) do
          {:ok, dt, offset} ->
            now = DateTime.utc_now(:second)

            case DateTime.shift(dt, second: offset)
                 |> DateTime.shift(second: jitter)
                 |> DateTime.after?(now) do
              true -> :ok
              false -> {:error, {:invalid_claim, :exp, dt}}
            end
        end
    end
  end

  @doc """
  Validates that the issued at claim has happened in the past.

  The jitter can be set in seconds for how much grace to give to the time
  check, it defaults to `60`.

  > #### Note {: .warning}
  > This function does not enforce requirement, for that `validate_required/2`
  should be used.
  """
  @spec validate_iat(claims(), pos_integer()) ::
          :ok | {:error, {:invalid_claim, :iat, DateTime.t()}}
  def validate_iat(claims, jitter \\ 60) do
    case Map.get(claims, "iat") do
      nil ->
        :ok

      iat ->
        case DateTime.from_iso8601(iat) do
          {:ok, dt, offset} ->
            now = DateTime.utc_now(:second) |> DateTime.shift(second: jitter)

            case DateTime.shift(dt, second: offset) |> DateTime.after?(now) do
              false -> :ok
              true -> {:error, {:invalid_claim, :iat, dt}}
            end
        end
    end
  end

  @doc """
  Validates that the not before claim has happened in the past.

  The jitter can be set in seconds for how much grace to give to the time
  check, it defaults to `60`.

  > #### Note {: .warning}
  > This function does not enforce requirement, for that `validate_required/2`
  should be used.
  """
  @spec validate_nbf(claims(), pos_integer()) ::
          :ok | {:error, {:invalid_claim, :nbf, DateTime.t()}}
  def validate_nbf(claims, jitter \\ 60) do
    case Map.get(claims, "nbf") do
      nil ->
        :ok

      nbf ->
        case DateTime.from_iso8601(nbf) do
          {:ok, dt, offset} ->
            now = DateTime.utc_now(:second) |> DateTime.shift(second: jitter)

            case DateTime.shift(dt, second: offset) |> DateTime.after?(now) do
              false -> :ok
              true -> {:error, {:invalid_claim, :nbf, dt}}
            end
        end
    end
  end

  @doc """
  Validates the the required claims are present.

  By default the following claims are required: `:exp`, `:jti`, `:iat` and
  `:nbf`.
  """
  @spec validate_required(claims(), list()) :: :ok | {:error, {:missing_claims, list()}}
  def validate_required(claims, required \\ [:exp, :jti, :iat, :nbf]) when is_list(required) do
    Enum.reject(required, fn claim ->
      Map.get(claims, Atom.to_string(claim))
    end)
    |> case do
      [] -> :ok
      missing -> {:error, {:missing_claims, missing}}
    end
  end

  @doc false
  def validate_footer_claims(claims) do
    Enum.flat_map(claims, fn {k, v} ->
      case k do
        "kid" -> ensure_binary(v, k)
        "wpk" -> ensure_binary(v, k)
        _ -> []
      end
    end)
    |> case do
      [] -> :ok
      invalid -> {:error, {:invalid_footer_claims, invalid}}
    end
  end

  @doc false
  def validate_kid(claims) do
    case Map.get(claims, "kid") do
      nil ->
        :ok

      <<_::binary-size(2), ".local-pw.", _::binary>> = v ->
        {:error, {:invalid_footer_claim, :kid, v}}

      <<_::binary-size(2), ".local-wrap.", _::binary>> = v ->
        {:error, {:invalid_footer_claim, :kid, v}}

      <<_::binary-size(2), ".local.", _::binary>> = v ->
        {:error, {:invalid_footer_claim, :kid, v}}

      <<_::binary-size(2), ".public.", _::binary>> = v ->
        {:error, {:invalid_footer_claim, :kid, v}}

      <<_::binary-size(2), ".seal.", _::binary>> = v ->
        {:error, {:invalid_footer_claim, :kid, v}}

      <<_::binary-size(2), ".secret-pw.", _::binary>> = v ->
        {:error, {:invalid_footer_claim, :kid, v}}

      <<_::binary-size(2), ".secret-wrap.", _::binary>> = v ->
        {:error, {:invalid_footer_claim, :kid, v}}

      <<_::binary-size(2), ".secret.", _::binary>> = v ->
        {:error, {:invalid_footer_claim, :kid, v}}

      _ ->
        :ok
    end
  end

  @doc false
  def validate_reserved_claims(claims) do
    Enum.flat_map(claims, fn {k, v} ->
      case k do
        "aud" -> ensure_binary(v, k)
        "iss" -> ensure_binary(v, k)
        "jti" -> ensure_binary(v, k)
        "sub" -> ensure_binary(v, k)
        "exp" -> ensure_rfc3339(v, k)
        "iat" -> ensure_rfc3339(v, k)
        "nbf" -> ensure_rfc3339(v, k)
        _ -> []
      end
    end)
    |> case do
      [] -> :ok
      invalid -> {:error, {:invalid_claims, invalid}}
    end
  end

  @doc false
  def validate_wpk(claims) do
    case Map.get(claims, "wpk") do
      nil -> :ok
      <<_::binary-size(2), ".local-wrap.", _::binary>> -> :ok
      <<_::binary-size(2), ".seal.", _::binary>> -> :ok
      <<_::binary-size(2), ".secret-wrap.", _::binary>> -> :ok
      v -> {:error, {:invalid_footer_claim, :wpk, v}}
    end
  end

  ##  Helpers

  defp ensure_binary(v, _) when is_binary(v), do: []
  defp ensure_binary(_, k), do: [k]

  defp ensure_rfc3339(v, k) do
    case Regex.match?(
           ~r/^((?:(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2}(?:\.\d+)?))(Z|[\+-]\d{2}:\d{2})?)$/,
           v
         ) do
      true -> []
      false -> [k]
    end
  end
end
