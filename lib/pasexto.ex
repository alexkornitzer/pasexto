defmodule Pasexto do
  @moduledoc """
  A compliant and complete implementation of [PASETO](https://github.com/paseto-standard/paseto-rfc) and [PASERK](https://github.com/paseto-standard/paserk).

  PASETO is everything you love about JOSE (JWT, JWE, JWS) without any of the
  [many design deficits that plague the JOSE standards](https://paragonie.com/blog/2017/03/jwt-json-web-tokens-is-bad-standard-that-everyone-should-avoid).

  PASETO (Platform-Agnostic SEcurity TOkens) is a specification and reference implementation
  for secure stateless tokens.

  Paseto is pronounced paw-set-oh (pɔːsɛtəʊ).


  ## Key Differences between Paseto and JWT

  Unlike JSON Web Tokens (JWT), which gives developers more than enough rope with which to
  hang themselves, PASETO only allows secure operations. JWT gives you "algorithm agility",
  PASETO gives you "versioned protocols". It's incredibly unlikely that you'll be able to
  use Paseto in [an insecure way](https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries).

  > **Caution:** Neither JWT nor PASETO were designed for
  > [stateless session management](http://cryto.net/~joepie91/blog/2016/06/13/stop-using-jwt-for-sessions/).
  > Paseto is suitable for tamper-proof cookies, but cannot prevent replay attacks
  > by itself.


  ## PASETO

  PASETO expects a version and a purpose in order to build and parse tokens.
  The *version* is a string that represents the current version of the
  protocol. The *purpose* is a short string describing the purpose of the
  token, where the accepted values are:

   *  *local*: shared-key authenticated encryption

   *  *public*: public-key digital signatures; *not encrypted*

  Tokens can be built and parsed like so:

  ```elixir
  iex> key = Pasexto.Key.new(:v4, :local)
  iex> claims = %{"hello" => "world"}
  iex> footer = <<>>
  iex> {:ok, paseto, claims} = Pasexto.build(:v4, :local, key, claims, footer)
  iex> {:ok, ^claims, ^footer} = Pasexto.parse(:v4, :local, key, paseto)

  iex> key = Pasexto.Key.new(:v4, :public)
  iex> claims = %{"hello" => "world"}
  iex> footer = <<>>
  iex> {:ok, paseto, claims} = Pasexto.build(:v4, :public, key, claims, footer)
  iex> {:ok, ^claims, ^footer} = Pasexto.parse(:v4, :public, key, paseto)
  ```

  ## Keyring

  This library also supports keyrings making it easier to manage a group of
  keys. It can be used like so:

  ```elixir
  iex> key = Pasexto.Key.new(:v4, :local)
  iex> keyring = Pasexto.Keyring.new(:v4, :local) |> Pasexto.Keyring.put("key1", key)
  iex> claims = %{"hello" => "world"}
  iex> footer = %{"kid" => "key1"}
  iex> {:ok, paseto, claims} = Pasexto.build(:v4, :local, keyring, claims, footer)
  iex> {:ok, ^claims, ^footer} = Pasexto.parse(:v4, :local, keyring, paseto)
  ```

  ## PASERK

  PASERK is an extension to PASETO that provides key-wrapping and
  serialization. It can be used like so:

  ```elixir
  iex> key = Pasexto.Key.new(:v4, :local)
  iex> {:ok, kid} = Pasexto.Paserk.build(:k4, :lid, key)
  iex> keyring = Pasexto.Keyring.new(:v4, :local) |> Pasexto.Keyring.put(kid, key)
  iex> claims = %{"hello" => "world"}
  iex> footer = %{"kid" => kid}
  iex> {:ok, paseto, claims} = Pasexto.build(:v4, :local, keyring, claims, footer)
  iex> {:ok, ^claims, ^footer} = Pasexto.parse(:v4, :local, keyring, paseto)
  ```
  """

  alias Pasexto.Key
  alias Pasexto.Keyring
  alias Pasexto.Protocol.V1
  alias Pasexto.Protocol.V2
  alias Pasexto.Protocol.V3
  alias Pasexto.Protocol.V4
  alias Pasexto.Protocol.V5
  alias Pasexto.Protocol.V6
  alias Pasexto.Rules
  alias Pasexto.Utils

  @type purpose :: :local | :public
  @type version :: :v1 | :v2 | :v3 | :v4 | :v5 | :v6

  @doc """
  Builds a PASETO token for the given version and purpose.

  The key must be a `Key.t()` or `Keyring.t()` and it must match the given
  version and purpose. When a keyring is provided the footer must be a map and
  must contain a `kid` for a key within the keyring.

  ## Options

  * `defaults` - Default claims to merge into the provided claims, it expects a
    keyword list where the value can be a static value or a function that takes
    no arguments, defaults to `nil`. If `nil` then the following claims are
    applied:
      ```
      [
        exp: fn -> DateTime.utc_now(:second) |> DateTime.shift(hour: 1) |> DateTime.to_iso8601() end,
        iat: fn -> DateTime.utc_now(:second) |> DateTime.to_iso8601() end,
        nbf: fn -> DateTime.utc_now(:second) |> DateTime.to_iso8601() end,
        jti: fn -> :crypto.strong_rand_bytes(16) |> Base.hex_encode32(case: :lower, padding: false) end
      ]
      ```

  * `deprecated` - Allows the usage of deprecated versions, defaults to `false`.

  * `implicits` - A map or binary of assertions to bind to the token without
    being included, defaults to `nil`.

  * `rules` - A collection of rules to verify the claims within a token,
    defaults to `nil`. If `nil` then the following rules are applied:
      ```
      [
        &Pasexto.Rules.validate_required(&1),
        &Pasexto.Rules.validate_exp(&1),
        &Pasexto.Rules.validate_iat(&1),
        &Pasexto.Rules.validate_nbf(&1)
      ]
      ```
  """
  @spec build(version(), purpose(), Key.t() | Keyring.t(), map(), binary() | map(), keyword()) ::
          {:ok, binary(), map()} | {:error, term()}
  def build(version, purpose, key, claims, footer, opts \\ []) when is_map(claims) do
    defaults = Keyword.get(opts, :defaults)
    deprecated = Keyword.get(opts, :deprecated, false)
    implicits = Keyword.get(opts, :implicits)
    rules = Keyword.get(opts, :rules)

    validate_version(version, deprecated)
    validate_purpose(purpose)
    validate_key(key, version, purpose)

    claims = prepare_claims(claims, defaults)

    with :ok <- enforce_claims_rules(claims, rules),
         {:ok, key} <- fetch_key(key, footer),
         {:ok, implicit} <- encode_implicits(implicits, version),
         {:ok, footer} <- encode_footer(footer),
         {:ok, message} <- encode_json(claims) do
      case version do
        :v6 ->
          case purpose do
            :local -> V6.encrypt(key, message, footer, implicit)
            :public -> V6.sign(key, message, footer, implicit)
          end

        :v5 ->
          case purpose do
            :local -> V5.encrypt(key, message, footer, implicit)
            :public -> V5.sign(key, message, footer, implicit)
          end

        :v4 ->
          case purpose do
            :local -> V4.encrypt(key, message, footer, implicit)
            :public -> V4.sign(key, message, footer, implicit)
          end

        :v3 ->
          case purpose do
            :local -> V3.encrypt(key, message, footer, implicit)
            :public -> V3.sign(key, message, footer, implicit)
          end

        :v2 ->
          case purpose do
            :local -> V2.encrypt(key, message, footer)
            :public -> V2.sign(key, message, footer)
          end

        :v1 ->
          case purpose do
            :local -> V1.encrypt(key, message, footer)
            :public -> V1.sign(key, message, footer)
          end
      end
      |> case do
        {:ok, token} -> {:ok, token, claims}
        error -> error
      end
    end
  end

  @doc """
  Parses a PASETO token for the given version and purpose.

  Upon success it returns the claims and footer contained within the token.

  The key must be a `Key.t()` or `Keyring.t()` and it must match the given
  version and purpose. When a keyring is provided the footer is checked to see
  if it contains a valid `kid` used to lookup the key within the keyring.

  ## Options

  * `deprecated` - Allows the usage of deprecated versions, defaults to `false`.

  * `implicits` - A map or binary of assertions expected to have been bound to
    the token, defaults to `nil`.

  * `max_depth` - The maximum level of nesting allowed within a JSON footer
    object, defaults to `1`.

  * `max_keys` - The maximum number of keys allowed within a JSON footer
    object, defaults to `10`.

  * `rules` - A collection of rules to verify the claims within a token,
    defaults to `nil`. If `nil` then the following rules are applied:
      ```
      [
        &Pasexto.Rules.validate_required(&1),
        &Pasexto.Rules.validate_exp(&1),
        &Pasexto.Rules.validate_iat(&1),
        &Pasexto.Rules.validate_nbf(&1)
      ]
      ```
  """
  @spec parse(version(), purpose(), Key.t() | Keyring.t(), binary(), keyword()) ::
          {:ok, map(), binary() | map()} | {:error, term()}
  def parse(version, purpose, key, token, opts \\ []) when is_binary(token) do
    deprecated = Keyword.get(opts, :deprecated, false)
    implicits = Keyword.get(opts, :implicits)
    rules = Keyword.get(opts, :rules)

    validate_version(version, deprecated)
    validate_purpose(purpose)
    validate_key(key, version, purpose)

    with {:ok, foot} <- extract_footer(version, purpose, token),
         {:ok, footer} <- decode_footer(foot, opts),
         {:ok, key} <- fetch_key(key, footer),
         {:ok, implicit} <- encode_implicits(implicits, version) do
      case version do
        :v6 ->
          case purpose do
            :local -> V6.decrypt(key, token, foot, implicit)
            :public -> V6.verify(key, token, foot, implicit)
          end

        :v5 ->
          case purpose do
            :local -> V5.decrypt(key, token, foot, implicit)
            :public -> V5.verify(key, token, foot, implicit)
          end

        :v4 ->
          case purpose do
            :local -> V4.decrypt(key, token, foot, implicit)
            :public -> V4.verify(key, token, foot, implicit)
          end

        :v3 ->
          case purpose do
            :local -> V3.decrypt(key, token, foot, implicit)
            :public -> V3.verify(key, token, foot, implicit)
          end

        :v2 ->
          case purpose do
            :local -> V2.decrypt(key, token, foot)
            :public -> V2.verify(key, token, foot)
          end

        :v1 ->
          case purpose do
            :local -> V1.decrypt(key, token, foot)
            :public -> V1.verify(key, token, foot)
          end
      end
      |> case do
        {:ok, message} ->
          with {:ok, claims} <- decode_claims(message),
               :ok <- enforce_claims_rules(claims, rules) do
            {:ok, claims, footer}
          end

        error ->
          error
      end
    end
  end

  @doc """
  Peek at the footer of a token.

  ## Options

  * `deprecated` - Allows the usage of deprecated versions, defaults to `false`.

  * `max_depth` - The maximum level of nesting allowed within a JSON footer
    object, defaults to `1`.

  * `max_keys` - The maximum number of keys allowed within a JSON footer
    object, defaults to `10`.
  """
  @spec peek(version(), purpose(), binary(), keyword()) ::
          {:ok, binary() | map()} | {:error, term()}
  def peek(version, purpose, token, opts \\ []) do
    deprecated = Keyword.get(opts, :deprecated, false)

    validate_version(version, deprecated)
    validate_purpose(purpose)

    with {:ok, f} <- extract_footer(version, purpose, token) do
      decode_footer(f, opts)
    end
  end

  ## Helpers

  defp decode_claims(data) do
    {:ok, :json.decode(data)}
  rescue
    _ -> {:error, :invalid_token}
  end

  defp decode_footer(data, opts) do
    max_depth = Keyword.get(opts, :max_depth, 1)
    max_keys = Keyword.get(opts, :max_keys, 10)

    case String.starts_with?(data, "{") and String.ends_with?(data, "}") do
      true ->
        case Utils.json_depth(data) do
          x when x > max_depth ->
            {:error, {:invalid_footer_json, :depth, x}}

          _ ->
            case Utils.json_key_count(data) do
              x when x > max_keys ->
                {:error, {:invalid_footer_json, :keys, x}}

              _ ->
                try do
                  case :json.decode(data) do
                    x when is_map(x) ->
                      case enforce_footer_rules(x) do
                        :ok -> {:ok, x}
                        error -> error
                      end
                  end
                rescue
                  _ ->
                    {:error, {:invalid_footer_json, :object, false}}
                end
            end
        end

      false ->
        {:ok, data}
    end
  end

  defp encode_footer(footer) when is_binary(footer), do: {:ok, footer}

  defp encode_footer(footer) when is_map(footer) do
    claims = normalise_map(footer)

    with :ok <- Rules.validate_footer_claims(claims) do
      encode_json(claims)
    end
  end

  defp encode_footer(_), do: raise(ArgumentError)

  defp encode_implicits(nil, _), do: {:ok, ""}

  defp encode_implicits(_, version) when version in [:v2, :v1] do
    raise ArgumentError
  end

  defp encode_implicits(data, _) when is_binary(data), do: {:ok, data}
  defp encode_implicits(data, _) when is_map(data), do: encode_json(data)
  defp encode_implicits(_, _), do: raise(ArgumentError)

  defp encode_json(data) do
    {:ok, :erlang.iolist_to_binary(:json.encode(data))}
  rescue
    _ -> raise ArgumentError
  end

  defp enforce_claims_rules(claims, nil) do
    enforce_claims_rules(claims, [
      &Rules.validate_required(&1),
      &Rules.validate_exp(&1),
      &Rules.validate_iat(&1),
      &Rules.validate_nbf(&1)
    ])
  end

  defp enforce_claims_rules(claims, rules) when is_list(rules) do
    with :ok <- Rules.validate_reserved_claims(claims) do
      Enum.reduce_while(rules, :ok, fn rule, acc ->
        case rule.(claims) do
          :ok -> {:cont, acc}
          error -> {:halt, error}
        end
      end)
    end
  end

  defp enforce_footer_rules(claims) do
    with :ok <- Rules.validate_footer_claims(claims),
         :ok <- Rules.validate_kid(claims),
         :ok <- Rules.validate_wpk(claims) do
      :ok
    end
  end

  defp extract_footer(version, purpose, token) do
    version = Atom.to_string(version)
    purpose = Atom.to_string(purpose)

    case String.split(token, ".", parts: 4) do
      [^version, ^purpose, _, f] when is_binary(f) -> Utils.decode_message(f)
      [^version, ^purpose, _, _f] -> {:error, :invalid_footer}
      [^version, ^purpose, _] -> {:ok, ""}
      _ -> {:error, :invalid_token}
    end
  end

  defp fetch_key(%Key{} = key, _), do: {:ok, key}

  defp fetch_key(%Keyring{} = keyring, footer) when is_map(footer) do
    case Map.get(footer, :kid) || Map.get(footer, "kid") do
      nil ->
        {:error, {:missing_claims, [:kid]}}

      kid ->
        case Keyring.get(keyring, kid) do
          nil -> {:error, {:missing_key, kid}}
          key -> {:ok, key}
        end
    end
  end

  defp fetch_key(%Keyring{}, _footer), do: {:error, {:invalid_footer_claims, [:kid]}}

  defp generate_jti() do
    :crypto.strong_rand_bytes(16) |> Base.hex_encode32(case: :lower, padding: false)
  end

  defp generate_datetime(opts \\ []) do
    DateTime.utc_now(:second) |> DateTime.shift(opts) |> DateTime.to_iso8601()
  end

  defp normalise_map(map) when is_map(map) do
    Enum.map(map, fn {k, v} ->
      case k do
        k when is_binary(k) -> {k, v}
        k when is_atom(k) -> {Atom.to_string(k), v}
        _ -> raise ArgumentError
      end
    end)
    |> Map.new()
  end

  defp prepare_claims(claims, nil) do
    prepare_claims(claims,
      exp: fn -> generate_datetime(hour: 1) end,
      iat: fn -> generate_datetime() end,
      nbf: fn -> generate_datetime() end,
      jti: fn -> generate_jti() end
    )
  end

  defp prepare_claims(claims, defaults) when is_list(defaults) do
    defaults
    |> prepare_defaults()
    |> Map.merge(normalise_map(claims))
  end

  defp prepare_defaults([]), do: %{}

  defp prepare_defaults(defaults) when is_list(defaults) do
    defaults
    |> Enum.map(fn {k, v} ->
      case k do
        k when is_atom(k) ->
          key = Atom.to_string(k)

          case v do
            v when is_function(v) -> {key, v.()}
            _ -> {key, v}
          end

        _ ->
          raise ArgumentError
      end
    end)
    |> Map.new()
  end

  defp validate_key(%Key{version: v, purpose: p}, v, p), do: :ok
  defp validate_key(%Keyring{version: v, purpose: p}, v, p), do: :ok
  defp validate_key(_, _, _), do: raise(ArgumentError)

  defp validate_version(:v6, _), do: :ok
  defp validate_version(:v5, _), do: :ok
  defp validate_version(:v4, _), do: :ok
  defp validate_version(:v3, _), do: :ok
  defp validate_version(:v2, true), do: :ok
  defp validate_version(:v2, false), do: raise(ArgumentError)
  defp validate_version(:v1, true), do: :ok
  defp validate_version(:v1, false), do: raise(ArgumentError)
  defp validate_version(_, _), do: raise(ArgumentError)

  defp validate_purpose(:local), do: :ok
  defp validate_purpose(:public), do: :ok
  defp validate_purpose(_), do: raise(ArgumentError)
end
