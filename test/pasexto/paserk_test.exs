defmodule Pasexto.PaserkTest do
  use ExUnit.Case, async: true

  alias Pasexto.Key
  alias Pasexto.Paserk
  alias Pasexto.Wrapper

  test "k1.lid" do
    fetch_vectors("k1.lid")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          try do
            material = load_material(v["key"])
            key = Key.new(:v1, :local, material)
            result = Paserk.build(:k1, :lid, key)
            assert {:ok, _} = result, v["name"]
          rescue
            ArgumentError -> nil
          end

        false ->
          material = load_material(v["key"])
          key = Key.new(:v1, :local, material)
          {:ok, paserk} = Paserk.build(:k1, :lid, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k1.local" do
    fetch_vectors("k1.local")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k1, :local, v["paserk"])
          assert {:error, _} = result, v["name"]

        false ->
          key = load_material(v["key"])
          expected = Key.new(:v1, :local, key)
          {:ok, key} = Paserk.parse(:k1, :local, v["paserk"])
          assert expected == key, v["name"]
          {:ok, paserk} = Paserk.build(:k1, :local, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  @tag timeout: 120_000
  test "k1.local-pw" do
    fetch_vectors("k1.local-pw")
    |> Enum.each(fn v ->
      opts =
        [password: v["password"]] ++
          Enum.map(v["options"], fn {k, v} ->
            case k do
              "memlimit" -> {:memory_cost, v}
              "opslimit" -> {:time_cost, v}
              k -> {String.to_atom(k), v}
            end
          end)

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k1, :local_pw, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          key = load_material(v["unwrapped"])
          expected = Key.new(:v1, :local, key)
          {:ok, key} = Paserk.parse(:k1, :local_pw, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k1, :local_pw, key, opts)
          {:ok, key} = Paserk.parse(:k1, :local_pw, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k1.local-wrap.pie" do
    fetch_vectors("k1.local-wrap.pie")
    |> Enum.each(fn v ->
      key = Key.new(:v1, :local, load_material(v["wrapping-key"]))
      opts = [wrapper: Wrapper.new(Pasexto.Wrap.PIE, key: key)]

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k1, :local_wrap, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          material = load_material(v["unwrapped"])
          expected = Key.new(:v1, :local, material)
          {:ok, key} = Paserk.parse(:k1, :local_wrap, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k1, :local_wrap, key, opts)
          {:ok, key} = Paserk.parse(:k1, :local_wrap, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k1.pid" do
    fetch_vectors("k1.pid")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          try do
            material = load_material(v["key"])
            key = Key.new(:v1, :public, material)
            result = Paserk.build(:k1, :pid, key)
            assert {:ok, _} = result, v["name"]
          rescue
            ArgumentError -> nil
          end

        false ->
          material = load_material(v["key"])
          key = Key.new(:v1, :public, material)
          {:ok, paserk} = Paserk.build(:k1, :pid, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k1.public" do
    fetch_vectors("k1.public")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k1, :public, v["paserk"])
          assert {:error, _} = result, v["name"]

        false ->
          material = load_material(v["key"])
          expected = Key.new(:v1, :public, material)
          {:ok, key} = Paserk.parse(:k1, :public, v["paserk"])
          assert expected == key, v["name"]
          {:ok, paserk} = Paserk.build(:k1, :public, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k1.seal" do
    fetch_vectors("k1.seal")
    |> Enum.each(fn v ->
      private_key =
        case String.starts_with?(v["sealing-secret-key"], "-----") do
          true ->
            [entry] = :public_key.pem_decode(v["sealing-secret-key"])
            entity = :public_key.pem_entry_decode(entry)

            {:RSAPrivateKey, :"two-prime", pe, 65537, se, p1, p2, e1, e2, c, :asn1_NOVALUE} =
              entity

            pe = :binary.encode_unsigned(pe)
            se = :binary.encode_unsigned(se)
            p1 = :binary.encode_unsigned(p1)
            p2 = :binary.encode_unsigned(p2)
            e1 = :binary.encode_unsigned(e1)
            e2 = :binary.encode_unsigned(e2)
            c = :binary.encode_unsigned(c)
            [<<1, 0, 1>>, pe, se, p1, p2, e1, e2, c]

          false ->
            :binary.decode_hex(v["sealing-secret-key"])
        end

      public_key =
        case String.starts_with?(v["sealing-public-key"], "-----") do
          true ->
            [entry] = :public_key.pem_decode(v["sealing-public-key"])
            entity = :public_key.pem_entry_decode(entry)
            {:RSAPublicKey, pe, 65537} = entity
            pe = :binary.encode_unsigned(pe)
            [<<1, 0, 1>>, pe]

          false ->
            :binary.decode_hex(v["sealing-public-key"])
        end

      opts = [private_key: private_key, public_key: public_key]

      case v["expect-fail"] do
        true ->
          try do
            result = Paserk.parse(:k1, :seal, v["paserk"], opts)
            assert {:error, _} = result, v["name"]
          rescue
            ArgumentError -> nil
          end

        false ->
          key = load_material(v["unsealed"])
          expected = Key.new(:v1, :local, key)
          {:ok, key} = Paserk.parse(:k1, :seal, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k1, :seal, key, opts)
          {:ok, key} = Paserk.parse(:k1, :seal, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k1.secret" do
    fetch_vectors("k1.secret")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k1, :secret, v["paserk"])
          assert {:error, _} = result, v["name"]

        false ->
          material = load_material(v["key"])
          expected = Key.new(:v1, :public, material)
          {:ok, key} = Paserk.parse(:k1, :secret, v["paserk"])
          assert expected == key, v["name"]
          {:ok, paserk} = Paserk.build(:k1, :secret, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  @tag timeout: 120_000
  test "k1.secret-pw" do
    fetch_vectors("k1.secret-pw")
    |> Enum.each(fn v ->
      opts =
        [password: v["password"]] ++
          Enum.map(v["options"], fn {k, v} ->
            case k do
              "memlimit" -> {:memory_cost, v}
              "opslimit" -> {:time_cost, v}
              k -> {String.to_atom(k), v}
            end
          end)

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k1, :secret_pw, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          material = load_material(v["unwrapped"])
          expected = Key.new(:v1, :public, material)
          {:ok, key} = Paserk.parse(:k1, :secret_pw, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k1, :secret_pw, key, opts)
          {:ok, key} = Paserk.parse(:k1, :secret_pw, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k1.secret-wrap.pie" do
    fetch_vectors("k1.secret-wrap.pie")
    |> Enum.each(fn v ->
      key = Key.new(:v1, :local, load_material(v["wrapping-key"]))
      opts = [wrapper: Wrapper.new(Pasexto.Wrap.PIE, key: key)]

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k1, :secret_wrap, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          material = load_material(v["unwrapped"])
          expected = Key.new(:v1, :public, material)
          {:ok, key} = Paserk.parse(:k1, :secret_wrap, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k1, :secret_wrap, key, opts)
          {:ok, key} = Paserk.parse(:k1, :secret_wrap, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k1.sid" do
    fetch_vectors("k1.sid")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          try do
            material = load_material(v["key"])
            key = Key.new(:v1, :public, material)
            result = Paserk.build(:k1, :sid, key)
            assert {:ok, _} = result, v["name"]
          rescue
            ArgumentError -> nil
          end

        false ->
          material = load_material(v["key"])
          key = Key.new(:v1, :public, material)
          {:ok, paserk} = Paserk.build(:k1, :sid, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k2.lid" do
    fetch_vectors("k2.lid")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          try do
            material = load_material(v["key"])
            key = Key.new(:v2, :local, material)
            result = Paserk.build(:k2, :lid, key)
            assert {:ok, _} = result, v["name"]
          rescue
            ArgumentError -> nil
          end

        false ->
          material = load_material(v["key"])
          key = Key.new(:v2, :local, material)
          {:ok, paserk} = Paserk.build(:k2, :lid, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k2.local" do
    fetch_vectors("k2.local")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k2, :local, v["paserk"])
          assert {:error, _} = result, v["name"]

        false ->
          key = load_material(v["key"])
          expected = Key.new(:v2, :local, key)
          {:ok, key} = Paserk.parse(:k2, :local, v["paserk"])
          assert expected == key, v["name"]
          {:ok, paserk} = Paserk.build(:k2, :local, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  @tag timeout: 120_000
  test "k2.local-pw" do
    fetch_vectors("k2.local-pw")
    |> Enum.each(fn v ->
      opts =
        [password: v["password"]] ++
          Enum.map(v["options"], fn {k, v} ->
            case k do
              "memlimit" -> {:memory_cost, v}
              "opslimit" -> {:time_cost, v}
              k -> {String.to_atom(k), v}
            end
          end)

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k2, :local_pw, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          key = load_material(v["unwrapped"])
          expected = Key.new(:v2, :local, key)
          {:ok, key} = Paserk.parse(:k2, :local_pw, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k2, :local_pw, key, opts)
          {:ok, key} = Paserk.parse(:k2, :local_pw, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k2.local-wrap.pie" do
    fetch_vectors("k2.local-wrap.pie")
    |> Enum.each(fn v ->
      key = Key.new(:v2, :local, load_material(v["wrapping-key"]))
      opts = [wrapper: Wrapper.new(Pasexto.Wrap.PIE, key: key)]

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k2, :local_wrap, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          material = load_material(v["unwrapped"])
          expected = Key.new(:v2, :local, material)
          {:ok, key} = Paserk.parse(:k2, :local_wrap, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k2, :local_wrap, key, opts)
          {:ok, key} = Paserk.parse(:k2, :local_wrap, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k2.pid" do
    fetch_vectors("k2.pid")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          try do
            material = load_material(v["key"])
            key = Key.new(:v2, :public, material)
            result = Paserk.build(:k2, :pid, key)
            assert {:ok, _} = result, v["name"]
          rescue
            ArgumentError -> nil
          end

        false ->
          material = load_material(v["key"])
          key = Key.new(:v2, :public, material)
          {:ok, paserk} = Paserk.build(:k2, :pid, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k2.public" do
    fetch_vectors("k2.public")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k2, :public, v["paserk"])
          assert {:error, _} = result, v["name"]

        false ->
          key = load_material(v["key"])
          expected = Key.new(:v2, :public, {key, nil})
          {:ok, key} = Paserk.parse(:k2, :public, v["paserk"])
          assert expected == key, v["name"]
          {:ok, paserk} = Paserk.build(:k2, :public, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k2.seal" do
    fetch_vectors("k2.seal")
    |> Enum.each(fn v ->
      opts = [
        private_key: load_material(v["sealing-secret-key"]),
        public_key: load_material(v["sealing-public-key"])
      ]

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k2, :seal, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          key = load_material(v["unsealed"])
          expected = Key.new(:v2, :local, key)
          {:ok, key} = Paserk.parse(:k2, :seal, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k2, :seal, key, opts)
          {:ok, key} = Paserk.parse(:k2, :seal, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k2.secret" do
    fetch_vectors("k2.secret")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k2, :secret, v["paserk"])
          assert {:error, _} = result, v["name"]

        false ->
          sk = load_material(v["secret-key-seed"])
          pk = load_material(v["public-key"])
          expected = Key.new(:v2, :public, {pk, sk})
          {:ok, key} = Paserk.parse(:k2, :secret, v["paserk"])
          assert expected == key, v["name"]
          {:ok, paserk} = Paserk.build(:k2, :secret, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  @tag timeout: 120_000
  test "k2.secret-pw" do
    fetch_vectors("k2.secret-pw")
    |> Enum.each(fn v ->
      opts =
        [password: v["password"]] ++
          Enum.map(v["options"], fn {k, v} ->
            case k do
              "memlimit" -> {:memory_cost, v}
              "opslimit" -> {:time_cost, v}
              k -> {String.to_atom(k), v}
            end
          end)

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k2, :secret_pw, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          material = load_material(v["unwrapped"])
          expected = Key.new(:v2, :public, material)
          {:ok, key} = Paserk.parse(:k2, :secret_pw, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k2, :secret_pw, key, opts)
          {:ok, key} = Paserk.parse(:k2, :secret_pw, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k2.secret-wrap.pie" do
    fetch_vectors("k2.secret-wrap.pie")
    |> Enum.each(fn v ->
      key = Key.new(:v2, :local, load_material(v["wrapping-key"]))
      opts = [wrapper: Wrapper.new(Pasexto.Wrap.PIE, key: key)]

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k2, :secret_wrap, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          material = load_material(v["unwrapped"])
          expected = Key.new(:v2, :public, material)
          {:ok, key} = Paserk.parse(:k2, :secret_wrap, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k2, :secret_wrap, key, opts)
          {:ok, key} = Paserk.parse(:k2, :secret_wrap, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k2.sid" do
    fetch_vectors("k2.sid")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          try do
            material = load_material(v["key"])
            key = Key.new(:v2, :public, material)
            result = Paserk.build(:k2, :sid, key)
            assert {:ok, _} = result, v["name"]
          rescue
            ArgumentError -> nil
          end

        false ->
          material = load_material(v["key"])
          key = Key.new(:v2, :public, material)
          {:ok, paserk} = Paserk.build(:k2, :sid, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k3.lid" do
    fetch_vectors("k3.lid")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          try do
            material = load_material(v["key"])
            key = Key.new(:v3, :local, material)
            result = Paserk.build(:k3, :lid, key)
            assert {:ok, _} = result, v["name"]
          rescue
            ArgumentError -> nil
          end

        false ->
          material = load_material(v["key"])
          key = Key.new(:v3, :local, material)
          {:ok, paserk} = Paserk.build(:k3, :lid, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k3.local" do
    fetch_vectors("k3.local")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k3, :local, v["paserk"])
          assert {:error, _} = result, v["name"]

        false ->
          key = load_material(v["key"])
          expected = Key.new(:v3, :local, key)
          {:ok, key} = Paserk.parse(:k3, :local, v["paserk"])
          assert expected == key, v["name"]
          {:ok, paserk} = Paserk.build(:k3, :local, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  @tag timeout: 120_000
  test "k3.local-pw" do
    fetch_vectors("k3.local-pw")
    |> Enum.each(fn v ->
      opts =
        [password: v["password"]] ++
          Enum.map(v["options"], fn {k, v} ->
            case k do
              "memlimit" -> {:memory_cost, v}
              "opslimit" -> {:time_cost, v}
              k -> {String.to_atom(k), v}
            end
          end)

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k3, :local_pw, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          key = load_material(v["unwrapped"])
          expected = Key.new(:v3, :local, key)
          {:ok, key} = Paserk.parse(:k3, :local_pw, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k3, :local_pw, key, opts)
          {:ok, key} = Paserk.parse(:k3, :local_pw, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k3.local-wrap.pie" do
    fetch_vectors("k3.local-wrap.pie")
    |> Enum.each(fn v ->
      key = Key.new(:v3, :local, load_material(v["wrapping-key"]))
      opts = [wrapper: Wrapper.new(Pasexto.Wrap.PIE, key: key)]

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k3, :local_wrap, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          key = load_material(v["unwrapped"])
          expected = Key.new(:v3, :local, key)
          {:ok, key} = Paserk.parse(:k3, :local_wrap, v["paserk"], opts)
          assert expected == key, v["name"]
          {:ok, paserk} = Paserk.build(:k3, :local_wrap, key, opts)
          {:ok, key} = Paserk.parse(:k3, :local_wrap, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k3.pid" do
    fetch_vectors("k3.pid")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          try do
            material = load_material(v["key"])
            key = Key.new(:v3, :public, material)
            result = Paserk.build(:k3, :pid, key)
            assert {:ok, _} = result, v["name"]
          rescue
            ArgumentError -> nil
          end

        false ->
          material = load_material(v["key"])
          key = Key.new(:v3, :public, material)
          {:ok, paserk} = Paserk.build(:k3, :pid, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k3.public" do
    fetch_vectors("k3.public")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k3, :public, v["paserk"])
          assert {:error, _} = result, v["name"]

        false ->
          key = load_material(v["key"])
          expected = Key.new(:v3, :public, {key, nil})
          {:ok, key} = Paserk.parse(:k3, :public, v["paserk"])
          assert expected == key, v["name"]
          {:ok, paserk} = Paserk.build(:k3, :public, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k3.seal" do
    fetch_vectors("k3.seal")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          try do
            sk = load_material(v["sealing-secret-key"])
            pk = load_material(v["sealing-public-key"])
            opts = [private_key: sk, public_key: pk]
            result = Paserk.parse(:k3, :seal, v["paserk"], opts)
            assert {:error, _} = result, v["name"]
          rescue
            ArgumentError -> nil
          end

        false ->
          {pk, sk} = load_material(v["sealing-secret-key"])
          opts = [private_key: sk, public_key: pk]
          key = load_material(v["unsealed"])
          expected = Key.new(:v3, :local, key)
          {:ok, key} = Paserk.parse(:k3, :seal, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k3, :seal, key, opts)
          {:ok, key} = Paserk.parse(:k3, :seal, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k3.secret" do
    fetch_vectors("k3.secret")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k3, :secret, v["paserk"])
          assert {:error, _} = result, v["name"]

        false ->
          sk = load_material(v["key"])
          data = :binary.decode_hex(v["public-key"])
          {pk, nil} = load_material(data)
          expected = Key.new(:v3, :public, {pk, sk})
          {:ok, key} = Paserk.parse(:k3, :secret, v["paserk"])
          assert expected == key, v["name"]
          {:ok, paserk} = Paserk.build(:k3, :secret, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k3.secret-pw" do
    fetch_vectors("k3.secret-pw")
    |> Enum.each(fn v ->
      opts =
        [password: v["password"]] ++
          Enum.map(v["options"], fn {k, v} -> {String.to_atom(k), v} end)

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k3, :secret_pw, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          sk = load_material(v["unwrapped"])
          data = :binary.decode_hex(v["public-key"])
          {pk, nil} = load_material(data)
          expected = Key.new(:v3, :public, {pk, sk})
          {:ok, key} = Paserk.parse(:k3, :secret_pw, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k3, :secret_pw, key, opts)
          {:ok, key} = Paserk.parse(:k3, :secret_pw, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k3.secret-wrap.pie" do
    fetch_vectors("k3.secret-wrap.pie")
    |> Enum.each(fn v ->
      key = Key.new(:v3, :local, load_material(v["wrapping-key"]))
      opts = [wrapper: Wrapper.new(Pasexto.Wrap.PIE, key: key)]

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k3, :secret_wrap, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          {pk, nil} = load_material(:binary.decode_hex(v["public-key"]))
          sk = load_material(v["unwrapped"])
          expected = Key.new(:v3, :public, {pk, sk})
          {:ok, key} = Paserk.parse(:k3, :secret_wrap, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k3, :secret_wrap, key, opts)
          {:ok, key} = Paserk.parse(:k3, :secret_wrap, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k3.sid" do
    fetch_vectors("k3.sid")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          try do
            material = load_material(v["key"])
            key = Key.new(:v3, :public, material)
            result = Paserk.build(:k3, :lid, key)
            assert {:ok, _} = result, v["name"]
          rescue
            ArgumentError -> nil
          end

        false ->
          material = load_material(v["key"])
          key = Key.new(:v3, :public, material)
          {:ok, paserk} = Paserk.build(:k3, :sid, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k4.lid" do
    fetch_vectors("k4.lid")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          try do
            material = load_material(v["key"])
            key = Key.new(:v4, :local, material)
            result = Paserk.build(:k4, :lid, key)
            assert {:ok, _} = result, v["name"]
          rescue
            ArgumentError -> nil
          end

        false ->
          material = load_material(v["key"])
          key = Key.new(:v4, :local, material)
          {:ok, paserk} = Paserk.build(:k4, :lid, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k4.local" do
    fetch_vectors("k4.local")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k4, :local, v["paserk"])
          assert {:error, _} = result, v["name"]

        false ->
          key = load_material(v["key"])
          expected = Key.new(:v4, :local, key)
          {:ok, key} = Paserk.parse(:k4, :local, v["paserk"])
          assert expected == key, v["name"]
          {:ok, paserk} = Paserk.build(:k4, :local, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  @tag timeout: 120_000
  test "k4.local-pw" do
    fetch_vectors("k4.local-pw")
    |> Enum.each(fn v ->
      opts =
        [password: v["password"]] ++
          Enum.map(v["options"], fn {k, v} ->
            case k do
              "memlimit" -> {:memory_cost, v}
              "opslimit" -> {:time_cost, v}
              k -> {String.to_atom(k), v}
            end
          end)

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k4, :local_pw, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          key = load_material(v["unwrapped"])
          expected = Key.new(:v4, :local, key)
          {:ok, key} = Paserk.parse(:k4, :local_pw, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k4, :local_pw, key, opts)
          {:ok, key} = Paserk.parse(:k4, :local_pw, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k4.local-wrap.pie" do
    fetch_vectors("k4.local-wrap.pie")
    |> Enum.each(fn v ->
      key = Key.new(:v4, :local, load_material(v["wrapping-key"]))
      opts = [wrapper: Wrapper.new(Pasexto.Wrap.PIE, key: key)]

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k4, :local_wrap, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          material = load_material(v["unwrapped"])
          expected = Key.new(:v4, :local, material)
          {:ok, key} = Paserk.parse(:k4, :local_wrap, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k4, :local_wrap, key, opts)
          {:ok, key} = Paserk.parse(:k4, :local_wrap, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k4.pid" do
    fetch_vectors("k4.pid")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          try do
            material = load_material(v["key"])
            key = Key.new(:v4, :public, material)
            result = Paserk.build(:k4, :pid, key)
            assert {:ok, _} = result, v["name"]
          rescue
            ArgumentError -> nil
          end

        false ->
          material = load_material(v["key"])
          key = Key.new(:v4, :public, material)
          {:ok, paserk} = Paserk.build(:k4, :pid, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k4.public" do
    fetch_vectors("k4.public")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k4, :public, v["paserk"])
          assert {:error, _} = result, v["name"]

        false ->
          key = load_material(v["key"])
          expected = Key.new(:v4, :public, {key, nil})
          {:ok, key} = Paserk.parse(:k4, :public, v["paserk"])
          assert expected == key, v["name"]
          {:ok, paserk} = Paserk.build(:k4, :public, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k4.seal" do
    fetch_vectors("k4.seal")
    |> Enum.each(fn v ->
      opts = [
        private_key: load_material(v["sealing-secret-key"]),
        public_key: load_material(v["sealing-public-key"])
      ]

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k4, :seal, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          key = load_material(v["unsealed"])
          expected = Key.new(:v4, :local, key)
          {:ok, key} = Paserk.parse(:k4, :seal, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k4, :seal, key, opts)
          {:ok, key} = Paserk.parse(:k4, :seal, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k4.secret" do
    fetch_vectors("k4.secret")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k4, :secret, v["paserk"])
          assert {:error, _} = result, v["name"]

        false ->
          sk = load_material(v["secret-key-seed"])
          pk = load_material(v["public-key"])
          expected = Key.new(:v4, :public, {pk, sk})
          {:ok, key} = Paserk.parse(:k4, :secret, v["paserk"])
          assert expected == key, v["name"]
          {:ok, paserk} = Paserk.build(:k4, :secret, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  @tag timeout: 120_000
  test "k4.secret-pw" do
    fetch_vectors("k4.secret-pw")
    |> Enum.each(fn v ->
      opts =
        [password: v["password"]] ++
          Enum.map(v["options"], fn {k, v} ->
            case k do
              "memlimit" -> {:memory_cost, v}
              "opslimit" -> {:time_cost, v}
              k -> {String.to_atom(k), v}
            end
          end)

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k4, :secret_pw, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          material = load_material(v["unwrapped"])
          expected = Key.new(:v4, :public, material)
          {:ok, key} = Paserk.parse(:k4, :secret_pw, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k4, :secret_pw, key, opts)
          {:ok, key} = Paserk.parse(:k4, :secret_pw, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k4.secret-wrap.pie" do
    fetch_vectors("k4.secret-wrap.pie")
    |> Enum.each(fn v ->
      key = Key.new(:v4, :local, load_material(v["wrapping-key"]))
      opts = [wrapper: Wrapper.new(Pasexto.Wrap.PIE, key: key)]

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k4, :secret_wrap, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          material = load_material(v["unwrapped"])
          expected = Key.new(:v4, :public, material)
          {:ok, key} = Paserk.parse(:k4, :secret_wrap, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k4, :secret_wrap, key, opts)
          {:ok, key} = Paserk.parse(:k4, :secret_wrap, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k4.sid" do
    fetch_vectors("k4.sid")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          try do
            material = load_material(v["key"])
            key = Key.new(:v4, :public, material)
            result = Paserk.build(:k4, :sid, key)
            assert {:ok, _} = result, v["name"]
          rescue
            ArgumentError -> nil
          end

        false ->
          material = load_material(v["key"])
          key = Key.new(:v4, :public, material)
          {:ok, paserk} = Paserk.build(:k4, :sid, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k5.lid" do
    fetch_vectors("k5.lid")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          try do
            material = load_material(v["key"])
            key = Key.new(:v5, :local, material)
            result = Paserk.build(:k5, :lid, key)
            assert {:ok, _} = result, v["name"]
          rescue
            ArgumentError -> nil
          end

        false ->
          material = load_material(v["key"])
          key = Key.new(:v5, :local, material)
          {:ok, paserk} = Paserk.build(:k5, :lid, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k5.local" do
    fetch_vectors("k5.local")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k5, :local, v["paserk"])
          assert {:error, _} = result, v["name"]

        false ->
          key = load_material(v["key"])
          expected = Key.new(:v5, :local, key)
          {:ok, key} = Paserk.parse(:k5, :local, v["paserk"])
          assert expected == key, v["name"]
          {:ok, paserk} = Paserk.build(:k5, :local, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  @tag timeout: 120_000
  test "k5.local-pw" do
    fetch_vectors("k5.local-pw")
    |> Enum.each(fn v ->
      opts =
        [password: v["password"]] ++
          Enum.map(v["options"], fn {k, v} ->
            case k do
              "memlimit" -> {:memory_cost, v}
              "opslimit" -> {:time_cost, v}
              k -> {String.to_atom(k), v}
            end
          end)

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k5, :local_pw, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          key = load_material(v["unwrapped"])
          expected = Key.new(:v5, :local, key)
          {:ok, key} = Paserk.parse(:k5, :local_pw, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k5, :local_pw, key, opts)
          {:ok, key} = Paserk.parse(:k5, :local_pw, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k5.local-wrap.pie" do
    fetch_vectors("k5.local-wrap.pie")
    |> Enum.each(fn v ->
      key = Key.new(:v5, :local, load_material(v["wrapping-key"]))
      opts = [wrapper: Wrapper.new(Pasexto.Wrap.PIE, key: key)]

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k5, :local_wrap, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          key = load_material(v["unwrapped"])
          expected = Key.new(:v5, :local, key)
          {:ok, key} = Paserk.parse(:k5, :local_wrap, v["paserk"], opts)
          assert expected == key, v["name"]
          {:ok, paserk} = Paserk.build(:k5, :local_wrap, key, opts)
          {:ok, key} = Paserk.parse(:k5, :local_wrap, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k5.pid" do
    fetch_vectors("k5.pid")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          try do
            material = load_material(v["key"])
            key = Key.new(:v5, :public, material)
            result = Paserk.build(:k5, :pid, key)
            assert {:ok, _} = result, v["name"]
          rescue
            ArgumentError -> nil
          end

        false ->
          material = load_material(v["key"])
          key = Key.new(:v5, :public, material)
          {:ok, paserk} = Paserk.build(:k5, :pid, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k5.public" do
    fetch_vectors("k5.public")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k5, :public, v["paserk"])
          assert {:error, _} = result, v["name"]

        false ->
          key = load_material(v["key"])
          expected = Key.new(:v5, :public, {key, nil})
          {:ok, key} = Paserk.parse(:k5, :public, v["paserk"])
          assert expected == key, v["name"]
          {:ok, paserk} = Paserk.build(:k5, :public, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k5.seal" do
    fetch_vectors("k5.seal")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          try do
            sk = load_material(v["sealing-secret-key"])
            pk = load_material(v["sealing-public-key"])
            opts = [private_key: sk, public_key: pk]
            result = Paserk.parse(:k5, :seal, v["paserk"], opts)
            assert {:error, _} = result, v["name"]
          rescue
            ArgumentError -> nil
          end

        false ->
          sk = load_material(v["sealing-secret-key"])
          pk = load_material(v["sealing-public-key"])
          opts = [private_key: sk, public_key: pk]
          key = load_material(v["unsealed"])
          expected = Key.new(:v5, :local, key)
          {:ok, key} = Paserk.parse(:k5, :seal, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k5, :seal, key, opts)
          {:ok, key} = Paserk.parse(:k5, :seal, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k5.secret" do
    fetch_vectors("k5.secret")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k5, :secret, v["paserk"])
          assert {:error, _} = result, v["name"]

        false ->
          sk = load_material(v["key"])
          pk = load_material(v["public-key"])
          expected = Key.new(:v5, :public, {pk, sk})
          {:ok, key} = Paserk.parse(:k5, :secret, v["paserk"])
          assert expected == key, v["name"]
          {:ok, paserk} = Paserk.build(:k5, :secret, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k5.secret-pw" do
    fetch_vectors("k5.secret-pw")
    |> Enum.each(fn v ->
      opts =
        [password: v["password"]] ++
          Enum.map(v["options"], fn {k, v} -> {String.to_atom(k), v} end)

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k5, :secret_pw, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          sk = load_material(v["unwrapped"])
          expected = Key.new(:v5, :public, sk)
          {:ok, key} = Paserk.parse(:k5, :secret_pw, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k5, :secret_pw, key, opts)
          {:ok, key} = Paserk.parse(:k5, :secret_pw, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k5.secret-wrap.pie" do
    fetch_vectors("k5.secret-wrap.pie")
    |> Enum.each(fn v ->
      key = Key.new(:v5, :local, load_material(v["wrapping-key"]))
      opts = [wrapper: Wrapper.new(Pasexto.Wrap.PIE, key: key)]

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k5, :secret_wrap, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          sk = load_material(v["unwrapped"])
          expected = Key.new(:v5, :public, sk)
          {:ok, key} = Paserk.parse(:k5, :secret_wrap, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k5, :secret_wrap, key, opts)
          {:ok, key} = Paserk.parse(:k5, :secret_wrap, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k5.sid" do
    fetch_vectors("k5.sid")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          try do
            material = load_material(v["key"])
            key = Key.new(:v5, :public, material)
            result = Paserk.build(:k5, :lid, key)
            assert {:ok, _} = result, v["name"]
          rescue
            ArgumentError -> nil
          end

        false ->
          material = load_material(v["key"])
          key = Key.new(:v5, :public, material)
          {:ok, paserk} = Paserk.build(:k5, :sid, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k6.lid" do
    fetch_vectors("k6.lid")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          try do
            material = load_material(v["key"])
            key = Key.new(:v6, :local, material)
            result = Paserk.build(:k6, :lid, key)
            assert {:ok, _} = result, v["name"]
          rescue
            ArgumentError -> nil
          end

        false ->
          material = load_material(v["key"])
          key = Key.new(:v6, :local, material)
          {:ok, paserk} = Paserk.build(:k6, :lid, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k6.local" do
    fetch_vectors("k6.local")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k6, :local, v["paserk"])
          assert {:error, _} = result, v["name"]

        false ->
          key = load_material(v["key"])
          expected = Key.new(:v6, :local, key)
          {:ok, key} = Paserk.parse(:k6, :local, v["paserk"])
          assert expected == key, v["name"]
          {:ok, paserk} = Paserk.build(:k6, :local, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  @tag timeout: 120_000
  test "k6.local-pw" do
    fetch_vectors("k6.local-pw")
    |> Enum.each(fn v ->
      opts =
        [password: v["password"]] ++
          Enum.map(v["options"], fn {k, v} ->
            case k do
              "memlimit" -> {:memory_cost, v}
              "opslimit" -> {:time_cost, v}
              "parallelism" -> {:parallelism_degree, v}
              k -> {String.to_atom(k), v}
            end
          end)

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k6, :local_pw, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          key = load_material(v["unwrapped"])
          expected = Key.new(:v6, :local, key)
          {:ok, key} = Paserk.parse(:k6, :local_pw, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k6, :local_pw, key, opts)
          {:ok, key} = Paserk.parse(:k6, :local_pw, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k6.local-wrap.pie" do
    fetch_vectors("k6.local-wrap.pie")
    |> Enum.each(fn v ->
      key = Key.new(:v6, :local, load_material(v["wrapping-key"]))
      opts = [wrapper: Wrapper.new(Pasexto.Wrap.PIE, key: key)]

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k6, :local_wrap, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          material = load_material(v["unwrapped"])
          expected = Key.new(:v6, :local, material)
          {:ok, key} = Paserk.parse(:k6, :local_wrap, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k6, :local_wrap, key, opts)
          {:ok, key} = Paserk.parse(:k6, :local_wrap, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k6.pid" do
    fetch_vectors("k6.pid")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          try do
            material = load_material(v["key"])
            key = Key.new(:v6, :public, material)
            result = Paserk.build(:k6, :pid, key)
            assert {:ok, _} = result, v["name"]
          rescue
            ArgumentError -> nil
          end

        false ->
          material = load_material(v["key"])
          key = Key.new(:v6, :public, material)
          {:ok, paserk} = Paserk.build(:k6, :pid, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k6.public" do
    fetch_vectors("k6.public")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k6, :public, v["paserk"])
          assert {:error, _} = result, v["name"]

        false ->
          key = load_material(v["key"])
          expected = Key.new(:v6, :public, {key, nil})
          {:ok, key} = Paserk.parse(:k6, :public, v["paserk"])
          assert expected == key, v["name"]
          {:ok, paserk} = Paserk.build(:k6, :public, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  test "k6.seal" do
    fetch_vectors("k6.seal")
    |> Enum.each(fn v ->
      opts = [
        private_key: load_material(v["sealing-secret-key"]),
        public_key: load_material(v["sealing-public-key"])
      ]

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k6, :seal, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          key = load_material(v["unsealed"])
          expected = Key.new(:v6, :local, key)
          {:ok, key} = Paserk.parse(:k6, :seal, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k6, :seal, key, opts)
          {:ok, key} = Paserk.parse(:k6, :seal, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k6.secret" do
    fetch_vectors("k6.secret")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k6, :secret, v["paserk"])
          assert {:error, _} = result, v["name"]

        false ->
          sk = load_material(v["seed"])
          pk = load_material(v["public-key"])
          expected = Key.new(:v6, :public, {pk, sk})
          {:ok, key} = Paserk.parse(:k6, :secret, v["paserk"])
          assert expected == key, v["name"]
          {:ok, paserk} = Paserk.build(:k6, :secret, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  @tag timeout: 120_000
  test "k6.secret-pw" do
    fetch_vectors("k6.secret-pw")
    |> Enum.each(fn v ->
      opts =
        [password: v["password"]] ++
          Enum.map(v["options"], fn {k, v} ->
            case k do
              "memlimit" -> {:memory_cost, v}
              "opslimit" -> {:time_cost, v}
              "parallelism" -> {:parallelism_degree, v}
              k -> {String.to_atom(k), v}
            end
          end)

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k6, :secret_pw, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          material = load_material(v["unwrapped"])
          expected = Key.new(:v6, :public, material)
          {:ok, key} = Paserk.parse(:k6, :secret_pw, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k6, :secret_pw, key, opts)
          {:ok, key} = Paserk.parse(:k6, :secret_pw, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k6.secret-wrap.pie" do
    fetch_vectors("k6.secret-wrap.pie")
    |> Enum.each(fn v ->
      key = Key.new(:v6, :local, load_material(v["wrapping-key"]))
      opts = [wrapper: Wrapper.new(Pasexto.Wrap.PIE, key: key)]

      case v["expect-fail"] do
        true ->
          result = Paserk.parse(:k6, :secret_wrap, v["paserk"], opts)
          assert {:error, _} = result, v["name"]

        false ->
          material = load_material(v["unwrapped"])
          expected = Key.new(:v6, :public, material)
          {:ok, key} = Paserk.parse(:k6, :secret_wrap, v["paserk"], opts)
          assert expected == key, v["name"]

          {:ok, paserk} = Paserk.build(:k6, :secret_wrap, key, opts)
          {:ok, key} = Paserk.parse(:k6, :secret_wrap, paserk, opts)
          assert expected == key, v["name"]
      end
    end)
  end

  test "k6.sid" do
    fetch_vectors("k6.sid")
    |> Enum.each(fn v ->
      case v["expect-fail"] do
        true ->
          try do
            material = load_material(v["key"])
            key = Key.new(:v6, :public, material)
            result = Paserk.build(:k6, :sid, key)
            assert {:ok, _} = result, v["name"]
          rescue
            ArgumentError -> nil
          end

        false ->
          material = load_material(v["key"])
          key = Key.new(:v6, :public, material)
          {:ok, paserk} = Paserk.build(:k6, :sid, key)
          assert paserk == v["paserk"], v["name"]
      end
    end)
  end

  defp fetch_vectors(kind) do
    path = File.cwd!() <> "/test/vectors/paserk/#{kind}.json"
    data = File.read!(path) |> :json.decode()

    Enum.map(data["tests"], fn test ->
      case test["paserk"] do
        :null -> Map.put(test, "paserk", <<>>)
        _ -> test
      end
    end)
    |> case do
      [] -> raise("no test vectors for kind #{kind}")
      v -> v
    end
  end

  defp load_material(key) do
    case String.starts_with?(key, "-----") do
      true -> Key.material_from_pem(key)
      false -> :binary.decode_hex(key)
    end
  end
end
