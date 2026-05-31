defmodule Pasexto.Protocol.V1Test do
  use ExUnit.Case, async: true

  import Support.Helpers

  alias Pasexto.Key
  alias Pasexto.Protocol.V1

  test "decrypt/3" do
    vectors = fetch_vectors("1-E-")

    Enum.each(vectors, fn v ->
      key = Key.new(:v1, :local, :binary.decode_hex(v["key"]))
      {:ok, payload} = V1.decrypt(key, v["token"], v["footer"])
      assert payload == v["payload"], v["name"]
    end)
  end

  test "encrypt/4" do
    vectors = fetch_vectors("1-E-")

    Enum.each(vectors, fn v ->
      key = Key.new(:v1, :local, :binary.decode_hex(v["key"]))
      nonce = :binary.decode_hex(v["nonce"])
      {:ok, token} = V1.encrypt(key, v["payload"], v["footer"], nonce)
      assert token == v["token"], v["name"]
    end)
  end

  test "sign/3" do
    vectors = fetch_vectors("1-S-")

    Enum.each(vectors, fn v ->
      material = Key.material_from_pem(v["secret-key"])
      key = Key.new(:v1, :public, material)
      {:ok, token} = V1.sign(key, v["payload"], v["footer"])
      {:ok, payload} = V1.verify(key, token, v["footer"])
      assert payload == v["payload"], v["name"]
    end)
  end

  test "verify/3" do
    vectors = fetch_vectors("1-S-")

    Enum.each(vectors, fn v ->
      material = Key.material_from_pem(v["public-key"])
      key = Key.new(:v1, :public, material)
      {:ok, payload} = V1.verify(key, v["token"], v["footer"])
      assert payload == v["payload"], v["name"]
    end)
  end

  test "failures" do
    vectors = fetch_vectors("1-F-")

    Enum.each(vectors, fn v ->
      case v["key"] do
        nil ->
          material = Key.material_from_pem(v["public-key"])
          key = Key.new(:v1, :public, material)
          result = V1.verify(key, v["token"], v["footer"])
          assert {:error, _} = result, v["name"]

        k ->
          key = Key.new(:v1, :local, :binary.decode_hex(k))
          result = V1.decrypt(key, v["token"], v["footer"])
          assert {:error, _} = result, v["name"]
      end
    end)
  end
end
