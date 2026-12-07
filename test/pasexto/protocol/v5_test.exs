defmodule Pasexto.Protocol.V5Test do
  use ExUnit.Case, async: true

  import Support.Helpers

  alias Pasexto.Key
  alias Pasexto.Protocol.V5

  test "decrypt/4" do
    vectors = fetch_vectors("5-E-")

    Enum.each(vectors, fn v ->
      key = Key.new(:v5, :local, :binary.decode_hex(v["key"]))
      {:ok, payload} = V5.decrypt(key, v["token"], v["footer"], v["implicit-assertion"])
      assert payload == v["payload"], v["name"]
    end)
  end

  test "encrypt/5" do
    vectors = fetch_vectors("5-E-")

    Enum.each(vectors, fn v ->
      key = Key.new(:v5, :local, :binary.decode_hex(v["key"]))
      nonce = :binary.decode_hex(v["nonce"])
      {:ok, token} = V5.encrypt(key, v["payload"], v["footer"], v["implicit-assertion"], nonce)
      assert token == v["token"], v["name"]
    end)
  end

  test "sign/4" do
    vectors = fetch_vectors("5-S-")

    Enum.each(vectors, fn v ->
      pk = :binary.decode_hex(v["public-key"])
      sk = :binary.decode_hex(v["secret-key"])
      key = Key.new(:v5, :public, {pk, sk})
      {:ok, token} = V5.sign(key, v["payload"], v["footer"], v["implicit-assertion"])
      key = Key.new(:v5, :public, {pk, nil})
      {:ok, payload} = V5.verify(key, token, v["footer"], v["implicit-assertion"])
      assert payload == v["payload"], v["name"]
    end)
  end

  test "verify/4" do
    vectors = fetch_vectors("5-S-")

    Enum.each(vectors, fn v ->
      pk = :binary.decode_hex(v["public-key"])
      key = Key.new(:v5, :public, {pk, nil})
      {:ok, payload} = V5.verify(key, v["token"], v["footer"], v["implicit-assertion"])
      assert payload == v["payload"], v["name"]
    end)
  end

  test "failures" do
    vectors = fetch_vectors("5-F-")

    Enum.each(vectors, fn v ->
      case v["key"] do
        nil ->
          pk = :binary.decode_hex(v["public-key"])
          key = Key.new(:v5, :public, {pk, nil})
          result = V5.verify(key, v["token"], v["footer"], v["implicit-assertion"])
          assert {:error, _} = result, v["name"]

        k ->
          key = Key.new(:v5, :local, :binary.decode_hex(k))
          result = V5.decrypt(key, v["token"], v["footer"], v["implicit-assertion"])
          assert {:error, _} = result, v["name"]
      end
    end)
  end
end
