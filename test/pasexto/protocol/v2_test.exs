defmodule Pasexto.Protocol.V2Test do
  use ExUnit.Case, async: true

  import Support.Helpers

  alias Pasexto.Key
  alias Pasexto.Protocol.V2

  test "decrypt/3" do
    vectors = fetch_vectors("2-E-")

    Enum.each(vectors, fn v ->
      key = Key.new(:v2, :local, :binary.decode_hex(v["key"]))
      {:ok, payload} = V2.decrypt(key, v["token"], v["footer"])
      assert payload == v["payload"], v["name"]
    end)
  end

  test "encrypt/4" do
    vectors = fetch_vectors("2-E-")

    Enum.each(vectors, fn v ->
      key = Key.new(:v2, :local, :binary.decode_hex(v["key"]))
      nonce = :binary.decode_hex(v["nonce"])
      {:ok, token} = V2.encrypt(key, v["payload"], v["footer"], nonce)
      assert token == v["token"], v["name"]
    end)
  end

  test "sign/3" do
    vectors = fetch_vectors("2-S-")

    Enum.each(vectors, fn v ->
      pk = :binary.decode_hex(v["public-key"])
      <<sk::binary-size(byte_size(^pk)), ^pk::binary>> = :binary.decode_hex(v["secret-key"])
      key = Key.new(:v2, :public, {pk, sk})
      {:ok, token} = V2.sign(key, v["payload"], v["footer"])
      assert token == v["token"], v["name"]
    end)
  end

  test "verify/3" do
    vectors = fetch_vectors("2-S-")

    Enum.each(vectors, fn v ->
      pk = :binary.decode_hex(v["public-key"])
      key = Key.new(:v2, :public, {pk, nil})
      {:ok, payload} = V2.verify(key, v["token"], v["footer"])
      assert payload == v["payload"], v["name"]
    end)
  end

  test "failures" do
    vectors = fetch_vectors("2-F-")

    Enum.each(vectors, fn v ->
      case v["key"] do
        nil ->
          pk = :binary.decode_hex(v["public-key"])
          key = Key.new(:v2, :public, {pk, nil})
          result = V2.verify(key, v["token"], v["footer"])
          assert {:error, _} = result, v["name"]

        k ->
          key = Key.new(:v2, :local, :binary.decode_hex(k))
          result = V2.decrypt(key, v["token"], v["footer"])
          assert {:error, _} = result, v["name"]
      end
    end)
  end
end
