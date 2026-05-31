defmodule Pasexto.UtilsTest do
  use ExUnit.Case, async: true

  alias Pasexto.Utils

  describe "pae/1" do
    test "successfully encodes" do
      assert <<0, 0, 0, 0, 0, 0, 0, 0>> == Utils.pae([])
      assert <<1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0>> == Utils.pae([""])
      assert <<1, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, "test">> == Utils.pae(["test"])
    end
  end

  describe "json_depth/1" do
    test "returns correct depth" do
      data = ""
      assert 0 == Utils.json_depth(data)
      data = "{}"
      assert 1 == Utils.json_depth(data)
      data = "{\"foo\": {\"bar\": \"b\\\"a\\\"z\"}}"
      assert 2 == Utils.json_depth(data)
    end
  end

  describe "json_key_count/1" do
    test "returns correct key count" do
      data = ""
      assert 0 == Utils.json_key_count(data)
      data = "{}"
      assert 0 == Utils.json_key_count(data)
      data = "{\"foo\": {\"bar\": \"b\\\"a\\\"z\"}}"
      assert 2 == Utils.json_key_count(data)
    end
  end
end
