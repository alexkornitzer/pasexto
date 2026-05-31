defmodule PasextoTest do
  use ExUnit.Case
  doctest Pasexto

  import Pasexto.Rules

  alias Pasexto
  alias Pasexto.Key
  alias Pasexto.Keyring

  describe("build/6") do
    test "builds a token" do
      claims = %{"foo" => "bar"}
      key = Key.new(:v4, :local, "00000000000000000000000000000000")
      opts = [defaults: [], rules: []]
      {:ok, token, ^claims} = Pasexto.build(:v4, :local, key, claims, "", opts)
      assert String.starts_with?(token, "v4.local.")
    end

    test "builds a token with footer" do
      claims = %{"foo" => "bar"}
      key = Key.new(:v4, :local, "00000000000000000000000000000000")
      opts = [defaults: [], rules: []]
      {:ok, token, ^claims} = Pasexto.build(:v4, :local, key, claims, "foobar", opts)
      assert String.starts_with?(token, "v4.local.")
      assert {:ok, "foobar"} == Pasexto.peek(:v4, :local, token, json: false)
    end

    test "builds a token with implicits" do
      claims = %{"foo" => "bar"}
      key = Key.new(:v4, :local, "00000000000000000000000000000000")
      opts = [defaults: [], rules: [], implicits: "secret"]
      {:ok, token, ^claims} = Pasexto.build(:v4, :local, key, claims, "", opts)
      assert String.starts_with?(token, "v4.local.")
    end

    test "builds a token with defaults" do
      claims = %{"foo" => "bar"}
      key = Key.new(:v4, :local, "00000000000000000000000000000000")
      {:ok, token, claims} = Pasexto.build(:v4, :local, key, claims, "")
      assert String.starts_with?(token, "v4.local.")
      assert Map.get(claims, "foo")
      assert Map.get(claims, "jti")
      assert Map.get(claims, "exp")
      assert Map.get(claims, "iat")
      assert Map.get(claims, "nbf")
    end

    test "builds a token using a keyring" do
      key = Key.new(:v4, :local, "00000000000000000000000000000000")
      keyring = Keyring.new(:v4, :local) |> Keyring.put("local", key)
      claims = %{"foo" => "bar"}
      footer = %{"kid" => "local"}
      opts = [defaults: [], rules: []]
      {:ok, token, ^claims} = Pasexto.build(:v4, :local, keyring, claims, footer, opts)
      assert String.starts_with?(token, "v4.local.")
    end

    test "sets defaults for missing claims" do
      claims = %{"foo" => "bar"}
      key = Key.new(:v4, :local, "00000000000000000000000000000000")
      opts = [defaults: [exp: "1990-01-01T00:00:00Z"], rules: [&validate_required(&1, [:exp])]]
      {:ok, token, claims} = Pasexto.build(:v4, :local, key, claims, "", opts)
      assert String.starts_with?(token, "v4.local.")
      assert Map.get(claims, "foo")
      assert Map.get(claims, "exp")
    end

    test "defaults don't overwrite claims" do
      claims = %{"foo" => "bar", "exp" => "1990-01-01T00:00:00Z"}
      key = Key.new(:v4, :local, "00000000000000000000000000000000")
      opts = [defaults: [exp: "invalid"], rules: [&validate_required(&1, [:exp])]]
      {:ok, token, ^claims} = Pasexto.build(:v4, :local, key, claims, "", opts)
      assert String.starts_with?(token, "v4.local.")
    end

    test "ensures required claims are met" do
      claims = %{"foo" => "bar"}
      key = Key.new(:v4, :local, "00000000000000000000000000000000")
      opts = [defaults: [], rules: [&validate_required(&1, [:foo])]]
      {:ok, token, ^claims} = Pasexto.build(:v4, :local, key, claims, "", opts)
      assert String.starts_with?(token, "v4.local.")
    end

    test "validates reserved claims" do
      claims = %{
        "aud" => 0,
        "exp" => "",
        "iat" => "",
        "iss" => 0,
        "jti" => 0,
        "nbf" => "",
        "sub" => 0
      }

      key = Key.new(:v4, :local, "00000000000000000000000000000000")

      assert {:error, {:invalid_claims, ["aud", "exp", "iat", "iss", "jti", "nbf", "sub"]}} ==
               Pasexto.build(:v4, :local, key, claims, "")
    end

    test "validates reserved footer claims" do
      claims = %{"foo" => "bar"}
      footer = %{"kid" => 0, "wpk" => 0}
      key = Key.new(:v4, :local, "00000000000000000000000000000000")

      assert {:error, {:invalid_footer_claims, ["kid", "wpk"]}} ==
               Pasexto.build(:v4, :local, key, claims, footer)
    end

    test "prevents deprecated protocols" do
      claims = %{"foo" => "bar"}
      key = Key.new(:v1, :local, "00000000000000000000000000000000")
      assert_raise ArgumentError, fn -> Pasexto.build(:v1, :local, key, claims, "") end
    end

    test "allows deprecated protocols if explicitly set" do
      claims = %{"foo" => "bar"}
      key = Key.new(:v1, :local, "00000000000000000000000000000000")
      opts = [defaults: [], deprecated: true, rules: []]
      {:ok, token, ^claims} = Pasexto.build(:v1, :local, key, claims, "", opts)
      assert String.starts_with?(token, "v1.local.")
    end

    test "raises if implicits are set for unsupported protocols" do
      claims = %{"foo" => "bar"}
      key = Key.new(:v1, :local, "00000000000000000000000000000000")
      opts = [defaults: [], deprecated: true, implicits: "", rules: []]
      assert_raise ArgumentError, fn -> Pasexto.build(:v1, :local, key, claims, "", opts) end
    end

    test "raises if the footer is not a binary or map" do
      claims = %{"foo" => "bar"}
      key = Key.new(:v4, :local, "00000000000000000000000000000000")
      assert_raise ArgumentError, fn -> Pasexto.build(:v4, :local, key, claims, []) end
    end

    test "raises if implicits are not a binary or map" do
      claims = %{"foo" => "bar"}
      key = Key.new(:v4, :local, "00000000000000000000000000000000")
      opts = [implicits: []]
      assert_raise ArgumentError, fn -> Pasexto.build(:v4, :local, key, claims, "", opts) end
    end
  end

  describe "parse/5" do
    test "parses a token" do
      token =
        "v4.local.MzW4GjAswoQfImgVKw7DfwFZN5-XJj8IXR03FXMFZqp561avYmoNq5id5EvL9eL-AvevRfdPMmsZOLTZyouF6VrvpwTFlwzLn47bR8Y"

      claims = %{"foo" => "bar"}
      key = Key.new(:v4, :local, "00000000000000000000000000000000")
      opts = [defaults: [], rules: []]
      assert {:ok, ^claims, ""} = Pasexto.parse(:v4, :local, key, token, opts)
    end

    test "parses a token with footer" do
      token =
        "v4.local.69CNHYsn_7viDozRVMMwjkMhu5f1_YWntPZsHmoQh_9YALnEvpbugF_Ps2OgAepSggjao_2M7hhkd0RLzmtiKDmJiIlTuKxytr1WHdY.Zm9vYmFy"

      claims = %{"foo" => "bar"}
      key = Key.new(:v4, :local, "00000000000000000000000000000000")
      opts = [defaults: [], json: false, rules: []]
      assert {:ok, ^claims, "foobar"} = Pasexto.parse(:v4, :local, key, token, opts)
    end

    test "parses a token with implicits" do
      token =
        "v4.local.tBqTyH6U36cTajDihdojnsfzqwZ0hf6S9JCeaRAkKw1CtOJWUZTlk6848ronCuPz_VekI1fL-dt3sVk0pirKud0zBCPrhiO6dS9g85I"

      claims = %{"foo" => "bar"}
      key = Key.new(:v4, :local, "00000000000000000000000000000000")
      opts = [defaults: [], rules: [], implicits: "secret"]
      assert {:ok, ^claims, ""} = Pasexto.parse(:v4, :local, key, token, opts)
    end

    test "parses a token using a keyring" do
      token =
        "v4.local.t1KaagrI4BDE3knEPsA8WcOQGg0WRoJM95sCD89Ef9-yWXtrHmag0GI1AvzKJLoW91ZRyRRisBOGj3W6yqZdUrnNZeb_-a3aDMHuAU8.eyJraWQiOiJsb2NhbCJ9"

      key = Key.new(:v4, :local, "00000000000000000000000000000000")
      keyring = Keyring.new(:v4, :local) |> Keyring.put("local", key)
      claims = %{"foo" => "bar"}
      footer = %{"kid" => "local"}
      opts = [defaults: [], rules: []]
      assert {:ok, ^claims, ^footer} = Pasexto.parse(:v4, :local, keyring, token, opts)
    end

    test "ensures required claims are met" do
      token =
        "v4.local.00Nyin9zAS4SuhjBCsTNnEEFf3aP7MWO3DYeFOrp9jk17XZgLSxMnvdo0F7_JYXNqaYSQr-Ym0UWcVmLFUrCQ1TnWDDGRjpbyzcboiA"

      claims = %{"foo" => "bar"}
      key = Key.new(:v4, :local, "00000000000000000000000000000000")
      opts = [defaults: [], rules: [&validate_required(&1, [:foo])]]
      assert {:ok, ^claims, ""} = Pasexto.parse(:v4, :local, key, token, opts)
    end

    test "validates reserved claims" do
      token =
        "v4.local.gsw9Blv51UczYeJrpw4z6F1qhwDtdAKm6PlIcwJSeC9o-6z03xSIl9R-uvTc0tTMZpi9u6pcW8BwAPhNYXZE1ESwAsbnDC0bGm1CsjMFTvwNJI-nFgW4Y4HhjK8gkcjMpT29NdMTQQv9-UHYp9faSMay5dNFYEiFcNerfA"

      key = Key.new(:v4, :local, "00000000000000000000000000000000")

      assert {:error, {:invalid_claims, ["aud", "exp", "iat", "iss", "jti", "nbf", "sub"]}} ==
               Pasexto.parse(:v4, :local, key, token)
    end

    test "prevents deprecated protocols" do
      token =
        "v1.local.vG6JTyfX5qczu9n9CHgnTCJmE62sLlpos91ShweiSmfyCZ9SvjyAsQRJCZVNE8sd3vZWnuyC5_lENOBHfuiU8DJOvml4PiK_9mTfd6QVwixkYqCRoOAd2r-8ai9Q"

      key = Key.new(:v1, :local, "00000000000000000000000000000000")
      assert_raise ArgumentError, fn -> Pasexto.parse(:v1, :local, key, token) end
    end

    test "allows deprecated protocols if explicitly set" do
      token =
        "v1.local.vG6JTyfX5qczu9n9CHgnTCJmE62sLlpos91ShweiSmfyCZ9SvjyAsQRJCZVNE8sd3vZWnuyC5_lENOBHfuiU8DJOvml4PiK_9mTfd6QVwixkYqCRoOAd2r-8ai9Q"

      claims = %{"foo" => "bar"}
      key = Key.new(:v1, :local, "00000000000000000000000000000000")
      opts = [defaults: [], deprecated: true, rules: []]
      assert {:ok, ^claims, ""} = Pasexto.parse(:v1, :local, key, token, opts)
    end

    test "raises if implicits are set for unsupported protocols" do
      claims = %{"foo" => "bar"}
      key = Key.new(:v1, :local, "00000000000000000000000000000000")
      opts = [defaults: [], deprecated: true, implicits: "", rules: []]
      assert_raise ArgumentError, fn -> Pasexto.build(:v1, :local, key, claims, "", opts) end
    end

    test "raises if implicits are not a binary or map" do
      token =
        "v4.local.tBqTyH6U36cTajDihdojnsfzqwZ0hf6S9JCeaRAkKw1CtOJWUZTlk6848ronCuPz_VekI1fL-dt3sVk0pirKud0zBCPrhiO6dS9g85I"

      key = Key.new(:v4, :local, "00000000000000000000000000000000")
      opts = [implicits: []]
      assert_raise ArgumentError, fn -> Pasexto.parse(:v4, :local, key, token, opts) end
    end
  end

  describe "peek/4" do
    test "returns a footer" do
      token =
        "v4.local.pfwkzNjAUkbjTnEc5QZj7QGrW5sOgfF-_M-A1se3ME_7cff7Uv3i_Uh7f39Tn_s6_yoVm6EUMM08bsTLHvRmEU7e.Zm9vYmFy"

      footer = "foobar"
      opts = [json: false]
      assert {:ok, ^footer} = Pasexto.peek(:v4, :local, token, opts)
    end

    test "returns footer claims" do
      token =
        "v4.local.PGVxIaaMIx2g_9Kv8z6vRF-5VZyl-ZSxDDQPkJOruGwsXxSgb5ZY7ukIFz4cs_CY00lQgpke3AOZr2k99eCxh_Y3.eyJmb28iOiJiYXIifQ"

      footer = %{"foo" => "bar"}
      assert {:ok, ^footer} = Pasexto.peek(:v4, :local, token)
    end

    test "fails to decode a footer with too much nesting" do
      token =
        "v4.local.AEi7yQAechDxC5i0ZnxxsR4-mOOFKCSmfnVqbaJzPuVqp25Ufpwtcf1lVadfkr03UBD15uUHfOGevbPeCAMpiDmX.eyJmb28iOnsiYmFyIjoiYmF6In19"

      assert {:error, {:invalid_footer_json, :depth, 2}} == Pasexto.peek(:v4, :local, token)
    end

    test "fails to decode a footer with too many keys" do
      token =
        "v4.local.NqiaD16U5ivIfVPCABlfqb3FzXndzPaco1R_HiE8padxCVfS-NDxl_40pTFAM-JHPPhtLZW53TJCgHc1Eq26XjvA.eyJmb28iOiJiYXIiLCJoZWxsbyI6IndvcmxkIn0"

      opts = [max_keys: 1]

      assert {:error, {:invalid_footer_json, :keys, 2}} =
               Pasexto.peek(:v4, :local, token, opts)
    end

    test "validates reserved footer claims" do
      token =
        "v4.local.bz3nsNYPcbvLPYGgX8iVOu8Cv7ic9DXMZvK8HC_bzL3XB47nH9W5zJVaM4YGHyaNfLLqdO4QIsthvs-y9p4lwGOR.eyJraWQiOjAsIndwayI6MH0"

      assert {:error, {:invalid_footer_claims, ["kid", "wpk"]}} = Pasexto.peek(:v4, :local, token)
    end
  end
end
