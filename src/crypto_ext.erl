-module(crypto_ext).
-moduledoc false.
-export([
    crypto_one_time/5,
    crypto_one_time_aead/6, crypto_one_time_aead/7,
    decapsulate_key/3,
    decompress_key/2,
    ed25519_to_x25519/2,
    encapsulate_key/2,
    generate_key/3,
    hash/3,
    hkdf/5,
    kdf/5
]).
-nifs([
    crypto_one_time/5,
    crypto_one_time_aead/7,
    decapsulate_key/3,
    decompress_key/2,
    ed25519_to_x25519/1,
    encapsulate_key/2,
    generate_key_nif/3,
    hash/3,
    hkdf/5,
    kdf/5
]).
-on_load(init/0).

init() ->
    Path = filename:join(code:priv_dir(pasexto), "lib/libcrypto_ext_nif"),
    erlang:load_nif(Path, 0).

crypto_one_time(_Cipher, _Key, _IV, _Data, _FlagOrOptions) ->
    erlang:nif_error(nif_library_not_loaded).

crypto_one_time_aead(Cipher, Key, IV, InText, AAD, true) ->
    crypto_one_time_aead(Cipher, Key, IV, InText, AAD, 0, true).

crypto_one_time_aead(_Cipher, _Key, _IV, _InText, _AAD, _TagOrTagLength, _EncFlag) ->
    erlang:nif_error(nif_library_not_loaded).

decapsulate_key(_Type, _MyPrivKey, _EncapSecret) ->
    erlang:nif_error(nif_library_not_loaded).

decompress_key(_Type, _PublicKey) ->
    erlang:nif_error(nif_library_not_loaded).

ed25519_to_x25519(_Curve) ->
    erlang:nif_error(nif_library_not_loaded).

ed25519_to_x25519(public, Curve) ->
    ed25519_to_x25519(Curve);
ed25519_to_x25519(secret, Curve) when byte_size(Curve) == 32 ->
    <<Digest:32/binary, _:32/binary>> = crypto:hash(sha512, Curve),
    <<X:1/integer-unit:8, Y:30/binary, Z:1/integer-unit:8>> = Digest,
    X0 = X band 248,
    Z0 = Z band 127,
    Z1 = Z0 bor 64,
    <<X0:1/integer-unit:8, Y/binary, Z1:1/integer-unit:8>>.

encapsulate_key(_Type, _OthersPublicKey) ->
    erlang:nif_error(nif_library_not_loaded).

generate_key(Type, Params, PrivKeyIn) ->
    case erlang:system_info(otp_release) < "30" of
        true -> generate_key_nif(Type, Params, PrivKeyIn);
        false -> crypto:generate_key(Type, Params, PrivKeyIn)
    end.

generate_key_nif(_Type, _Params, _PrivKeyIn) ->
    erlang:nif_error(nif_library_not_loaded).

hash(_Type, _Data, _Options) ->
    erlang:nif_error(nif_library_not_loaded).

hkdf(_Digest, _IKM, _Salt, _Ctx, _KeyLen) ->
    erlang:nif_error(nif_library_not_loaded).

kdf(_Type, _Mode, _Password, _Salt, _Options) ->
    erlang:nif_error(nif_library_not_loaded).
