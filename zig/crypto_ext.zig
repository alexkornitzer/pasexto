const std = @import("std");
const argon2 = std.crypto.pwhash.argon2;
const Blake2b = std.crypto.hash.blake2.Blake2b;
const Curve25519 = std.crypto.ecc.Curve25519;
const Edwards25519 = std.crypto.ecc.Edwards25519;
const Hkdf = std.crypto.kdf.hkdf.Hkdf;
const P384 = std.crypto.ecc.P384;
const XChaCha20IEFT = std.crypto.stream.chacha.XChaCha20IETF;
const XChaCha20Poly1305 = std.crypto.aead.chacha_poly.XChaCha20Poly1305;

const erl = @import("erl");

fn crypto_one_time(env: ?*erl.ErlNifEnv, argc: c_int, argv: [*c]const erl.ERL_NIF_TERM) callconv(.c) erl.ERL_NIF_TERM {
    var data: erl.ErlNifBinary = undefined;
    var key: erl.ErlNifBinary = undefined;
    var iv: erl.ErlNifBinary = undefined;
    var text: erl.ERL_NIF_TERM = undefined;

    if (argc != 5) {
        return erl.enif_make_badarg(env);
    }
    if (erl.enif_inspect_binary(env, argv[1], &key) == 0) {
        return erl.enif_make_badarg(env);
    }
    if (erl.enif_inspect_binary(env, argv[2], &iv) == 0) {
        return erl.enif_make_badarg(env);
    }
    if (erl.enif_inspect_binary(env, argv[3], &data) == 0) {
        return erl.enif_make_badarg(env);
    }

    if (argv[0] == Atoms.XCHACHA20) {
        if (key.size != 32) {
            return erl.enif_make_badarg(env);
        }
        if (iv.size != 24) {
            return erl.enif_make_badarg(env);
        }
        const ptr = erl.enif_make_new_binary(env, data.size, &text);
        const in = data.data[0..data.size];
        const out = ptr[0..data.size];
        XChaCha20IEFT.xor(out, in, 0, key.data[0..32].*, iv.data[0..24].*);
        return text;
    }
    const reason = erl.enif_make_string(env, "Bad digest type", erl.ERL_NIF_LATIN1);
    const term = erl.enif_make_tuple2(env, Atoms.BADARG, reason);
    return erl.enif_raise_exception(env, term);
}

fn crypto_one_time_aead(env: ?*erl.ErlNifEnv, argc: c_int, argv: [*c]const erl.ERL_NIF_TERM) callconv(.c) erl.ERL_NIF_TERM {
    var aad: erl.ErlNifBinary = undefined;
    var data: erl.ErlNifBinary = undefined;
    var key: erl.ErlNifBinary = undefined;
    var iv: erl.ErlNifBinary = undefined;
    var text: erl.ERL_NIF_TERM = undefined;

    if (argc != 7) {
        return erl.enif_make_badarg(env);
    }
    if (erl.enif_inspect_binary(env, argv[1], &key) == 0) {
        return erl.enif_make_badarg(env);
    }
    if (erl.enif_inspect_binary(env, argv[2], &iv) == 0) {
        return erl.enif_make_badarg(env);
    }
    if (erl.enif_inspect_binary(env, argv[3], &data) == 0) {
        return erl.enif_make_badarg(env);
    }
    if (erl.enif_inspect_binary(env, argv[4], &aad) == 0) {
        return erl.enif_make_badarg(env);
    }

    if (argv[0] == Atoms.XCHACHA20_POLY1305) {
        if (argv[6] == Atoms.TRUE) {
            var tag: erl.ERL_NIF_TERM = undefined;
            const tag_ptr = erl.enif_make_new_binary(env, 16, &tag);
            const ptr = erl.enif_make_new_binary(env, data.size, &text);
            const in = data.data[0..data.size];
            const out = ptr[0..data.size];
            XChaCha20Poly1305.encrypt(out, tag_ptr[0..16], in, aad.data[0..aad.size], iv.data[0..24].*, key.data[0..32].*);
            return erl.enif_make_tuple2(env, text, tag);
        } else {
            var tag: erl.ErlNifBinary = undefined;
            if (erl.enif_inspect_binary(env, argv[5], &tag) == 0) {
                return erl.enif_make_badarg(env);
            }
            const ptr = erl.enif_make_new_binary(env, data.size, &text);
            const in = data.data[0..data.size];
            const out = ptr[0..data.size];
            if (XChaCha20Poly1305.decrypt(out, in, tag.data[0..16].*, aad.data[0..aad.size], iv.data[0..24].*, key.data[0..32].*)) |_| {
                return text;
            } else |_| {
                return Atoms.ERROR;
            }
        }
    }
    const reason = erl.enif_make_string(env, "Bad digest type", erl.ERL_NIF_LATIN1);
    const term = erl.enif_make_tuple2(env, Atoms.BADARG, reason);
    return erl.enif_raise_exception(env, term);
}

fn decompress_key(env: ?*erl.ErlNifEnv, argc: c_int, argv: [*c]const erl.ERL_NIF_TERM) callconv(.c) erl.ERL_NIF_TERM {
    var key: erl.ErlNifBinary = undefined;
    var sec1: erl.ERL_NIF_TERM = undefined;
    if (argc != 2) {
        return erl.enif_make_badarg(env);
    }
    if (erl.enif_inspect_binary(env, argv[1], &key) == 0) {
        return erl.enif_make_badarg(env);
    }
    if (argv[0] == Atoms.P384) {
        const ptr = erl.enif_make_new_binary(env, 97, &sec1);
        const p384 = P384.fromSec1(key.data[0..key.size]) catch return Atoms.ERROR;
        @memcpy(ptr, &p384.toUncompressedSec1());
        return sec1;
    }
    const reason = erl.enif_make_string(env, "Bad key type", erl.ERL_NIF_LATIN1);
    const term = erl.enif_make_tuple2(env, Atoms.BADARG, reason);
    return erl.enif_raise_exception(env, term);
}

fn ed25519_to_x25519(env: ?*erl.ErlNifEnv, argc: c_int, argv: [*c]const erl.ERL_NIF_TERM) callconv(.c) erl.ERL_NIF_TERM {
    var curve: erl.ErlNifBinary = undefined;
    var term: erl.ERL_NIF_TERM = undefined;
    if (argc != 1) {
        return erl.enif_make_badarg(env);
    }
    if (erl.enif_inspect_binary(env, argv[0], &curve) == 0) {
        return erl.enif_make_badarg(env);
    }
    if (curve.size != 32) {
        return erl.enif_make_badarg(env);
    }
    const ed = Edwards25519.fromBytes(curve.data[0..32].*) catch return Atoms.ERROR;
    const xc = Curve25519.fromEdwards25519(ed) catch return Atoms.ERROR;
    const ptr = erl.enif_make_new_binary(env, 32, &term);
    @memcpy(ptr, &xc.toBytes());
    return term;
}

fn hash(env: ?*erl.ErlNifEnv, argc: c_int, argv: [*c]const erl.ERL_NIF_TERM) callconv(.c) erl.ERL_NIF_TERM {
    var data: erl.ErlNifBinary = undefined;
    var head: erl.ERL_NIF_TERM = undefined;
    var tail: erl.ERL_NIF_TERM = undefined;

    if (argc != 3) {
        return erl.enif_make_badarg(env);
    }

    if (erl.enif_inspect_binary(env, argv[1], &data) == 0) {
        return erl.enif_make_badarg(env);
    }

    if (argv[0] == Atoms.BLAKE2B) {
        var arity: c_int = undefined;
        var tuple: [*]erl.ERL_NIF_TERM = undefined;
        var key: ?[]const u8 = null;
        var length: c_int = undefined;
        tail = argv[2];
        while (erl.enif_get_list_cell(env, tail, &head, &tail) == 1) {
            if (erl.enif_get_tuple(env, head, &arity, @ptrCast(&tuple)) == 0) {
                return erl.enif_make_badarg(env);
            }
            if (tuple[0] == Atoms.KEY) {
                var binary: erl.ErlNifBinary = undefined;
                if (erl.enif_inspect_binary(env, tuple[1], &binary) == 0) {
                    return erl.enif_make_badarg(env);
                }
                key = binary.data[0..binary.size];
            } else if (tuple[0] == Atoms.LENGTH) {
                if (erl.enif_get_int(env, tuple[1], &length) == 0) {
                    return erl.enif_make_badarg(env);
                }
            } else {
                const reason = erl.enif_make_string(env, "Bad option", erl.ERL_NIF_LATIN1);
                const term = erl.enif_make_tuple2(env, Atoms.BADARG, reason);
                return erl.enif_raise_exception(env, term);
            }
        }
        var digest: erl.ERL_NIF_TERM = undefined;
        switch (length) {
            24 => {
                const ptr = erl.enif_make_new_binary(env, 24, &digest);
                Blake2b(192).hash(data.data[0..data.size], ptr[0..24], .{ .key = key });
            },
            32 => {
                const ptr = erl.enif_make_new_binary(env, 32, &digest);
                Blake2b(256).hash(data.data[0..data.size], ptr[0..32], .{ .key = key });
            },
            33 => {
                const ptr = erl.enif_make_new_binary(env, 33, &digest);
                Blake2b(264).hash(data.data[0..data.size], ptr[0..33], .{ .key = key });
            },
            56 => {
                const ptr = erl.enif_make_new_binary(env, 56, &digest);
                Blake2b(448).hash(data.data[0..data.size], ptr[0..56], .{ .key = key });
            },
            else => {
                const reason = erl.enif_make_string(env, "Bad key size", erl.ERL_NIF_LATIN1);
                const term = erl.enif_make_tuple2(env, Atoms.BADARG, reason);
                return erl.enif_raise_exception(env, term);
            },
        }
        return digest;
    }
    const src = @src();
    return raise_exception(env, Atoms.BADARG, 0, "Bad digest type", src.file, src.line);
}

fn hkdf(env: ?*erl.ErlNifEnv, argc: c_int, argv: [*c]const erl.ERL_NIF_TERM) callconv(.c) erl.ERL_NIF_TERM {
    var ctx: erl.ErlNifBinary = undefined;
    var ikm: erl.ErlNifBinary = undefined;
    var salt: erl.ErlNifBinary = undefined;
    var text: erl.ERL_NIF_TERM = undefined;
    var keylen: c_uint = undefined;

    if (argc != 5) {
        return erl.enif_make_badarg(env);
    }

    if (erl.enif_inspect_binary(env, argv[1], &ikm) == 0) {
        return erl.enif_make_badarg(env);
    }
    if (erl.enif_inspect_binary(env, argv[2], &salt) == 0) {
        return erl.enif_make_badarg(env);
    }
    if (erl.enif_inspect_binary(env, argv[3], &ctx) == 0) {
        return erl.enif_make_badarg(env);
    }
    if (erl.enif_get_uint(env, argv[4], &keylen) == 0) {
        return erl.enif_make_badarg(env);
    }

    if (argv[0] == Atoms.SHA384) {
        const HkdfSha384 = Hkdf(std.crypto.auth.hmac.sha2.HmacSha384);
        const prk = HkdfSha384.extract(salt.data[0..salt.size], ikm.data[0..ikm.size]);
        const ptr = erl.enif_make_new_binary(env, keylen, &text);
        const out = ptr[0..keylen];
        HkdfSha384.expand(out, ctx.data[0..ctx.size], prk);
        return text;
    }
    const reason = erl.enif_make_string(env, "Bad digest type", erl.ERL_NIF_LATIN1);
    const term = erl.enif_make_tuple2(env, Atoms.BADARG, reason);
    return erl.enif_raise_exception(env, term);
}

fn kdf(env: ?*erl.ErlNifEnv, argc: c_int, argv: [*c]const erl.ERL_NIF_TERM) callconv(.c) erl.ERL_NIF_TERM {
    return erl.enif_schedule_nif(env, "kdf_dirty", erl.ERL_NIF_DIRTY_JOB_CPU_BOUND, kdf_dirty, argc, argv);
}

fn kdf_dirty(env: ?*erl.ErlNifEnv, argc: c_int, argv: [*c]const erl.ERL_NIF_TERM) callconv(.c) erl.ERL_NIF_TERM {
    var password: erl.ErlNifBinary = undefined;
    var salt: erl.ErlNifBinary = undefined;
    var head: erl.ERL_NIF_TERM = undefined;
    var tail: erl.ERL_NIF_TERM = undefined;

    if (argc != 5) {
        return erl.enif_make_badarg(env);
    }
    if (erl.enif_inspect_binary(env, argv[2], &password) == 0) {
        return erl.enif_make_badarg(env);
    }
    if (erl.enif_inspect_binary(env, argv[3], &salt) == 0) {
        return erl.enif_make_badarg(env);
    }

    if (argv[0] == Atoms.ARGON2) {
        if (argv[1] == Atoms.ARGON2ID) {
            var arity: c_int = undefined;
            var tuple: [*]erl.ERL_NIF_TERM = undefined;
            var memory_cost: c_long = 67_108_864 / 1_024;
            var parallelism_degree: c_int = 1;
            var secret: ?[]const u8 = null;
            var time_cost: c_int = 2;
            tail = argv[4];
            while (erl.enif_get_list_cell(env, tail, &head, &tail) == 1) {
                if (erl.enif_get_tuple(env, head, &arity, @ptrCast(&tuple)) == 0) {
                    return erl.enif_make_badarg(env);
                }
                if (tuple[0] == Atoms.MEMORY_COST) {
                    if (erl.enif_get_long(env, tuple[1], &memory_cost) == 0) {
                        return erl.enif_make_badarg(env);
                    }
                    memory_cost = @divFloor(memory_cost, 1_024);
                } else if (tuple[0] == Atoms.PARALLELISM_DEGREE) {
                    if (erl.enif_get_int(env, tuple[1], &parallelism_degree) == 0) {
                        return erl.enif_make_badarg(env);
                    }
                } else if (tuple[0] == Atoms.SECRET) {
                    var binary: erl.ErlNifBinary = undefined;
                    if (erl.enif_inspect_binary(env, tuple[1], &binary) == 0) {
                        return erl.enif_make_badarg(env);
                    }
                    secret = binary.data[0..binary.size];
                } else if (tuple[0] == Atoms.TIME_COST) {
                    if (erl.enif_get_int(env, tuple[1], &time_cost) == 0) {
                        return erl.enif_make_badarg(env);
                    }
                } else {
                    const reason = erl.enif_make_string(env, "Bad option", erl.ERL_NIF_LATIN1);
                    const term = erl.enif_make_tuple2(env, Atoms.BADARG, reason);
                    return erl.enif_raise_exception(env, term);
                }
            }
            var threaded: std.Io.Threaded = .init(std.heap.c_allocator, .{});
            var key: erl.ERL_NIF_TERM = undefined;
            const ptr = erl.enif_make_new_binary(env, 32, &key);
            argon2.kdf(std.heap.c_allocator, ptr[0..32], password.data[0..password.size], salt.data[0..salt.size], .{ .t = @intCast(time_cost), .m = @intCast(memory_cost), .p = @intCast(parallelism_degree), .secret = secret }, .argon2id, threaded.io()) catch return Atoms.ERROR;
            return key;
        }
        const src = @src();
        return raise_exception(env, Atoms.BADARG, 0, "Bad mode", src.file, src.line);
    }
    const src = @src();
    return raise_exception(env, Atoms.BADARG, 0, "Bad digest type", src.file, src.line);
}

fn raise_exception(env: ?*erl.ErlNifEnv, id: erl.ERL_NIF_TERM, argn: c_int, exp: [*c]const u8, file: [*c]const u8, line: u64) erl.ERL_NIF_TERM {
    var info: erl.ERL_NIF_TERM = undefined;
    var keys: [3]erl.ERL_NIF_TERM = undefined;
    var vals: [3]erl.ERL_NIF_TERM = undefined;
    keys[0] = erl.enif_make_atom(env, "c_file_name");
    vals[0] = erl.enif_make_string(env, file, erl.ERL_NIF_LATIN1);
    keys[1] = erl.enif_make_atom(env, "c_file_line_num");
    vals[1] = erl.enif_make_int(env, @intCast(line));
    keys[2] = erl.enif_make_atom(env, "c_function_arg_num");
    vals[2] = erl.enif_make_int(env, argn);
    if (erl.enif_make_map_from_arrays(env, @ptrCast(&keys), @ptrCast(&vals), 3, &info) == 0) {
        return erl.enif_make_badarg(env);
    }
    const reason = erl.enif_make_string(env, exp, erl.ERL_NIF_LATIN1);
    const exception = erl.enif_make_tuple3(env, id, info, reason);
    return erl.enif_raise_exception(env, exception);
}

const Atoms = struct {
    var ARGON2: erl.ERL_NIF_TERM = undefined;
    var ARGON2ID: erl.ERL_NIF_TERM = undefined;
    var BADARG: erl.ERL_NIF_TERM = undefined;
    var BLAKE2B: erl.ERL_NIF_TERM = undefined;
    var ERROR: erl.ERL_NIF_TERM = undefined;
    var KEY: erl.ERL_NIF_TERM = undefined;
    var LENGTH: erl.ERL_NIF_TERM = undefined;
    var MEMORY_COST: erl.ERL_NIF_TERM = undefined;
    var OK: erl.ERL_NIF_TERM = undefined;
    var PARALLELISM_DEGREE: erl.ERL_NIF_TERM = undefined;
    var P384: erl.ERL_NIF_TERM = undefined;
    var SECRET: erl.ERL_NIF_TERM = undefined;
    var SHA384: erl.ERL_NIF_TERM = undefined;
    var TIME_COST: erl.ERL_NIF_TERM = undefined;
    var TRUE: erl.ERL_NIF_TERM = undefined;
    var XCHACHA20: erl.ERL_NIF_TERM = undefined;
    var XCHACHA20_POLY1305: erl.ERL_NIF_TERM = undefined;
};

fn load(env: ?*erl.ErlNifEnv, _: [*c]?*anyopaque, _: erl.ERL_NIF_TERM) callconv(.c) c_int {
    Atoms.ARGON2 = erl.enif_make_atom(env, "argon2");
    Atoms.ARGON2ID = erl.enif_make_atom(env, "argon2id");
    Atoms.BADARG = erl.enif_make_atom(env, "badarg");
    Atoms.BLAKE2B = erl.enif_make_atom(env, "blake2b");
    Atoms.ERROR = erl.enif_make_atom(env, "error");
    Atoms.KEY = erl.enif_make_atom(env, "key");
    Atoms.LENGTH = erl.enif_make_atom(env, "length");
    Atoms.MEMORY_COST = erl.enif_make_atom(env, "memory_cost");
    Atoms.OK = erl.enif_make_atom(env, "ok");
    Atoms.PARALLELISM_DEGREE = erl.enif_make_atom(env, "parallelism_degree");
    Atoms.P384 = erl.enif_make_atom(env, "secp384r1");
    Atoms.SECRET = erl.enif_make_atom(env, "secret");
    Atoms.SHA384 = erl.enif_make_atom(env, "sha384");
    Atoms.TIME_COST = erl.enif_make_atom(env, "time_cost");
    Atoms.TRUE = erl.enif_make_atom(env, "true");
    Atoms.XCHACHA20 = erl.enif_make_atom(env, "xchacha20");
    Atoms.XCHACHA20_POLY1305 = erl.enif_make_atom(env, "xchacha20_poly1305");

    return 0;
}

var funcs = [_]erl.ErlNifFunc{ erl.ErlNifFunc{
    .name = "crypto_one_time",
    .arity = 5,
    .fptr = crypto_one_time,
    .flags = 0,
}, erl.ErlNifFunc{
    .name = "crypto_one_time_aead",
    .arity = 7,
    .fptr = crypto_one_time_aead,
    .flags = 0,
}, erl.ErlNifFunc{
    .name = "decompress_key",
    .arity = 2,
    .fptr = decompress_key,
    .flags = 0,
}, erl.ErlNifFunc{
    .name = "ed25519_to_x25519",
    .arity = 1,
    .fptr = ed25519_to_x25519,
    .flags = 0,
}, erl.ErlNifFunc{
    .name = "hash",
    .arity = 3,
    .fptr = hash,
    .flags = 0,
}, erl.ErlNifFunc{
    .name = "hkdf",
    .arity = 5,
    .fptr = hkdf,
    .flags = 0,
}, erl.ErlNifFunc{
    .name = "kdf",
    .arity = 5,
    .fptr = kdf,
    .flags = 0,
} };

var entry = erl.ErlNifEntry{
    .major = erl.ERL_NIF_MAJOR_VERSION,
    .minor = erl.ERL_NIF_MINOR_VERSION,
    .name = "crypto_ext",
    .num_of_funcs = funcs.len,
    .funcs = &funcs,
    .load = load,
    .reload = null,
    .upgrade = null,
    .unload = null,
    .vm_variant = erl.ERL_NIF_VM_VARIANT,
    .options = 1,
    .sizeof_ErlNifResourceTypeInit = @sizeOf(erl.ErlNifResourceTypeInit),
    .min_erts = erl.ERL_NIF_MIN_ERTS_VERSION,
};

export fn nif_init() *erl.ErlNifEntry {
    return &entry;
}
