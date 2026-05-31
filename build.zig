const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const erts_include = b.run(&.{ "erl", "-noshell", "-eval", "io:format(\"~s\", [filename:join([lists:concat([code:root_dir(), \"/erts-\", erlang:system_info(version)]), \"include\"])]), init:stop(0)." });

    const translate_erl = b.addTranslateC(.{
        .root_source_file = b.path("zig/erl.h"),
        .target = target,
        .optimize = optimize,
    });

    translate_erl.addIncludePath(.{ .cwd_relative = erts_include });

    const libnif = b.addLibrary(.{
        .linkage = .dynamic,
        .name = "crypto_ext_nif",
        .root_module = b.createModule(.{
            .root_source_file = b.path("zig/crypto_ext.zig"),
            .optimize = optimize,
            .target = target,
            .imports = &.{
                .{
                    .name = "erl",
                    .module = translate_erl.createModule(),
                },
            },
        }),
        .version = null,
    });

    libnif.linker_allow_shlib_undefined = true;

    b.installArtifact(libnif);
}
