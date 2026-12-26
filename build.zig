const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const tls_mod = b.addModule("zig_tls", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const unit_tests = b.addTest(.{
        .root_module = tls_mod,
    });
    const run_unit_tests = b.addRunArtifact(unit_tests);
    const test_step = b.step("test", "Run offline pure-Zig TLS unit tests");
    test_step.dependOn(&run_unit_tests.step);

    const interop_mod = b.createModule(.{
        .root_source_file = b.path("tests/interop.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "zig_tls", .module = tls_mod },
        },
    });
    const interop_tests = b.addTest(.{
        .root_module = interop_mod,
    });
    const run_interop = b.addRunArtifact(interop_tests);
    const interop_step = b.step("test-interop", "Run OpenSSL 3 interoperability TLS tests");
    interop_step.dependOn(&run_interop.step);

    const check_step = b.step("check", "Compile module and all test suites without executing");
    check_step.dependOn(&unit_tests.step);
    check_step.dependOn(&interop_tests.step);
}
