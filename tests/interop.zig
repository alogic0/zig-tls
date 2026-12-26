//! OpenSSL 3 real-world interoperability test suite for `zig-tls`.
//!
//! Spawns ephemeral `openssl s_server` instances on loopback ports using freshly
//! generated keys and certificates in an isolated `/tmp/zig-tls-interop-<rand>`
//! workspace per test. Every spawned process and temporary directory is torn
//! down deterministically via `defer`.
const std = @import("std");
const tls = @import("zig_tls");

const Io = std.Io;
const Dir = Io.Dir;
const net = Io.net;
const Allocator = std.mem.Allocator;
const testing = std.testing;

const ca_ext =
    \\basicConstraints=critical,CA:TRUE
    \\keyUsage=critical,keyCertSign,cRLSign
    \\
;

const leaf_rsa_localhost_ext =
    \\basicConstraints=critical,CA:FALSE
    \\keyUsage=critical,digitalSignature,keyEncipherment
    \\extendedKeyUsage=serverAuth
    \\subjectAltName=DNS:localhost
    \\
;

const leaf_ecdsa_localhost_ext =
    \\basicConstraints=critical,CA:FALSE
    \\keyUsage=critical,digitalSignature
    \\extendedKeyUsage=serverAuth
    \\subjectAltName=DNS:localhost
    \\
;

const leaf_ip_loopback_ext =
    \\basicConstraints=critical,CA:FALSE
    \\keyUsage=critical,digitalSignature,keyEncipherment
    \\extendedKeyUsage=serverAuth
    \\subjectAltName=IP:127.0.0.1
    \\
;

const leaf_client_auth_only_ext =
    \\basicConstraints=critical,CA:FALSE
    \\keyUsage=critical,digitalSignature,keyEncipherment
    \\extendedKeyUsage=clientAuth
    \\subjectAltName=DNS:localhost
    \\
;

const non_ca_inter_ext =
    \\basicConstraints=critical,CA:FALSE
    \\keyUsage=critical,keyCertSign,digitalSignature
    \\
;

const KeyCert = struct {
    key_path: []const u8,
    cert_path: []const u8,
};

const TempWorkspace = struct {
    arena: std.heap.ArenaAllocator,
    io: Io,
    root_path: []const u8,
    serial_counter: u32 = 0x1000,

    fn init(gpa: Allocator, io: Io) !TempWorkspace {
        var arena = std.heap.ArenaAllocator.init(gpa);
        errdefer arena.deinit();

        const alloc = arena.allocator();
        var attempt: usize = 0;
        while (attempt < 8) : (attempt += 1) {
            var rand_int: u64 = undefined;
            io.random(@ptrCast(&rand_int));
            const hex_suffix = std.fmt.hex(rand_int);
            const dir_path = try std.fmt.allocPrint(alloc, "/tmp/zig-tls-interop-{s}", .{&hex_suffix});
            Dir.createDirAbsolute(io, dir_path, .default_dir) catch |err| switch (err) {
                error.PathAlreadyExists => continue,
                else => return err,
            };
            return .{
                .arena = arena,
                .io = io,
                .root_path = dir_path,
            };
        }
        return error.TempDirCreationFailed;
    }

    fn deinit(self: *TempWorkspace) void {
        Dir.cwd().deleteTree(self.io, self.root_path) catch {};
        self.arena.deinit();
    }

    fn path(self: *TempWorkspace, name: []const u8) ![]const u8 {
        return std.fmt.allocPrint(self.arena.allocator(), "{s}/{s}", .{ self.root_path, name });
    }

    fn nextSerial(self: *TempWorkspace) ![]const u8 {
        self.serial_counter += 1;
        return std.fmt.allocPrint(self.arena.allocator(), "0x{x}", .{self.serial_counter});
    }

    fn writeFile(self: *TempWorkspace, name: []const u8, contents: []const u8) ![]const u8 {
        const file_path = try self.path(name);
        try Dir.cwd().writeFile(self.io, .{
            .sub_path = file_path,
            .data = contents,
        });
        return file_path;
    }

    fn concatPem(self: *TempWorkspace, gpa: Allocator, dest_name: []const u8, src_paths: []const []const u8) ![]const u8 {
        var combined: std.ArrayList(u8) = .empty;
        defer combined.deinit(gpa);

        for (src_paths) |src_path| {
            const bytes = try Dir.cwd().readFileAlloc(self.io, src_path, gpa, .limited(1024 * 1024));
            defer gpa.free(bytes);
            try combined.appendSlice(gpa, bytes);
            if (bytes.len > 0 and bytes[bytes.len - 1] != '\n') {
                try combined.append(gpa, '\n');
            }
        }
        return self.writeFile(dest_name, combined.items);
    }
};

fn runOpenssl(gpa: Allocator, io: Io, argv: []const []const u8) !void {
    const res = try std.process.run(gpa, io, .{
        .argv = argv,
    });
    defer gpa.free(res.stdout);
    defer gpa.free(res.stderr);

    if (!res.term.success()) {
        std.debug.print("openssl command failed ({f}):\n{s}\n", .{ res.term, res.stderr });
        return error.OpenSslCommandFailed;
    }
}

fn generateRootCa(ws: *TempWorkspace, gpa: Allocator, prefix: []const u8, cn: []const u8) !KeyCert {
    const key_name = try std.fmt.allocPrint(ws.arena.allocator(), "{s}.key", .{prefix});
    const cert_name = try std.fmt.allocPrint(ws.arena.allocator(), "{s}.crt", .{prefix});
    const subj = try std.fmt.allocPrint(ws.arena.allocator(), "/CN={s}", .{cn});

    const key_path = try ws.path(key_name);
    const cert_path = try ws.path(cert_name);

    try runOpenssl(gpa, ws.io, &.{
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        key_path,
        "-out",
        cert_path,
        "-days",
        "2",
        "-subj",
        subj,
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    });

    return .{ .key_path = key_path, .cert_path = cert_path };
}

fn generateRsaSignedCert(
    ws: *TempWorkspace,
    gpa: Allocator,
    prefix: []const u8,
    bits: []const u8,
    cn: []const u8,
    issuer: KeyCert,
    ext_contents: []const u8,
) !KeyCert {
    const alloc = ws.arena.allocator();
    const key_path = try ws.path(try std.fmt.allocPrint(alloc, "{s}.key", .{prefix}));
    const csr_path = try ws.path(try std.fmt.allocPrint(alloc, "{s}.csr", .{prefix}));
    const cert_path = try ws.path(try std.fmt.allocPrint(alloc, "{s}.crt", .{prefix}));
    const ext_path = try ws.writeFile(try std.fmt.allocPrint(alloc, "{s}.ext", .{prefix}), ext_contents);
    const subj = try std.fmt.allocPrint(alloc, "/CN={s}", .{cn});
    const bits_opt = try std.fmt.allocPrint(alloc, "rsa_keygen_bits:{s}", .{bits});
    const serial = try ws.nextSerial();

    try runOpenssl(gpa, ws.io, &.{
        "openssl",
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        bits_opt,
        "-out",
        key_path,
    });
    try runOpenssl(gpa, ws.io, &.{
        "openssl",
        "req",
        "-new",
        "-key",
        key_path,
        "-out",
        csr_path,
        "-subj",
        subj,
    });
    try runOpenssl(gpa, ws.io, &.{
        "openssl",
        "x509",
        "-req",
        "-in",
        csr_path,
        "-CA",
        issuer.cert_path,
        "-CAkey",
        issuer.key_path,
        "-set_serial",
        serial,
        "-out",
        cert_path,
        "-days",
        "2",
        "-extfile",
        ext_path,
    });

    return .{ .key_path = key_path, .cert_path = cert_path };
}

fn generateEcdsaP256SignedCert(
    ws: *TempWorkspace,
    gpa: Allocator,
    prefix: []const u8,
    cn: []const u8,
    issuer: KeyCert,
    ext_contents: []const u8,
) !KeyCert {
    const alloc = ws.arena.allocator();
    const key_path = try ws.path(try std.fmt.allocPrint(alloc, "{s}.key", .{prefix}));
    const csr_path = try ws.path(try std.fmt.allocPrint(alloc, "{s}.csr", .{prefix}));
    const cert_path = try ws.path(try std.fmt.allocPrint(alloc, "{s}.crt", .{prefix}));
    const ext_path = try ws.writeFile(try std.fmt.allocPrint(alloc, "{s}.ext", .{prefix}), ext_contents);
    const subj = try std.fmt.allocPrint(alloc, "/CN={s}", .{cn});
    const serial = try ws.nextSerial();

    try runOpenssl(gpa, ws.io, &.{
        "openssl",
        "ecparam",
        "-name",
        "prime256v1",
        "-genkey",
        "-noout",
        "-out",
        key_path,
    });
    try runOpenssl(gpa, ws.io, &.{
        "openssl",
        "req",
        "-new",
        "-key",
        key_path,
        "-out",
        csr_path,
        "-subj",
        subj,
    });
    try runOpenssl(gpa, ws.io, &.{
        "openssl",
        "x509",
        "-req",
        "-in",
        csr_path,
        "-CA",
        issuer.cert_path,
        "-CAkey",
        issuer.key_path,
        "-set_serial",
        serial,
        "-out",
        cert_path,
        "-days",
        "2",
        "-extfile",
        ext_path,
    });

    return .{ .key_path = key_path, .cert_path = cert_path };
}

fn signExistingKeyAsCa(
    ws: *TempWorkspace,
    gpa: Allocator,
    prefix: []const u8,
    existing_key_path: []const u8,
    cn: []const u8,
    issuer: KeyCert,
) ![]const u8 {
    const alloc = ws.arena.allocator();
    const csr_path = try ws.path(try std.fmt.allocPrint(alloc, "{s}.csr", .{prefix}));
    const cert_path = try ws.path(try std.fmt.allocPrint(alloc, "{s}.crt", .{prefix}));
    const ext_path = try ws.writeFile(try std.fmt.allocPrint(alloc, "{s}.ext", .{prefix}), ca_ext);
    const subj = try std.fmt.allocPrint(alloc, "/CN={s}", .{cn});
    const serial = try ws.nextSerial();

    try runOpenssl(gpa, ws.io, &.{
        "openssl",
        "req",
        "-new",
        "-key",
        existing_key_path,
        "-out",
        csr_path,
        "-subj",
        subj,
    });
    try runOpenssl(gpa, ws.io, &.{
        "openssl",
        "x509",
        "-req",
        "-in",
        csr_path,
        "-CA",
        issuer.cert_path,
        "-CAkey",
        issuer.key_path,
        "-set_serial",
        serial,
        "-out",
        cert_path,
        "-days",
        "2",
        "-extfile",
        ext_path,
    });

    return cert_path;
}

fn pickFreeLoopbackPort(io: Io) !u16 {
    const bind_addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try bind_addr.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    return listener.socket.address.getPort();
}

const OpenSslServer = struct {
    child: std.process.Child,
    port: u16,

    const Options = struct {
        cert_path: []const u8,
        key_path: []const u8,
        cert_chain_path: ?[]const u8 = null,
        tls1_2_only: bool = false,
        alpn: ?[]const u8 = null,
        cipher: ?[]const u8 = null,
    };

    fn start(gpa: Allocator, io: Io, opts: Options) !OpenSslServer {
        var attempt: usize = 0;
        while (attempt < 3) : (attempt += 1) {
            const port = try pickFreeLoopbackPort(io);
            var accept_buf: [32]u8 = undefined;
            const accept_arg = try std.fmt.bufPrint(&accept_buf, "127.0.0.1:{d}", .{port});

            var argv: std.ArrayList([]const u8) = .empty;
            defer argv.deinit(gpa);

            try argv.appendSlice(gpa, &.{
                "openssl",
                "s_server",
                "-accept",
                accept_arg,
                "-cert",
                opts.cert_path,
                "-key",
                opts.key_path,
                "-rev",
            });
            if (opts.cert_chain_path) |chain_path| {
                try argv.appendSlice(gpa, &.{ "-cert_chain", chain_path });
            }
            if (opts.tls1_2_only) {
                try argv.append(gpa, "-tls1_2");
            }
            if (opts.alpn) |alpn_list| {
                try argv.appendSlice(gpa, &.{ "-alpn", alpn_list });
            }
            if (opts.cipher) |cipher_list| {
                try argv.appendSlice(gpa, &.{ "-cipher", cipher_list });
            }

            var child = try std.process.spawn(io, .{
                .argv = argv.items,
                .stdin = .ignore,
                .stdout = .pipe,
                .stderr = .pipe,
            });
            errdefer child.kill(io);

            var out_buf: [4096]u8 = undefined;
            var out_len: usize = 0;
            const deadline = Io.Clock.Timestamp.fromNow(io, .{
                .raw = .fromSeconds(5),
                .clock = .awake,
            });
            var ready = false;
            while (out_len < out_buf.len) {
                var iov: [1][]u8 = .{out_buf[out_len..]};
                const op_res = io.operateTimeout(.{ .file_read_streaming = .{
                    .file = child.stdout.?,
                    .data = &iov,
                } }, .{ .deadline = deadline }) catch |err| switch (err) {
                    error.Timeout => break,
                    else => return err,
                };
                const n = op_res.file_read_streaming catch |err| switch (err) {
                    error.EndOfStream => break,
                    else => return err,
                };
                if (n == 0) break;
                out_len += n;
                if (std.mem.find(u8, out_buf[0..out_len], "ACCEPT") != null) {
                    ready = true;
                    break;
                }
            }

            if (ready) {
                return .{
                    .child = child,
                    .port = port,
                };
            }

            var err_buf: [2048]u8 = undefined;
            var err_len: usize = 0;
            if (child.stderr) |stderr_file| {
                var err_iov: [1][]u8 = .{&err_buf};
                if (io.operateTimeout(.{ .file_read_streaming = .{
                    .file = stderr_file,
                    .data = &err_iov,
                } }, .{ .duration = .{
                    .raw = .fromMilliseconds(200),
                    .clock = .awake,
                } })) |op_res| {
                    if (op_res.file_read_streaming) |n| {
                        err_len = n;
                    } else |_| {}
                } else |_| {}
            }

            child.kill(io);

            if (attempt == 2) {
                std.debug.print(
                    "openssl s_server failed to reach ACCEPT on port {d}\nstdout:\n{s}\nstderr:\n{s}\n",
                    .{ port, out_buf[0..out_len], err_buf[0..err_len] },
                );
                return error.OpenSslServerFailedToStart;
            }
        }
        return error.OpenSslServerFailedToStart;
    }

    fn deinit(self: *OpenSslServer, io: Io) void {
        self.child.kill(io);
    }
};

const SessionInitOptions = @typeInfo(@TypeOf(tls.Session.init)).@"fn".param_types[3].?;

fn sessionPtr(slot: anytype) *tls.Session {
    return switch (@typeInfo(@TypeOf(slot.*))) {
        .pointer => slot.*,
        else => slot,
    };
}

fn deinitSession(session: *tls.Session, gpa: Allocator, io: Io) void {
    const param_types = @typeInfo(@TypeOf(tls.Session.deinit)).@"fn".param_types;
    switch (comptime param_types.len) {
        1 => session.deinit(),
        2 => {
            if (comptime param_types[1].? == Allocator) {
                session.deinit(gpa);
            } else {
                session.deinit(io);
            }
        },
        3 => {
            if (comptime param_types[1].? == Allocator) {
                session.deinit(gpa, io);
            } else {
                session.deinit(io, gpa);
            }
        },
        else => @compileError("unexpected Session.deinit arity"),
    }
}

fn sessionWriteAll(session: *tls.Session, io: Io, bytes: []const u8) !void {
    const param_types = @typeInfo(@TypeOf(tls.Session.writeAll)).@"fn".param_types;
    if (comptime param_types.len == 2) {
        try session.writeAll(bytes);
    } else {
        try session.writeAll(io, bytes);
    }
}

fn sessionFlush(session: *tls.Session, io: Io) !void {
    const param_types = @typeInfo(@TypeOf(tls.Session.flush)).@"fn".param_types;
    if (comptime param_types.len == 1) {
        try session.flush();
    } else {
        try session.flush(io);
    }
}

fn sessionRead(session: *tls.Session, io: Io, buf: []u8) !usize {
    const param_types = @typeInfo(@TypeOf(tls.Session.read)).@"fn".param_types;
    if (comptime param_types.len == 2) {
        return session.read(buf);
    } else {
        return session.read(io, buf);
    }
}

fn sessionCloseNotify(session: *tls.Session, io: Io) !void {
    const fn_info = @typeInfo(@TypeOf(tls.Session.closeNotify)).@"fn";
    const is_err_union = comptime @typeInfo(fn_info.return_type.?) == .error_union;

    if (comptime fn_info.param_types.len == 1) {
        if (is_err_union) {
            try session.closeNotify();
        } else {
            session.closeNotify();
        }
    } else {
        if (is_err_union) {
            try session.closeNotify(io);
        } else {
            session.closeNotify(io);
        }
    }
}

fn connectLoopback(io: Io, port: u16) !net.Stream {
    const addr: net.IpAddress = .{ .ip4 = .loopback(port) };
    return addr.connect(io, .{ .mode = .stream });
}

fn exchangeReversedLine(
    session: *tls.Session,
    io: Io,
    send_line: []const u8,
    expected_reversed_line: []const u8,
) !void {
    try sessionWriteAll(session, io, send_line);
    try sessionFlush(session, io);

    var resp_buf: [256]u8 = undefined;
    var total: usize = 0;
    while (total < resp_buf.len) {
        const n = sessionRead(session, io, resp_buf[total..]) catch |err| switch (err) {
            error.EndOfStream => break,
            else => return err,
        };
        if (n == 0) break;
        total += n;
        if (std.mem.findScalar(u8, resp_buf[0..total], '\n') != null) break;
    }

    try testing.expectEqualStrings(expected_reversed_line, resp_buf[0..total]);
}

fn expectHandshakeFailure(
    gpa: Allocator,
    io: Io,
    port: u16,
    options: SessionInitOptions,
    expected_err: ?anyerror,
) !void {
    const stream = try connectLoopback(io, port);
    defer stream.close(io);

    if (tls.Session.init(gpa, io, stream, options)) |session_val| {
        var slot = session_val;
        deinitSession(sessionPtr(&slot), gpa, io);
        return error.TestExpectedError;
    } else |err| {
        if (expected_err) |exp| {
            const actual: anyerror = err;
            if (actual != exp) {
                std.debug.print("expected error.{s}, found error.{s}\n", .{
                    @errorName(exp),
                    @errorName(actual),
                });
                return error.TestUnexpectedError;
            }
        }
    }
}

fn expectHandshakeFailureOneOf(
    gpa: Allocator,
    io: Io,
    port: u16,
    options: SessionInitOptions,
    accepted_errs: []const anyerror,
) !void {
    const stream = try connectLoopback(io, port);
    defer stream.close(io);

    if (tls.Session.init(gpa, io, stream, options)) |session_val| {
        var slot = session_val;
        deinitSession(sessionPtr(&slot), gpa, io);
        return error.TestExpectedError;
    } else |err| {
        const actual: anyerror = err;
        for (accepted_errs) |accepted| {
            if (actual == accepted) return;
        }
        std.debug.print("unexpected handshake error: error.{s}\n", .{@errorName(actual)});
        return error.TestUnexpectedError;
    }
}

fn stallingPeer(io: Io, listener: *net.Server) Io.Cancelable!void {
    var accepted = listener.accept(io) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return,
    };
    defer accepted.close(io);

    // Hold the accepted TCP connection open without transmitting any bytes until canceled.
    try io.sleep(.fromSeconds(30), .awake);
}

fn handshakeStallingTask(
    gpa: Allocator,
    io: Io,
    stream: net.Stream,
    trust: *tls.TrustStore,
) anyerror!void {
    const prev = io.swapCancelProtection(.unblocked);
    defer _ = io.swapCancelProtection(prev);

    var slot = try tls.Session.init(gpa, io, stream, .{
        .host = "localhost",
        .trust = trust,
        .policy = tls.x509.Policy{},
    });
    defer deinitSession(sessionPtr(&slot), gpa, io);
}

fn sleepDeadlineTask(io: Io, duration: Io.Duration) Io.Cancelable!void {
    try io.sleep(duration, .awake);
}

test "interop 01: TLS 1.3 + RSA-2048 + DNS SAN (localhost)" {
    const gpa = testing.allocator;
    const io = testing.io;

    var ws = try TempWorkspace.init(gpa, io);
    defer ws.deinit();

    const root_ca = try generateRootCa(&ws, gpa, "root", "TestRootCA");
    const leaf = try generateRsaSignedCert(&ws, gpa, "rsa_leaf", "2048", "localhost", root_ca, leaf_rsa_localhost_ext);

    var trust = try tls.TrustStore.fromFile(gpa, io, root_ca.cert_path);
    defer trust.deinit(gpa);

    var server = try OpenSslServer.start(gpa, io, .{
        .cert_path = leaf.cert_path,
        .key_path = leaf.key_path,
    });
    defer server.deinit(io);

    const stream = try connectLoopback(io, server.port);
    defer stream.close(io);

    var session_slot = try tls.Session.init(gpa, io, stream, .{
        .host = "localhost",
        .trust = &trust,
        .policy = tls.x509.Policy{},
    });
    const session = sessionPtr(&session_slot);
    defer deinitSession(session, gpa, io);

    try testing.expectEqual(.tls_1_3, session.protocolVersion());
    try exchangeReversedLine(session, io, "hello-tls13-rsa\n", "asr-31slt-olleh\n");
    try sessionCloseNotify(session, io);
}

test "interop 02: TLS 1.3 + ECDSA P-256 + DNS SAN (localhost)" {
    const gpa = testing.allocator;
    const io = testing.io;

    var ws = try TempWorkspace.init(gpa, io);
    defer ws.deinit();

    const root_ca = try generateRootCa(&ws, gpa, "root", "TestRootCA");
    const leaf = try generateEcdsaP256SignedCert(&ws, gpa, "ec_leaf", "localhost", root_ca, leaf_ecdsa_localhost_ext);

    var trust = try tls.TrustStore.fromFile(gpa, io, root_ca.cert_path);
    defer trust.deinit(gpa);

    var server = try OpenSslServer.start(gpa, io, .{
        .cert_path = leaf.cert_path,
        .key_path = leaf.key_path,
    });
    defer server.deinit(io);

    const stream = try connectLoopback(io, server.port);
    defer stream.close(io);

    var session_slot = try tls.Session.init(gpa, io, stream, .{
        .host = "localhost",
        .trust = &trust,
        .policy = tls.x509.Policy{},
    });
    const session = sessionPtr(&session_slot);
    defer deinitSession(session, gpa, io);

    try testing.expectEqual(.tls_1_3, session.protocolVersion());
    try exchangeReversedLine(session, io, "hello-tls13-ecdsa\n", "asdce-31slt-olleh\n");
    try sessionCloseNotify(session, io);
}

test "interop 03: TLS 1.2 + RSA-2048" {
    const gpa = testing.allocator;
    const io = testing.io;

    var ws = try TempWorkspace.init(gpa, io);
    defer ws.deinit();

    const root_ca = try generateRootCa(&ws, gpa, "root", "TestRootCA");
    const leaf = try generateRsaSignedCert(&ws, gpa, "rsa12_leaf", "2048", "localhost", root_ca, leaf_rsa_localhost_ext);

    var trust = try tls.TrustStore.fromFile(gpa, io, root_ca.cert_path);
    defer trust.deinit(gpa);

    var server = try OpenSslServer.start(gpa, io, .{
        .cert_path = leaf.cert_path,
        .key_path = leaf.key_path,
        .tls1_2_only = true,
    });
    defer server.deinit(io);

    const stream = try connectLoopback(io, server.port);
    defer stream.close(io);

    var session_slot = try tls.Session.init(gpa, io, stream, .{
        .host = "localhost",
        .trust = &trust,
        .policy = tls.x509.Policy{},
    });
    const session = sessionPtr(&session_slot);
    defer deinitSession(session, gpa, io);

    try testing.expectEqual(.tls_1_2, session.protocolVersion());
    try exchangeReversedLine(session, io, "hello-tls12-rsa\n", "asr-21slt-olleh\n");
    try sessionCloseNotify(session, io);
}

test "interop 04: TLS 1.2 + ECDSA P-256" {
    const gpa = testing.allocator;
    const io = testing.io;

    var ws = try TempWorkspace.init(gpa, io);
    defer ws.deinit();

    const root_ca = try generateRootCa(&ws, gpa, "root", "TestRootCA");
    const leaf = try generateEcdsaP256SignedCert(&ws, gpa, "ec12_leaf", "localhost", root_ca, leaf_ecdsa_localhost_ext);

    var trust = try tls.TrustStore.fromFile(gpa, io, root_ca.cert_path);
    defer trust.deinit(gpa);

    var server = try OpenSslServer.start(gpa, io, .{
        .cert_path = leaf.cert_path,
        .key_path = leaf.key_path,
        .tls1_2_only = true,
    });
    defer server.deinit(io);

    const stream = try connectLoopback(io, server.port);
    defer stream.close(io);

    var session_slot = try tls.Session.init(gpa, io, stream, .{
        .host = "localhost",
        .trust = &trust,
        .policy = tls.x509.Policy{},
    });
    const session = sessionPtr(&session_slot);
    defer deinitSession(session, gpa, io);

    try testing.expectEqual(.tls_1_2, session.protocolVersion());
    try exchangeReversedLine(session, io, "hello-tls12-ecdsa\n", "asdce-21slt-olleh\n");
    try sessionCloseNotify(session, io);
}

test "interop 05: IP SAN (127.0.0.1)" {
    const gpa = testing.allocator;
    const io = testing.io;

    var ws = try TempWorkspace.init(gpa, io);
    defer ws.deinit();

    const root_ca = try generateRootCa(&ws, gpa, "root", "TestRootCA");
    const leaf = try generateRsaSignedCert(&ws, gpa, "ip_leaf", "2048", "127.0.0.1", root_ca, leaf_ip_loopback_ext);

    var trust = try tls.TrustStore.fromFile(gpa, io, root_ca.cert_path);
    defer trust.deinit(gpa);

    var server = try OpenSslServer.start(gpa, io, .{
        .cert_path = leaf.cert_path,
        .key_path = leaf.key_path,
    });
    defer server.deinit(io);

    const stream = try connectLoopback(io, server.port);
    defer stream.close(io);

    var session_slot = try tls.Session.init(gpa, io, stream, .{
        .host = "127.0.0.1",
        .trust = &trust,
        .policy = tls.x509.Policy{},
    });
    const session = sessionPtr(&session_slot);
    defer deinitSession(session, gpa, io);

    try exchangeReversedLine(session, io, "hello-ip-san\n", "nas-pi-olleh\n");
    try sessionCloseNotify(session, io);
}

test "interop 06: ALPN negotiation (match, mismatch rejection, and absent server ALPN)" {
    const gpa = testing.allocator;
    const io = testing.io;

    var ws = try TempWorkspace.init(gpa, io);
    defer ws.deinit();

    const root_ca = try generateRootCa(&ws, gpa, "root", "TestRootCA");
    const leaf = try generateEcdsaP256SignedCert(&ws, gpa, "alpn_leaf", "localhost", root_ca, leaf_ecdsa_localhost_ext);

    var trust = try tls.TrustStore.fromFile(gpa, io, root_ca.cert_path);
    defer trust.deinit(gpa);

    const offer_http1 = [_][]const u8{"http/1.1"};
    const offer_h2 = [_][]const u8{"h2"};

    // 6a & 6b: server advertises ALPN "http/1.1".
    {
        var server = try OpenSslServer.start(gpa, io, .{
            .cert_path = leaf.cert_path,
            .key_path = leaf.key_path,
            .alpn = "http/1.1",
        });
        defer server.deinit(io);

        // Matching ALPN succeeds and reports "http/1.1".
        {
            const stream = try connectLoopback(io, server.port);
            defer stream.close(io);

            var session_slot = try tls.Session.init(gpa, io, stream, .{
                .host = "localhost",
                .trust = &trust,
                .alpn_protocols = &offer_http1,
                .policy = tls.x509.Policy{},
            });
            const session = sessionPtr(&session_slot);
            defer deinitSession(session, gpa, io);

            const negotiated = session.negotiatedAlpn() orelse return error.ExpectedNegotiatedAlpn;
            try testing.expectEqualStrings("http/1.1", negotiated);
            try exchangeReversedLine(session, io, "hello-alpn\n", "npla-olleh\n");
            try sessionCloseNotify(session, io);
        }

        // Disjoint ALPN ("h2" vs server "http/1.1"): OpenSSL 3 sends fatal no_application_protocol alert.
        try expectHandshakeFailure(gpa, io, server.port, .{
            .host = "localhost",
            .trust = &trust,
            .alpn_protocols = &offer_h2,
            .policy = tls.x509.Policy{},
        }, null);
    }

    // 6c: server does not advertise ALPN; client offer succeeds with null negotiated protocol.
    {
        var server = try OpenSslServer.start(gpa, io, .{
            .cert_path = leaf.cert_path,
            .key_path = leaf.key_path,
        });
        defer server.deinit(io);

        const stream = try connectLoopback(io, server.port);
        defer stream.close(io);

        var session_slot = try tls.Session.init(gpa, io, stream, .{
            .host = "localhost",
            .trust = &trust,
            .alpn_protocols = &offer_http1,
            .policy = tls.x509.Policy{},
        });
        const session = sessionPtr(&session_slot);
        defer deinitSession(session, gpa, io);

        try testing.expectEqual(@as(?[]const u8, null), session.negotiatedAlpn());
        try exchangeReversedLine(session, io, "hello-no-alpn\n", "npla-on-olleh\n");
        try sessionCloseNotify(session, io);
    }
}

test "interop 07: wrong CA rejected" {
    const gpa = testing.allocator;
    const io = testing.io;

    var ws = try TempWorkspace.init(gpa, io);
    defer ws.deinit();

    const server_ca = try generateRootCa(&ws, gpa, "server_root", "ServerRootCA");
    const other_ca = try generateRootCa(&ws, gpa, "other_root", "OtherRootCA");
    const leaf = try generateRsaSignedCert(&ws, gpa, "leaf", "2048", "localhost", server_ca, leaf_rsa_localhost_ext);

    var wrong_trust = try tls.TrustStore.fromFile(gpa, io, other_ca.cert_path);
    defer wrong_trust.deinit(gpa);

    var server = try OpenSslServer.start(gpa, io, .{
        .cert_path = leaf.cert_path,
        .key_path = leaf.key_path,
    });
    defer server.deinit(io);

    try expectHandshakeFailure(gpa, io, server.port, .{
        .host = "localhost",
        .trust = &wrong_trust,
        .policy = tls.x509.Policy{},
    }, null);
}

test "interop 08: wrong hostname rejected with CertificateHostMismatch" {
    const gpa = testing.allocator;
    const io = testing.io;

    var ws = try TempWorkspace.init(gpa, io);
    defer ws.deinit();

    const root_ca = try generateRootCa(&ws, gpa, "root", "TestRootCA");
    const leaf = try generateRsaSignedCert(&ws, gpa, "leaf", "2048", "localhost", root_ca, leaf_rsa_localhost_ext);

    var trust = try tls.TrustStore.fromFile(gpa, io, root_ca.cert_path);
    defer trust.deinit(gpa);

    var server = try OpenSslServer.start(gpa, io, .{
        .cert_path = leaf.cert_path,
        .key_path = leaf.key_path,
    });
    defer server.deinit(io);

    try expectHandshakeFailure(gpa, io, server.port, .{
        .host = "wrong.example.test",
        .trust = &trust,
        .policy = tls.x509.Policy{},
    }, error.CertificateHostMismatch);
}

test "interop 09: weak RSA-1024 cert rejected with CertificateWeakRsaKey" {
    const gpa = testing.allocator;
    const io = testing.io;

    var ws = try TempWorkspace.init(gpa, io);
    defer ws.deinit();

    const root_ca = try generateRootCa(&ws, gpa, "root", "TestRootCA");
    const weak_leaf = try generateRsaSignedCert(&ws, gpa, "rsa1024_leaf", "1024", "localhost", root_ca, leaf_rsa_localhost_ext);

    var trust = try tls.TrustStore.fromFile(gpa, io, root_ca.cert_path);
    defer trust.deinit(gpa);

    var server = try OpenSslServer.start(gpa, io, .{
        .cert_path = weak_leaf.cert_path,
        .key_path = weak_leaf.key_path,
        .cipher = "DEFAULT:@SECLEVEL=0",
    });
    defer server.deinit(io);

    try expectHandshakeFailure(gpa, io, server.port, .{
        .host = "localhost",
        .trust = &trust,
        .policy = tls.x509.Policy{},
    }, error.CertificateWeakRsaKey);
}

test "interop 10: non-CA intermediate rejected" {
    const gpa = testing.allocator;
    const io = testing.io;

    var ws = try TempWorkspace.init(gpa, io);
    defer ws.deinit();

    const root_ca = try generateRootCa(&ws, gpa, "root", "TestRootCA");
    const non_ca_inter = try generateRsaSignedCert(&ws, gpa, "nonca_inter", "2048", "NonCAInter", root_ca, non_ca_inter_ext);
    const leaf = try generateRsaSignedCert(&ws, gpa, "nonca_leaf", "2048", "localhost", non_ca_inter, leaf_rsa_localhost_ext);

    var trust = try tls.TrustStore.fromFile(gpa, io, root_ca.cert_path);
    defer trust.deinit(gpa);

    var server = try OpenSslServer.start(gpa, io, .{
        .cert_path = leaf.cert_path,
        .key_path = leaf.key_path,
        .cert_chain_path = non_ca_inter.cert_path,
    });
    defer server.deinit(io);

    try expectHandshakeFailureOneOf(gpa, io, server.port, .{
        .host = "localhost",
        .trust = &trust,
        .policy = tls.x509.Policy{},
    }, &.{
        error.CertificateNotCa,
        error.TlsCertificateNotVerified,
    });
}

test "interop 11: wrong EKU (clientAuth) rejected with CertificateInvalidExtendedKeyUsage" {
    const gpa = testing.allocator;
    const io = testing.io;

    var ws = try TempWorkspace.init(gpa, io);
    defer ws.deinit();

    const root_ca = try generateRootCa(&ws, gpa, "root", "TestRootCA");
    const bad_eku_leaf = try generateRsaSignedCert(&ws, gpa, "eku_leaf", "2048", "localhost", root_ca, leaf_client_auth_only_ext);

    var trust = try tls.TrustStore.fromFile(gpa, io, root_ca.cert_path);
    defer trust.deinit(gpa);

    var server = try OpenSslServer.start(gpa, io, .{
        .cert_path = bad_eku_leaf.cert_path,
        .key_path = bad_eku_leaf.key_path,
    });
    defer server.deinit(io);

    try expectHandshakeFailure(gpa, io, server.port, .{
        .host = "localhost",
        .trust = &trust,
        .policy = tls.x509.Policy{},
    }, error.CertificateInvalidExtendedKeyUsage);
}

test "interop 12: out-of-order 3-tier chain and TRUSTED_FIRST chains" {
    const gpa = testing.allocator;
    const io = testing.io;

    var ws = try TempWorkspace.init(gpa, io);
    defer ws.deinit();

    const root_ca = try generateRootCa(&ws, gpa, "root", "TestRootCA");

    // 12a: 3-tier chain RootCA -> Inter1 -> Inter2 -> Leaf, served both out-of-order and in-order.
    {
        const inter1 = try generateRsaSignedCert(&ws, gpa, "inter1", "2048", "Inter1", root_ca, ca_ext);
        const inter2 = try generateRsaSignedCert(&ws, gpa, "inter2", "2048", "Inter2", inter1, ca_ext);
        const leaf = try generateRsaSignedCert(&ws, gpa, "chain_leaf", "2048", "localhost", inter2, leaf_rsa_localhost_ext);

        const ooo_chain_path = try ws.concatPem(gpa, "ooo_chain.pem", &.{ inter1.cert_path, inter2.cert_path });
        const ordered_chain_path = try ws.concatPem(gpa, "ordered_chain.pem", &.{ inter2.cert_path, inter1.cert_path });

        var trust = try tls.TrustStore.fromFile(gpa, io, root_ca.cert_path);
        defer trust.deinit(gpa);

        // Out-of-order intermediates: wire sends [Leaf, Inter1, Inter2].
        {
            var server = try OpenSslServer.start(gpa, io, .{
                .cert_path = leaf.cert_path,
                .key_path = leaf.key_path,
                .cert_chain_path = ooo_chain_path,
            });
            defer server.deinit(io);

            const stream = try connectLoopback(io, server.port);
            defer stream.close(io);

            var session_slot = try tls.Session.init(gpa, io, stream, .{
                .host = "localhost",
                .trust = &trust,
                .policy = tls.x509.Policy{},
            });
            const session = sessionPtr(&session_slot);
            defer deinitSession(session, gpa, io);

            try exchangeReversedLine(session, io, "hello-chain-ooo\n", "ooo-niahc-olleh\n");
            try sessionCloseNotify(session, io);
        }

        // Standard order intermediates: wire sends [Leaf, Inter2, Inter1].
        {
            var server = try OpenSslServer.start(gpa, io, .{
                .cert_path = leaf.cert_path,
                .key_path = leaf.key_path,
                .cert_chain_path = ordered_chain_path,
            });
            defer server.deinit(io);

            const stream = try connectLoopback(io, server.port);
            defer stream.close(io);

            var session_slot = try tls.Session.init(gpa, io, stream, .{
                .host = "localhost",
                .trust = &trust,
                .policy = tls.x509.Policy{},
            });
            const session = sessionPtr(&session_slot);
            defer deinitSession(session, gpa, io);

            try exchangeReversedLine(session, io, "hello-chain-ord\n", "dro-niahc-olleh\n");
            try sessionCloseNotify(session, io);
        }
    }

    // 12b: Cross-signed TRUSTED_FIRST chain:
    // Wire sends [CrossLeaf, CrossInter, CrossSignedRootCA, UntrustedRootCA].
    // Client trusts only self-signed RootCA; TRUSTED_FIRST resolves CrossInter -> RootCA
    // before following the untrusted cross-signed tail.
    {
        const untrusted_root = try generateRootCa(&ws, gpa, "untrusted_root", "UntrustedRootCA");
        const cross_signed_root_path = try signExistingKeyAsCa(&ws, gpa, "cross_root", root_ca.key_path, "TestRootCA", untrusted_root);
        const cross_inter = try generateRsaSignedCert(&ws, gpa, "cross_inter", "2048", "CrossInter", root_ca, ca_ext);
        const cross_leaf = try generateRsaSignedCert(&ws, gpa, "cross_leaf", "2048", "localhost", cross_inter, leaf_rsa_localhost_ext);

        const cross_chain_path = try ws.concatPem(gpa, "cross_chain.pem", &.{
            cross_inter.cert_path,
            cross_signed_root_path,
            untrusted_root.cert_path,
        });

        var trust = try tls.TrustStore.fromFile(gpa, io, root_ca.cert_path);
        defer trust.deinit(gpa);

        var server = try OpenSslServer.start(gpa, io, .{
            .cert_path = cross_leaf.cert_path,
            .key_path = cross_leaf.key_path,
            .cert_chain_path = cross_chain_path,
        });
        defer server.deinit(io);

        const stream = try connectLoopback(io, server.port);
        defer stream.close(io);

        var session_slot = try tls.Session.init(gpa, io, stream, .{
            .host = "localhost",
            .trust = &trust,
            .policy = tls.x509.Policy{},
        });
        const session = sessionPtr(&session_slot);
        defer deinitSession(session, gpa, io);

        try exchangeReversedLine(session, io, "hello-cross-tf\n", "ft-ssorc-olleh\n");
        try sessionCloseNotify(session, io);
    }

    // 12c: Trusted intermediate followed by an untrusted trailing cert:
    // Wire sends [Leaf, TrustedInter, UntrustedTailRoot].
    // Client trusts TrustedInter directly; TRUSTED_FIRST terminates at TrustedInter.
    {
        const untrusted_tail_root = try generateRootCa(&ws, gpa, "untrusted_tail", "UntrustedTailRootCA");
        const trusted_inter = try generateRsaSignedCert(&ws, gpa, "trusted_inter", "2048", "TrustedInter", untrusted_tail_root, ca_ext);
        const ti_leaf = try generateRsaSignedCert(&ws, gpa, "ti_leaf", "2048", "localhost", trusted_inter, leaf_rsa_localhost_ext);

        const ti_chain_path = try ws.concatPem(gpa, "ti_chain.pem", &.{
            trusted_inter.cert_path,
            untrusted_tail_root.cert_path,
        });

        var trust = try tls.TrustStore.fromFile(gpa, io, trusted_inter.cert_path);
        defer trust.deinit(gpa);

        var server = try OpenSslServer.start(gpa, io, .{
            .cert_path = ti_leaf.cert_path,
            .key_path = ti_leaf.key_path,
            .cert_chain_path = ti_chain_path,
        });
        defer server.deinit(io);

        const stream = try connectLoopback(io, server.port);
        defer stream.close(io);

        var session_slot = try tls.Session.init(gpa, io, stream, .{
            .host = "localhost",
            .trust = &trust,
            .policy = tls.x509.Policy{},
        });
        const session = sessionPtr(&session_slot);
        defer deinitSession(session, gpa, io);

        try exchangeReversedLine(session, io, "hello-inter-tf\n", "ft-retni-olleh\n");
        try sessionCloseNotify(session, io);
    }
}

test "interop 13: cancelable deadline timeout against stalling peer" {
    const gpa = testing.allocator;
    const io = testing.io;

    var ws = try TempWorkspace.init(gpa, io);
    defer ws.deinit();

    const root_ca = try generateRootCa(&ws, gpa, "root", "TestRootCA");

    var trust = try tls.TrustStore.fromFile(gpa, io, root_ca.cert_path);
    defer trust.deinit(gpa);

    const bind_addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try bind_addr.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    var peer_group: Io.Group = .init;
    defer peer_group.cancel(io);
    try peer_group.concurrent(io, stallingPeer, .{ io, &listener });

    const stream = try connectLoopback(io, port);
    defer stream.close(io);

    const started = Io.Timestamp.now(io, .awake);
    const Outcome = union(enum) {
        handshake: anyerror!void,
        timeout: Io.Cancelable!void,
    };
    var storage: [2]Outcome = undefined;
    var select = Io.Select(Outcome).init(io, &storage);
    defer select.cancelDiscard();

    try select.concurrent(.handshake, handshakeStallingTask, .{ gpa, io, stream, &trust });
    try select.concurrent(.timeout, sleepDeadlineTask, .{ io, Io.Duration.fromMilliseconds(250) });

    const winner = try select.await();
    select.cancelDiscard();
    const elapsed_ms = started.untilNow(io, .awake).toMilliseconds();

    switch (winner) {
        .timeout => |res| try res,
        .handshake => |res| {
            if (res) |_| {
                return error.ExpectedHandshakeTimeout;
            } else |err| {
                std.debug.print("stalling handshake failed early with error.{s}\n", .{@errorName(err)});
                return error.ExpectedHandshakeTimeout;
            }
        },
    }

    try testing.expect(elapsed_ms >= 200);
    try testing.expect(elapsed_ms < 1000);
}
