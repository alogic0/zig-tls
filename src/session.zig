//! Heap-allocated, move-safe, cancelable TLS `Session` over `std.Io.net.Stream`.
//!
//! * All internal I/O buffers and `StreamReader`/`StreamWriter`/`Client` structs
//!   live inside a heap-allocated `State` so moving `Session` by value never
//!   invalidates internal pointers.
//! * Socket I/O uses cancelable `std.Io.Batch` (`net_read` / `net_write` with
//!   `defer batch.cancel(io)`) so `std.Io.Select` deadlines cancel stalled
//!   handshakes and reads cleanly without hanging.
//! * Writes (`write`, `writeAll`, `flush`, `closeNotify`, and deferred TLS 1.3
//!   `KeyUpdate` responses) are serialized via `write_mutex`, allowing one
//!   reader thread to block in `read` while another thread (e.g. an AMQP
//!   heartbeat task) writes concurrently without data races.
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const assert = std.debug.assert;
const tls = std.crypto.tls;

const TrustStore = @import("trust.zig").TrustStore;
const x509 = @import("x509.zig");
const Client = @import("client.zig").Client;

fn operate(io: Io, operation: Io.Operation) Io.Cancelable!Io.Operation.Result {
    var storage: [1]Io.Operation.Storage = undefined;
    var batch: Io.Batch = .init(&storage);
    defer batch.cancel(io);
    batch.addAt(0, operation);
    batch.awaitConcurrent(io, .none) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.Timeout => unreachable,
        error.ConcurrencyUnavailable => return io.operate(operation),
    };
    return batch.next().?.result;
}

/// Cancelable `std.Io.Reader` over `std.Io.net.Stream` backed by `Io.Batch`.
pub const StreamReader = struct {
    io: Io,
    stream: Io.net.Stream,
    interface: Io.Reader,
    err: ?Error = null,

    pub const Error = Io.Operation.NetRead.Error || Io.Cancelable;

    pub fn init(stream: Io.net.Stream, io: Io, buffer: []u8) StreamReader {
        return .{
            .io = io,
            .stream = stream,
            .interface = .{
                .vtable = &.{
                    .stream = streamImpl,
                    .readVec = readVec,
                },
                .buffer = buffer,
                .seek = 0,
                .end = 0,
            },
            .err = null,
        };
    }

    fn streamImpl(io_r: *Io.Reader, io_w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const dest = limit.slice(try io_w.writableSliceGreedy(1));
        var data: [1][]u8 = .{dest};
        const n = try readVec(io_r, &data);
        io_w.advance(n);
        return n;
    }

    fn readVec(io_r: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
        const r: *StreamReader = @alignCast(@fieldParentPtr("interface", io_r));
        r.err = null;
        var iovecs_buffer: [8][]u8 = undefined;
        const dest_n, const data_size = try io_r.writableVector(&iovecs_buffer, data);
        const dest = iovecs_buffer[0..dest_n];
        assert(dest[0].len > 0);
        const result = operate(r.io, .{ .net_read = .{
            .socket_handle = r.stream.socket.handle,
            .data = dest,
        } }) catch |err| {
            r.err = err;
            return error.ReadFailed;
        };
        const read_res = result.net_read catch |err| {
            r.err = err;
            return error.ReadFailed;
        };
        if (read_res.data_len == 0) {
            return error.EndOfStream;
        }
        if (read_res.data_len > data_size) {
            r.interface.end += read_res.data_len - data_size;
            return data_size;
        }
        return read_res.data_len;
    }
};

/// Cancelable `std.Io.Writer` over `std.Io.net.Stream` backed by `Io.Batch`.
pub const StreamWriter = struct {
    io: Io,
    stream: Io.net.Stream,
    interface: Io.Writer,
    err: ?Error = null,

    pub const Error = Io.Operation.NetWrite.Error || Io.Cancelable;

    pub fn init(stream: Io.net.Stream, io: Io, buffer: []u8) StreamWriter {
        return .{
            .io = io,
            .stream = stream,
            .interface = .{
                .vtable = &.{
                    .drain = drain,
                },
                .buffer = buffer,
            },
            .err = null,
        };
    }

    fn drain(io_w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const w: *StreamWriter = @alignCast(@fieldParentPtr("interface", io_w));
        w.err = null;
        const buffered = io_w.buffered();
        const result = operate(w.io, .{ .net_write = .{
            .socket_handle = w.stream.socket.handle,
            .header = buffered,
            .data = data,
            .splat = splat,
        } }) catch |err| {
            w.err = err;
            return error.WriteFailed;
        };
        const n = result.net_write catch |err| {
            w.err = err;
            return error.WriteFailed;
        };
        if (n == 0 and (buffered.len != 0 or Io.Writer.countSplat(data, splat) != 0)) {
            w.err = error.ConnectionResetByPeer;
            return error.WriteFailed;
        }
        return io_w.consume(n);
    }
};

pub const Session = struct {
    state: *State,

    pub const Options = struct {
        host: []const u8,
        trust: *TrustStore,
        alpn_protocols: []const []const u8 = &.{},
        policy: x509.Policy = .{},
        allow_truncation_attacks: bool = false,
    };

    pub const State = struct {
        gpa: Allocator,
        io: Io,
        stream: Io.net.Stream,
        net_read_buf: [Client.min_buffer_len]u8,
        net_write_buf: [Client.min_buffer_len]u8,
        tls_read_buf: [Client.min_buffer_len]u8,
        tls_write_buf: [Client.min_buffer_len]u8,
        net_reader: StreamReader,
        net_writer: StreamWriter,
        client: Client,
        write_mutex: Io.Mutex = .init,
    };

    pub const ReadError = StreamReader.Error || Client.ReadError || Io.Reader.Error || WriteError;
    pub const WriteError = StreamWriter.Error || Client.WriteError || Io.Writer.Error || Io.Cancelable;

    /// Performs a fail-closed TLS 1.3 / 1.2 handshake over `stream` and returns
    /// a move-safe `Session`. Does NOT take ownership of `stream`.
    pub fn init(gpa: Allocator, io: Io, stream: Io.net.Stream, options: Options) !Session {
        const state = try gpa.create(State);
        errdefer gpa.destroy(state);

        state.gpa = gpa;
        state.io = io;
        state.stream = stream;
        state.write_mutex = .init;
        state.net_reader = .init(stream, io, &state.net_read_buf);
        state.net_writer = .init(stream, io, &state.net_write_buf);

        var entropy: [Client.entropy_len]u8 = undefined;
        try io.randomSecure(&entropy);
        defer std.crypto.secureZero(u8, &entropy);

        const now = Io.Clock.real.now(io);
        state.client = Client.init(&state.net_reader.interface, &state.net_writer.interface, .{
            .host = options.host,
            .trust = options.trust,
            .io = io,
            .read_buffer = &state.tls_read_buf,
            .write_buffer = &state.tls_write_buf,
            .entropy = &entropy,
            .realtime_now = now,
            .alpn_protocols = options.alpn_protocols,
            .policy = options.policy,
            .allow_truncation_attacks = options.allow_truncation_attacks,
        }) catch |err| {
            if (err == error.ReadFailed) {
                if (state.net_reader.err) |io_err| return io_err;
            }
            if (err == error.WriteFailed) {
                if (state.net_writer.err) |io_err| return io_err;
            }
            return err;
        };

        return .{ .state = state };
    }

    /// Destroys heap-allocated TLS state and zeroes session keys.
    /// Does NOT close the underlying `stream`.
    pub fn deinit(self: *Session) void {
        const gpa = self.state.gpa;
        const cipher_bytes: *[@sizeOf(tls.ApplicationCipher)]u8 = @ptrCast(&self.state.client.application_cipher);
        std.crypto.secureZero(u8, cipher_bytes);
        gpa.destroy(self.state);
        self.* = undefined;
    }

    /// Best-effort encrypted `close_notify` alert serialized under `write_mutex`.
    pub fn closeNotify(self: *Session) void {
        const state = self.state;
        state.write_mutex.lock(state.io) catch return;
        defer state.write_mutex.unlock(state.io);
        state.client.writeEnd(&.{}, true) catch {};
    }

    /// Reads up to `buf.len` decrypted bytes from the TLS session.
    /// Returns `error.EndOfStream` after a clean `close_notify` (or EOF when
    /// `allow_truncation_attacks` is enabled). Safe to call concurrently with
    /// `write`, `writeAll`, `flush`, and `closeNotify` from another thread.
    pub fn read(self: *Session, buf: []u8) ReadError!usize {
        if (buf.len == 0) return 0;
        const state = self.state;
        const r = &state.client.reader;
        while (true) {
            const available = r.buffered();
            if (available.len > 0) {
                const n = @min(available.len, buf.len);
                @memcpy(buf[0..n], available[0..n]);
                r.toss(n);
                return n;
            }
            r.fillMore() catch |err| return mapReadError(state, err);
            if (state.client.hasPendingKeyUpdate()) {
                try self.flushPendingKeyUpdate();
            }
        }
    }

    /// Encrypts and flushes up to one TLS record from `data`, returning the
    /// number of plaintext bytes written. Serialized under `write_mutex`.
    pub fn write(self: *Session, data: []const u8) WriteError!usize {
        if (data.len == 0) return 0;
        const state = self.state;
        try state.write_mutex.lock(state.io);
        defer state.write_mutex.unlock(state.io);

        const chunk = data[0..@min(data.len, tls.max_ciphertext_inner_record_len)];
        state.client.writer.writeAll(chunk) catch |err| return mapWriteError(state, err);
        state.client.writer.flush() catch |err| return mapWriteError(state, err);
        return chunk.len;
    }

    /// Encrypts and flushes all bytes in `data`. Serialized under `write_mutex`.
    pub fn writeAll(self: *Session, data: []const u8) WriteError!void {
        const state = self.state;
        try state.write_mutex.lock(state.io);
        defer state.write_mutex.unlock(state.io);

        if (data.len > 0) {
            state.client.writer.writeAll(data) catch |err| return mapWriteError(state, err);
        }
        state.client.writer.flush() catch |err| return mapWriteError(state, err);
    }

    /// Flushes any buffered plaintext and encrypted records to the underlying
    /// socket. Serialized under `write_mutex`.
    pub fn flush(self: *Session) WriteError!void {
        const state = self.state;
        try state.write_mutex.lock(state.io);
        defer state.write_mutex.unlock(state.io);

        state.client.writer.flush() catch |err| return mapWriteError(state, err);
        state.net_writer.interface.flush() catch |err| return mapWriteError(state, err);
    }

    pub fn reader(self: *Session) *std.Io.Reader {
        return &self.state.client.reader;
    }

    pub fn writer(self: *Session) *std.Io.Writer {
        return &self.state.client.writer;
    }

    pub fn negotiatedAlpn(self: *const Session) ?[]const u8 {
        return self.state.client.negotiatedAlpn();
    }

    pub fn protocolVersion(self: *const Session) tls.ProtocolVersion {
        return self.state.client.protocolVersion();
    }

    pub fn alert(self: *const Session) ?tls.Alert {
        return self.state.client.alert;
    }

    fn flushPendingKeyUpdate(self: *Session) WriteError!void {
        const state = self.state;
        try state.write_mutex.lock(state.io);
        defer state.write_mutex.unlock(state.io);
        state.client.sendPendingKeyUpdate(true) catch |err| return mapWriteError(state, err);
    }

    fn mapReadError(state: *State, err: Io.Reader.Error) ReadError {
        return switch (err) {
            error.EndOfStream => error.EndOfStream,
            error.ReadFailed => {
                if (state.net_reader.err) |io_err| {
                    state.net_reader.err = null;
                    return io_err;
                }
                if (state.client.read_err) |tls_err| {
                    return tls_err;
                }
                return error.ReadFailed;
            },
        };
    }

    fn mapWriteError(state: *State, err: Io.Writer.Error) WriteError {
        if (state.net_writer.err) |io_err| {
            state.net_writer.err = null;
            return io_err;
        }
        if (state.client.write_err) |tls_err| {
            return tls_err;
        }
        return err;
    }
};

// ============================================================================
// Offline Unit Tests
// ============================================================================

test "Session handle is pointer-sized and move-safe" {
    try std.testing.expectEqual(@sizeOf(*Session.State), @sizeOf(Session));
    // Force full semantic typechecking of every public Session method.
    _ = &Session.init;
    _ = &Session.deinit;
    _ = &Session.closeNotify;
    _ = &Session.read;
    _ = &Session.write;
    _ = &Session.writeAll;
    _ = &Session.flush;
    _ = &Session.reader;
    _ = &Session.writer;
    _ = &Session.negotiatedAlpn;
    _ = &Session.protocolVersion;
    _ = &Session.alert;
}

test "Session.init fails closed on empty host or empty trust store without leaking state" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    const loopback: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var server = try loopback.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);

    const client_stream = try server.socket.address.connect(io, .{ .mode = .stream });
    defer client_stream.close(io);
    const server_stream = try server.accept(io);
    defer server_stream.close(io);

    var empty_trust: TrustStore = .{};
    try std.testing.expectError(
        error.CertificateHostMismatch,
        Session.init(gpa, io, client_stream, .{
            .host = "",
            .trust = &empty_trust,
        }),
    );
    try std.testing.expectError(
        error.TlsCertificateNotVerified,
        Session.init(gpa, io, client_stream, .{
            .host = "127.0.0.1",
            .trust = &empty_trust,
        }),
    );
}

test "StreamReader cancels cleanly on std.Io.Select deadline over idle loopback TCP" {
    const io = std.testing.io;
    const loopback: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var server = try loopback.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);

    const client_stream = try server.socket.address.connect(io, .{ .mode = .stream });
    defer client_stream.close(io);
    const server_stream = try server.accept(io);
    defer server_stream.close(io);

    var read_buf: [1024]u8 = undefined;
    var sr: StreamReader = .init(client_stream, io, &read_buf);

    const Event = union(enum) {
        read_done: anyerror!void,
        timeout: Io.Cancelable!void,
    };
    const Tasks = struct {
        fn readOne(task_io: Io, reader_ptr: *StreamReader) anyerror!void {
            const prev = task_io.swapCancelProtection(.unblocked);
            defer _ = task_io.swapCancelProtection(prev);
            _ = reader_ptr.interface.takeByte() catch |err| switch (err) {
                error.ReadFailed => return reader_ptr.err orelse error.ReadFailed,
                else => |e| return e,
            };
        }
        fn sleepMs(task_io: Io, ms: i64) Io.Cancelable!void {
            try task_io.sleep(.fromMilliseconds(ms), .awake);
        }
    };

    var storage: [2]Event = undefined;
    var select = Io.Select(Event).init(io, &storage);
    defer select.cancelDiscard();

    try select.concurrent(.read_done, Tasks.readOne, .{ io, &sr });
    try select.concurrent(.timeout, Tasks.sleepMs, .{ io, 50 });

    const first = try select.await();
    switch (first) {
        .timeout => {},
        .read_done => return error.TestUnexpectedResult,
    }

    const remaining = select.cancel();
    if (remaining) |ev| switch (ev) {
        .read_done => |res| try std.testing.expectError(error.Canceled, res),
        .timeout => {},
    };
    try std.testing.expectEqual(@as(?StreamReader.Error, error.Canceled), sr.err);
}

test "StreamWriter and StreamReader roundtrip over loopback TCP" {
    const io = std.testing.io;
    const loopback: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var server = try loopback.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);

    const client_stream = try server.socket.address.connect(io, .{ .mode = .stream });
    defer client_stream.close(io);
    const server_stream = try server.accept(io);
    defer server_stream.close(io);

    var write_buf: [256]u8 = undefined;
    var sw: StreamWriter = .init(client_stream, io, &write_buf);
    try sw.interface.writeAll("ping-cancelable-batch");
    try sw.interface.flush();

    var read_buf: [256]u8 = undefined;
    var sr: StreamReader = .init(server_stream, io, &read_buf);
    var out: [21]u8 = undefined;
    try sr.interface.readSliceAll(&out);
    try std.testing.expectEqualStrings("ping-cancelable-batch", &out);
}
