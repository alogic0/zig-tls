//! Bounded, fail-closed CA trust store backed by `std.crypto.Certificate.Bundle`.
const std = @import("std");
const Io = std.Io;
const Dir = Io.Dir;
const Certificate = std.crypto.Certificate;
const der = Certificate.der;

pub const max_ca_file_bytes: usize = 4 * 1024 * 1024;

pub const TrustStore = struct {
    bundle: std.crypto.Certificate.Bundle = .empty,
    lock: std.Io.RwLock = .init,
    cert_count: usize = 0,

    pub fn fromFile(gpa: std.mem.Allocator, io: std.Io, path: []const u8) !TrustStore {
        try validatePath(path);

        var file = if (std.fs.path.isAbsolute(path))
            try Dir.openFileAbsolute(io, path, .{ .allow_directory = false })
        else
            try Dir.cwd().openFile(io, path, .{ .allow_directory = false });
        defer file.close(io);

        var file_reader = file.reader(io, &.{});
        if (file_reader.getSize()) |size| {
            if (size > max_ca_file_bytes) return error.StreamTooLong;
        } else |_| {}

        const pem_bytes = file_reader.interface.allocRemaining(gpa, .limited(max_ca_file_bytes)) catch |err| switch (err) {
            error.ReadFailed => return file_reader.err.?,
            error.OutOfMemory, error.StreamTooLong => |e| return e,
        };
        defer gpa.free(pem_bytes);

        return fromPem(gpa, io, pem_bytes);
    }

    pub fn fromDirectory(gpa: std.mem.Allocator, io: std.Io, path: []const u8) !TrustStore {
        try validatePath(path);

        var bundle: Certificate.Bundle = .empty;
        errdefer bundle.deinit(gpa);

        const now = Io.Clock.real.now(io);
        if (std.fs.path.isAbsolute(path)) {
            try bundle.addCertsFromDirPathAbsolute(gpa, io, now, path);
        } else {
            try bundle.addCertsFromDirPath(gpa, io, Dir.cwd(), path);
        }

        const cert_count = bundle.map.count();
        if (cert_count == 0) return error.InvalidTrustStore;

        bundle.bytes.shrinkAndFree(gpa, bundle.bytes.items.len);

        return .{
            .bundle = bundle,
            .lock = .init,
            .cert_count = cert_count,
        };
    }

    pub fn fromPem(gpa: std.mem.Allocator, io: std.Io, pem_bytes: []const u8) !TrustStore {
        const now_sec = Io.Clock.real.now(io).toSeconds();
        return fromPemAtTime(gpa, pem_bytes, now_sec);
    }

    pub fn fromSystem(gpa: std.mem.Allocator, io: std.Io) !TrustStore {
        var bundle: Certificate.Bundle = .empty;
        errdefer bundle.deinit(gpa);

        try bundle.rescan(gpa, io, Io.Clock.real.now(io));

        const cert_count = bundle.map.count();
        if (cert_count == 0) return error.InvalidTrustStore;

        return .{
            .bundle = bundle,
            .lock = .init,
            .cert_count = cert_count,
        };
    }

    pub fn fromEnv(gpa: std.mem.Allocator, io: std.Io, env: anytype) !TrustStore {
        const EnvT = switch (@typeInfo(@TypeOf(env))) {
            .pointer => |p| p.child,
            else => @TypeOf(env),
        };
        if (EnvT == std.process.Environ) {
            if (try getEnvironAlloc(env, gpa, "SSL_CERT_FILE")) |cert_file| {
                defer gpa.free(cert_file);
                if (cert_file.len > 0) return fromFile(gpa, io, cert_file);
            }
            if (try getEnvironAlloc(env, gpa, "SSL_CERT_DIR")) |cert_dir| {
                defer gpa.free(cert_dir);
                if (cert_dir.len > 0) return fromDirectory(gpa, io, cert_dir);
            }
            return fromSystem(gpa, io);
        }

        if (env.get("SSL_CERT_FILE")) |cert_file| {
            if (cert_file.len > 0) return fromFile(gpa, io, cert_file);
        }
        if (env.get("SSL_CERT_DIR")) |cert_dir| {
            if (cert_dir.len > 0) return fromDirectory(gpa, io, cert_dir);
        }
        return fromSystem(gpa, io);
    }

    pub fn deinit(self: *TrustStore, gpa: std.mem.Allocator) void {
        self.bundle.deinit(gpa);
        self.bundle = .empty;
        self.cert_count = 0;
    }

    pub fn count(self: *const TrustStore) usize {
        return self.cert_count;
    }
};

fn getEnvironAlloc(env: anytype, gpa: std.mem.Allocator, key: []const u8) !?[]u8 {
    return env.getAlloc(gpa, key) catch |err| switch (err) {
        error.EnvironmentVariableMissing => null,
        else => |e| return e,
    };
}

fn validatePath(path: []const u8) error{InvalidTrustPath}!void {
    if (path.len == 0) return error.InvalidTrustPath;
    if (std.mem.findScalar(u8, path, 0) != null) return error.InvalidTrustPath;
}

fn fromPemAtTime(gpa: std.mem.Allocator, pem_bytes: []const u8, now_sec: i64) !TrustStore {
    const begin_marker = "-----BEGIN CERTIFICATE-----";
    const end_marker = "-----END CERTIFICATE-----";
    const base64_decoder = std.base64.standard.decoderWithIgnore(" \t\r\n");

    var bundle: Certificate.Bundle = .empty;
    errdefer bundle.deinit(gpa);

    var start_index: usize = 0;
    while (std.mem.findPos(u8, pem_bytes, start_index, begin_marker)) |begin_marker_start| {
        const cert_start = begin_marker_start + begin_marker.len;
        const cert_end = std.mem.findPos(u8, pem_bytes, cert_start, end_marker) orelse
            return error.MissingEndCertificateMarker;
        start_index = cert_end + end_marker.len;

        const encoded_cert = std.mem.trim(u8, pem_bytes[cert_start..cert_end], " \t\r\n");
        if (encoded_cert.len == 0) return error.InvalidTrustStore;

        const max_decoded_len = base64_decoder.calcSizeUpperBound(encoded_cert.len);
        const total_needed = std.math.add(usize, bundle.bytes.items.len, max_decoded_len) catch
            return error.CertificateAuthorityBundleTooBig;
        if (std.math.cast(u32, total_needed) == null) {
            return error.CertificateAuthorityBundleTooBig;
        }

        const decoded_start: u32 = @intCast(bundle.bytes.items.len);
        try bundle.bytes.ensureUnusedCapacity(gpa, max_decoded_len);
        const dest_buf = bundle.bytes.allocatedSlice()[decoded_start..];
        const decoded_len = try base64_decoder.decode(dest_buf, encoded_cert);
        bundle.bytes.items.len += decoded_len;

        try validateDerCertificateBounds(bundle.bytes.items[decoded_start..]);
        try bundle.parseCert(gpa, decoded_start, now_sec);
    }

    const cert_count = bundle.map.count();
    if (cert_count == 0) return error.InvalidTrustStore;

    bundle.bytes.shrinkAndFree(gpa, bundle.bytes.items.len);

    return .{
        .bundle = bundle,
        .lock = .init,
        .cert_count = cert_count,
    };
}

fn parseDerElementBounded(bytes: []const u8, index: usize, end_limit: usize) error{CertificateFieldHasInvalidLength}!der.Element {
    if (end_limit > bytes.len or index >= end_limit or end_limit - index < 2) {
        return error.CertificateFieldHasInvalidLength;
    }
    var i: usize = index;
    const identifier: der.Identifier = @bitCast(bytes[i]);
    i += 1;
    const size_byte = bytes[i];
    i += 1;
    if ((size_byte >> 7) == 0) {
        const len: usize = size_byte;
        if (len > end_limit - i) return error.CertificateFieldHasInvalidLength;
        const start_u32 = std.math.cast(u32, i) orelse return error.CertificateFieldHasInvalidLength;
        const end_u32 = std.math.cast(u32, i + len) orelse return error.CertificateFieldHasInvalidLength;
        return .{
            .identifier = identifier,
            .slice = .{ .start = start_u32, .end = end_u32 },
        };
    }

    const len_size: u7 = @truncate(size_byte);
    if (len_size == 0 or len_size > @sizeOf(u32)) {
        return error.CertificateFieldHasInvalidLength;
    }
    if (len_size > end_limit - i) return error.CertificateFieldHasInvalidLength;

    var long_form_size: u32 = 0;
    for (bytes[i .. i + len_size]) |b| {
        long_form_size = (long_form_size << 8) | b;
    }
    i += len_size;

    const len: usize = long_form_size;
    if (len > end_limit - i) return error.CertificateFieldHasInvalidLength;
    const start_u32 = std.math.cast(u32, i) orelse return error.CertificateFieldHasInvalidLength;
    const end_u32 = std.math.cast(u32, i + len) orelse return error.CertificateFieldHasInvalidLength;
    return .{
        .identifier = identifier,
        .slice = .{ .start = start_u32, .end = end_u32 },
    };
}

/// Pre-validates DER structural bounds before delegating to `std.crypto.Certificate.parse`
/// so truncated or malformed inputs always return an error instead of panicking.
fn validateDerCertificateBounds(cert_bytes: []const u8) error{
    CertificateFieldHasInvalidLength,
    CertificateFieldHasWrongDataType,
    CertificateHasInvalidBitString,
}!void {
    const ec_pub_key_oid = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };

    const certificate = try parseDerElementBounded(cert_bytes, 0, cert_bytes.len);
    if (certificate.identifier.class != .universal or
        certificate.identifier.pc != .constructed or
        certificate.identifier.tag != .sequence)
    {
        return error.CertificateFieldHasWrongDataType;
    }

    const tbs = try parseDerElementBounded(cert_bytes, certificate.slice.start, certificate.slice.end);
    if (tbs.identifier.class != .universal or
        tbs.identifier.pc != .constructed or
        tbs.identifier.tag != .sequence)
    {
        return error.CertificateFieldHasWrongDataType;
    }

    const version_elem = try parseDerElementBounded(cert_bytes, tbs.slice.start, tbs.slice.end);
    const has_explicit_version = (@as(u8, @bitCast(version_elem.identifier)) == 0xA0);
    const serial = if (has_explicit_version)
        try parseDerElementBounded(cert_bytes, version_elem.slice.end, tbs.slice.end)
    else
        version_elem;
    const tbs_sig = try parseDerElementBounded(cert_bytes, serial.slice.end, tbs.slice.end);
    const issuer = try parseDerElementBounded(cert_bytes, tbs_sig.slice.end, tbs.slice.end);
    const validity = try parseDerElementBounded(cert_bytes, issuer.slice.end, tbs.slice.end);
    const not_before = try parseDerElementBounded(cert_bytes, validity.slice.start, validity.slice.end);
    _ = try parseDerElementBounded(cert_bytes, not_before.slice.end, validity.slice.end);

    const subject = try parseDerElementBounded(cert_bytes, validity.slice.end, tbs.slice.end);
    var name_i: usize = subject.slice.start;
    while (name_i < subject.slice.end) {
        const rdn = try parseDerElementBounded(cert_bytes, name_i, subject.slice.end);
        var rdn_i: usize = rdn.slice.start;
        while (rdn_i < rdn.slice.end) {
            const atav = try parseDerElementBounded(cert_bytes, rdn_i, rdn.slice.end);
            var atav_i: usize = atav.slice.start;
            while (atav_i < atav.slice.end) {
                const ty_elem = try parseDerElementBounded(cert_bytes, atav_i, atav.slice.end);
                const val = try parseDerElementBounded(cert_bytes, ty_elem.slice.end, atav.slice.end);
                atav_i = val.slice.end;
            }
            rdn_i = atav.slice.end;
        }
        name_i = rdn.slice.end;
    }

    const pub_key_info = try parseDerElementBounded(cert_bytes, subject.slice.end, tbs.slice.end);
    const pub_key_sig_algo = try parseDerElementBounded(cert_bytes, pub_key_info.slice.start, pub_key_info.slice.end);
    const pub_key_algo_elem = try parseDerElementBounded(cert_bytes, pub_key_sig_algo.slice.start, pub_key_sig_algo.slice.end);
    if (std.mem.eql(u8, cert_bytes[pub_key_algo_elem.slice.start..pub_key_algo_elem.slice.end], &ec_pub_key_oid)) {
        _ = try parseDerElementBounded(cert_bytes, pub_key_algo_elem.slice.end, pub_key_sig_algo.slice.end);
    }
    const pub_key_elem = try parseDerElementBounded(cert_bytes, pub_key_sig_algo.slice.end, pub_key_info.slice.end);
    if (pub_key_elem.identifier.tag != .bitstring) return error.CertificateFieldHasWrongDataType;
    if (pub_key_elem.slice.start >= pub_key_elem.slice.end) return error.CertificateHasInvalidBitString;

    if (has_explicit_version and pub_key_info.slice.end < tbs.slice.end) {
        const outer_ext = try parseDerElementBounded(cert_bytes, pub_key_info.slice.end, tbs.slice.end);
        if (outer_ext.identifier.tag == .bitstring) {
            const extensions = try parseDerElementBounded(cert_bytes, outer_ext.slice.start, outer_ext.slice.end);
            var ext_i: usize = extensions.slice.start;
            while (ext_i < extensions.slice.end) {
                const extension = try parseDerElementBounded(cert_bytes, ext_i, extensions.slice.end);
                ext_i = extension.slice.end;
                const oid_elem = try parseDerElementBounded(cert_bytes, extension.slice.start, extension.slice.end);
                const next_elem = try parseDerElementBounded(cert_bytes, oid_elem.slice.end, extension.slice.end);
                if (next_elem.identifier.tag == .boolean) {
                    _ = try parseDerElementBounded(cert_bytes, next_elem.slice.end, extension.slice.end);
                }
            }
        }
    }

    const sig_algo = try parseDerElementBounded(cert_bytes, tbs.slice.end, certificate.slice.end);
    _ = try parseDerElementBounded(cert_bytes, sig_algo.slice.start, sig_algo.slice.end);
    const sig_elem = try parseDerElementBounded(cert_bytes, sig_algo.slice.end, certificate.slice.end);
    if (sig_elem.identifier.tag != .bitstring) return error.CertificateFieldHasWrongDataType;
    if (sig_elem.slice.start >= sig_elem.slice.end) return error.CertificateHasInvalidBitString;
}

// ============================================================================
// Unit Tests
// ============================================================================

const TestCertHelper = struct {
    fn appendTlv(gpa: std.mem.Allocator, out: *std.ArrayList(u8), tag: u8, payload: []const u8) !void {
        try out.append(gpa, tag);
        if (payload.len < 0x80) {
            try out.append(gpa, @intCast(payload.len));
        } else if (payload.len <= 0xFF) {
            try out.append(gpa, 0x81);
            try out.append(gpa, @intCast(payload.len));
        } else {
            try out.append(gpa, 0x82);
            try out.append(gpa, @intCast((payload.len >> 8) & 0xFF));
            try out.append(gpa, @intCast(payload.len & 0xFF));
        }
        try out.appendSlice(gpa, payload);
    }

    fn buildName(gpa: std.mem.Allocator, cn: []const u8) ![]u8 {
        var atav_inner: std.ArrayList(u8) = .empty;
        defer atav_inner.deinit(gpa);
        try appendTlv(gpa, &atav_inner, 0x06, &.{ 0x55, 0x04, 0x03 });
        try appendTlv(gpa, &atav_inner, 0x0C, cn);

        var atav: std.ArrayList(u8) = .empty;
        defer atav.deinit(gpa);
        try appendTlv(gpa, &atav, 0x30, atav_inner.items);

        var rdn: std.ArrayList(u8) = .empty;
        defer rdn.deinit(gpa);
        try appendTlv(gpa, &rdn, 0x31, atav.items);

        var name: std.ArrayList(u8) = .empty;
        errdefer name.deinit(gpa);
        try appendTlv(gpa, &name, 0x30, rdn.items);
        return name.toOwnedSlice(gpa);
    }

    fn buildSelfSignedEd25519Der(
        gpa: std.mem.Allocator,
        seed: [32]u8,
        cn: []const u8,
        not_before_utc: []const u8,
        not_after_utc: []const u8,
    ) ![]u8 {
        const Ed25519 = std.crypto.sign.Ed25519;
        const kp = try Ed25519.KeyPair.generateDeterministic(seed);
        const pub_bytes = kp.public_key.toBytes();

        var algo_id: std.ArrayList(u8) = .empty;
        defer algo_id.deinit(gpa);
        {
            var inner: std.ArrayList(u8) = .empty;
            defer inner.deinit(gpa);
            try appendTlv(gpa, &inner, 0x06, &.{ 0x2B, 0x65, 0x70 });
            try appendTlv(gpa, &algo_id, 0x30, inner.items);
        }

        const name = try buildName(gpa, cn);
        defer gpa.free(name);

        var validity: std.ArrayList(u8) = .empty;
        defer validity.deinit(gpa);
        {
            var inner: std.ArrayList(u8) = .empty;
            defer inner.deinit(gpa);
            try appendTlv(gpa, &inner, 0x17, not_before_utc);
            try appendTlv(gpa, &inner, 0x17, not_after_utc);
            try appendTlv(gpa, &validity, 0x30, inner.items);
        }

        var spki: std.ArrayList(u8) = .empty;
        defer spki.deinit(gpa);
        {
            var inner: std.ArrayList(u8) = .empty;
            defer inner.deinit(gpa);
            try inner.appendSlice(gpa, algo_id.items);
            var bit_payload: [1 + pub_bytes.len]u8 = undefined;
            bit_payload[0] = 0;
            @memcpy(bit_payload[1..], &pub_bytes);
            try appendTlv(gpa, &inner, 0x03, &bit_payload);
            try appendTlv(gpa, &spki, 0x30, inner.items);
        }

        var tbs_inner: std.ArrayList(u8) = .empty;
        defer tbs_inner.deinit(gpa);
        try appendTlv(gpa, &tbs_inner, 0xA0, &.{ 0x02, 0x01, 0x02 });
        try appendTlv(gpa, &tbs_inner, 0x02, &.{0x01});
        try tbs_inner.appendSlice(gpa, algo_id.items);
        try tbs_inner.appendSlice(gpa, name);
        try tbs_inner.appendSlice(gpa, validity.items);
        try tbs_inner.appendSlice(gpa, name);
        try tbs_inner.appendSlice(gpa, spki.items);

        var tbs: std.ArrayList(u8) = .empty;
        defer tbs.deinit(gpa);
        try appendTlv(gpa, &tbs, 0x30, tbs_inner.items);

        const sig = try kp.sign(tbs.items, null);
        const sig_bytes = sig.toBytes();

        var cert_inner: std.ArrayList(u8) = .empty;
        defer cert_inner.deinit(gpa);
        try cert_inner.appendSlice(gpa, tbs.items);
        try cert_inner.appendSlice(gpa, algo_id.items);
        var sig_bit: [1 + sig_bytes.len]u8 = undefined;
        sig_bit[0] = 0;
        @memcpy(sig_bit[1..], &sig_bytes);
        try appendTlv(gpa, &cert_inner, 0x03, &sig_bit);

        var cert: std.ArrayList(u8) = .empty;
        errdefer cert.deinit(gpa);
        try appendTlv(gpa, &cert, 0x30, cert_inner.items);
        return cert.toOwnedSlice(gpa);
    }

    fn derToPem(gpa: std.mem.Allocator, der_bytes: []const u8) ![]u8 {
        const enc_len = std.base64.standard.Encoder.calcSize(der_bytes.len);
        const b64 = try gpa.alloc(u8, enc_len);
        defer gpa.free(b64);
        _ = std.base64.standard.Encoder.encode(b64, der_bytes);

        var pem: std.ArrayList(u8) = .empty;
        errdefer pem.deinit(gpa);
        try pem.appendSlice(gpa, "-----BEGIN CERTIFICATE-----\n");
        var i: usize = 0;
        while (i < b64.len) : (i += 64) {
            const end = @min(i + 64, b64.len);
            try pem.appendSlice(gpa, b64[i..end]);
            try pem.append(gpa, '\n');
        }
        try pem.appendSlice(gpa, "-----END CERTIFICATE-----\n");
        return pem.toOwnedSlice(gpa);
    }
};

test "TrustStore rejects empty and NUL paths" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    try std.testing.expectError(error.InvalidTrustPath, TrustStore.fromFile(gpa, io, ""));
    try std.testing.expectError(error.InvalidTrustPath, TrustStore.fromFile(gpa, io, "/etc/ssl\x00/cert.pem"));
    try std.testing.expectError(error.InvalidTrustPath, TrustStore.fromDirectory(gpa, io, ""));
    try std.testing.expectError(error.InvalidTrustPath, TrustStore.fromDirectory(gpa, io, "/etc/ssl\x00/certs"));
}

test "TrustStore.fromPem loads valid PEM certs and verifies subject" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const der1 = try TestCertHelper.buildSelfSignedEd25519Der(gpa, @splat(0x11), "Test Root CA 1", "200101000000Z", "491231235959Z");
    defer gpa.free(der1);
    const pem1 = try TestCertHelper.derToPem(gpa, der1);
    defer gpa.free(pem1);

    const der2 = try TestCertHelper.buildSelfSignedEd25519Der(gpa, @splat(0x22), "Test Root CA 2", "200101000000Z", "491231235959Z");
    defer gpa.free(der2);
    const pem2 = try TestCertHelper.derToPem(gpa, der2);
    defer gpa.free(pem2);

    var combined: std.ArrayList(u8) = .empty;
    defer combined.deinit(gpa);
    try combined.appendSlice(gpa, "# Comment header\n");
    try combined.appendSlice(gpa, pem1);
    try combined.appendSlice(gpa, "\nSome text between certificates\n");
    try combined.appendSlice(gpa, pem2);

    var store = try TrustStore.fromPem(gpa, io, combined.items);
    defer store.deinit(gpa);

    try std.testing.expectEqual(@as(usize, 2), store.count());

    const parsed1 = try Certificate.parse(.{ .buffer = der1, .index = 0 });
    const parsed2 = try Certificate.parse(.{ .buffer = der2, .index = 0 });
    const now_sec = Io.Clock.real.now(io).toSeconds();
    try store.bundle.verify(parsed1, now_sec);
    try store.bundle.verify(parsed2, now_sec);
}

test "TrustStore.fromPem rejects empty, expired-only, unterminated, malformed base64, and truncated DER" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    try std.testing.expectError(error.InvalidTrustStore, TrustStore.fromPem(gpa, io, ""));
    try std.testing.expectError(error.InvalidTrustStore, TrustStore.fromPem(gpa, io, "# no certs here\n"));
    try std.testing.expectError(
        error.MissingEndCertificateMarker,
        TrustStore.fromPem(gpa, io, "-----BEGIN CERTIFICATE-----\nAAAA\n"),
    );
    try std.testing.expectError(
        error.InvalidTrustStore,
        TrustStore.fromPem(gpa, io, "-----BEGIN CERTIFICATE-----\n   \n-----END CERTIFICATE-----\n"),
    );
    try std.testing.expectError(
        error.InvalidCharacter,
        TrustStore.fromPem(gpa, io, "-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----\n"),
    );
    // Valid base64 for truncated DER (0x30 0x82 0x01) must return an error, never panic.
    try std.testing.expectError(
        error.CertificateFieldHasInvalidLength,
        TrustStore.fromPem(gpa, io, "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"),
    );

    // Expired CA only -> skipped by Bundle.parseCert -> InvalidTrustStore.
    const expired_der = try TestCertHelper.buildSelfSignedEd25519Der(gpa, @splat(0x33), "Expired Root CA", "100101000000Z", "150101000000Z");
    defer gpa.free(expired_der);
    const expired_pem = try TestCertHelper.derToPem(gpa, expired_der);
    defer gpa.free(expired_pem);
    try std.testing.expectError(error.InvalidTrustStore, TrustStore.fromPem(gpa, io, expired_pem));
}

test "TrustStore.fromFile and fromDirectory and fromEnv" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var dir_path_buf: [Dir.max_path_bytes]u8 = undefined;
    const dir_path_len = try tmp.dir.realPath(io, &dir_path_buf);
    const dir_path = dir_path_buf[0..dir_path_len];

    // Empty directory -> InvalidTrustStore.
    try std.testing.expectError(error.InvalidTrustStore, TrustStore.fromDirectory(gpa, io, dir_path));

    const der1 = try TestCertHelper.buildSelfSignedEd25519Der(gpa, @splat(0x44), "File Root CA", "200101000000Z", "491231235959Z");
    defer gpa.free(der1);
    const pem1 = try TestCertHelper.derToPem(gpa, der1);
    defer gpa.free(pem1);

    try tmp.dir.writeFile(io, .{ .sub_path = "ca.pem", .data = pem1 });

    const file_path = try std.fs.path.join(gpa, &.{ dir_path, "ca.pem" });
    defer gpa.free(file_path);

    // Load via fromFile (absolute path).
    {
        var store = try TrustStore.fromFile(gpa, io, file_path);
        defer store.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 1), store.count());
    }

    // Load via fromDirectory (absolute path).
    {
        var store = try TrustStore.fromDirectory(gpa, io, dir_path);
        defer store.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 1), store.count());
    }

    // fromEnv prefers SSL_CERT_FILE, falls back to SSL_CERT_DIR.
    const MockEnv = struct {
        file: ?[]const u8 = null,
        dir: ?[]const u8 = null,

        pub fn get(self: @This(), key: []const u8) ?[]const u8 {
            if (std.mem.eql(u8, key, "SSL_CERT_FILE")) return self.file;
            if (std.mem.eql(u8, key, "SSL_CERT_DIR")) return self.dir;
            return null;
        }
    };
    {
        var store = try TrustStore.fromEnv(gpa, io, MockEnv{ .file = file_path, .dir = "/nonexistent" });
        defer store.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 1), store.count());
    }
    {
        var store = try TrustStore.fromEnv(gpa, io, MockEnv{ .file = "", .dir = dir_path });
        defer store.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 1), store.count());
    }

    // Passing a directory path to fromFile must fail (not silently return empty).
    try std.testing.expectError(error.IsDir, TrustStore.fromFile(gpa, io, dir_path));

    // Real std.process.Environ.Map works with fromEnv (by value and by pointer).
    {
        var env_map: std.process.Environ.Map = .init(gpa);
        defer env_map.deinit();
        try env_map.put("SSL_CERT_FILE", file_path);

        var store = try TrustStore.fromEnv(gpa, io, env_map);
        defer store.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 1), store.count());

        var store_ptr = try TrustStore.fromEnv(gpa, io, &env_map);
        defer store_ptr.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 1), store_ptr.count());
    }

    // Raw std.process.Environ.empty falls back to system store (or InvalidTrustStore/FileNotFound).
    if (TrustStore.fromEnv(gpa, io, std.process.Environ.empty)) |store_val| {
        var store = store_val;
        defer store.deinit(gpa);
        try std.testing.expect(store.count() > 0);
    } else |err| switch (err) {
        error.InvalidTrustStore, error.FileNotFound => {},
        else => return err,
    }

    // Oversized CA file (> max_ca_file_bytes) -> StreamTooLong.
    const oversized_path = try std.fs.path.join(gpa, &.{ dir_path, "too_big.pem" });
    defer gpa.free(oversized_path);
    {
        var f = try tmp.dir.createFile(io, "too_big.pem", .{});
        defer f.close(io);
        const zeros = try gpa.alloc(u8, max_ca_file_bytes + 1);
        defer gpa.free(zeros);
        @memset(zeros, '\n');
        try f.writeStreamingAll(io, zeros);
    }
    try std.testing.expectError(error.StreamTooLong, TrustStore.fromFile(gpa, io, oversized_path));
}

test "TrustStore.fromSystem loads OS CA roots when available" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var store = TrustStore.fromSystem(gpa, io) catch |err| switch (err) {
        error.InvalidTrustStore, error.FileNotFound => return error.SkipZigTest,
        else => return err,
    };
    defer store.deinit(gpa);
    try std.testing.expect(store.count() > 0);
}
