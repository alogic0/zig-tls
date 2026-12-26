//! Hardened X.509 v3 certificate & chain validation for pure-Zig TLS.
//!
//! Enforces:
//! - RSA public key bit-length floor (`>= 2048` bits by default, `<= 8192` bits)
//! - SHA-1 / MD5 / MD2 signature algorithm rejection (unless `allow_sha1 = true` for SHA-1)
//! - X.509 v3 `BasicConstraints` (`cA = true`, `pathLenConstraint`), `KeyUsage` (`keyCertSign`),
//!   and `ExtendedKeyUsage` (`id-kp-serverAuth` / `anyExtendedKeyUsage`)
//! - Strict RFC 6125 DNS + RFC 5280 IPv4/IPv6 SAN hostname verification (no partial wildcards,
//!   no TLD wildcards, no IP-in-DNS/CN matching)
//! - Bounded (`<= 16` certs), heap-free, out-of-order, `TRUSTED_FIRST` DFS chain builder with
//!   backtracking and adversarial step cap.
const std = @import("std");
const Io = std.Io;
const net = Io.net;
const Certificate = std.crypto.Certificate;
const der = Certificate.der;
const TrustStore = @import("trust.zig").TrustStore;

pub const max_chain_certs: usize = 16;
pub const min_rsa_bits: usize = 2048;
pub const max_rsa_bits: usize = 8192;

const max_dfs_steps: usize = 64;

const oid_basic_constraints = [_]u8{ 0x55, 0x1D, 0x13 }; // 2.5.29.19
const oid_key_usage = [_]u8{ 0x55, 0x1D, 0x0F }; // 2.5.29.15
const oid_subject_alt_name = [_]u8{ 0x55, 0x1D, 0x11 }; // 2.5.29.17
const oid_ext_key_usage = [_]u8{ 0x55, 0x1D, 0x25 }; // 2.5.29.37
const oid_kp_server_auth = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 }; // 1.3.6.1.5.5.7.3.1
const oid_any_eku = [_]u8{ 0x55, 0x1D, 0x25, 0x00 }; // 2.5.29.37.0
const oid_ec_pub_key = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };

pub const Policy = struct {
    min_rsa_bits: usize = min_rsa_bits,
    require_server_auth_eku: bool = true,
    enforce_basic_constraints: bool = true,
    enforce_key_usage: bool = true,
    allow_sha1: bool = false,
};

pub const Extensions = struct {
    has_basic_constraints: bool = false,
    is_ca: bool = false,
    path_len_constraint: ?u32 = null,
    has_key_usage: bool = false,
    key_usage_bits: u16 = 0,
    has_eku: bool = false,
    has_server_auth: bool = false,
    has_any_eku: bool = false,

    pub const ku_digital_signature: u16 = 1 << 0;
    pub const ku_non_repudiation: u16 = 1 << 1;
    pub const ku_key_encipherment: u16 = 1 << 2;
    pub const ku_data_encipherment: u16 = 1 << 3;
    pub const ku_key_agreement: u16 = 1 << 4;
    pub const ku_key_cert_sign: u16 = 1 << 5;
    pub const ku_crl_sign: u16 = 1 << 6;
    pub const ku_encipher_only: u16 = 1 << 7;
    pub const ku_decipher_only: u16 = 1 << 8;
};

/// Parses DER `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`
/// (the raw BIT STRING payload returned by `Certificate.Parsed.pubKey()`) and checks
/// that the modulus bit length lies within `[min_bits, max_rsa_bits]` and the public
/// exponent is an odd integer `>= 3`.
pub fn checkRsaKeyBits(pub_key_der: []const u8, min_bits: usize) error{CertificateWeakRsaKey}!void {
    const seq = parseDerElement(pub_key_der, 0, pub_key_der.len) catch return error.CertificateWeakRsaKey;
    if (seq.identifier.class != .universal or
        seq.identifier.pc != .constructed or
        seq.identifier.tag != .sequence or
        seq.slice.end != pub_key_der.len)
    {
        return error.CertificateWeakRsaKey;
    }

    const modulus_elem = parseDerElement(pub_key_der, seq.slice.start, seq.slice.end) catch
        return error.CertificateWeakRsaKey;
    if (modulus_elem.identifier.class != .universal or
        modulus_elem.identifier.pc != .primitive or
        modulus_elem.identifier.tag != .integer)
    {
        return error.CertificateWeakRsaKey;
    }

    const exponent_elem = parseDerElement(pub_key_der, modulus_elem.slice.end, seq.slice.end) catch
        return error.CertificateWeakRsaKey;
    if (exponent_elem.identifier.class != .universal or
        exponent_elem.identifier.pc != .primitive or
        exponent_elem.identifier.tag != .integer or
        exponent_elem.slice.end != seq.slice.end)
    {
        return error.CertificateWeakRsaKey;
    }

    const modulus_raw = pub_key_der[modulus_elem.slice.start..modulus_elem.slice.end];
    if (modulus_raw.len == 0) return error.CertificateWeakRsaKey;
    // DER INTEGER uses two's complement; a positive modulus with MSB=1 must be prefixed with 0x00.
    // Strip all leading 0x00 bytes so an attacker cannot pad a short modulus to inflate bit length.
    const mod_start = firstNonZeroIndex(modulus_raw) orelse return error.CertificateWeakRsaKey;
    const magnitude = modulus_raw[mod_start..];
    if (magnitude.len > (max_rsa_bits / 8) + 1) return error.CertificateWeakRsaKey;

    const bit_len: usize = magnitude.len * 8 - @as(usize, @clz(magnitude[0]));
    if (bit_len < min_bits or bit_len > max_rsa_bits) {
        return error.CertificateWeakRsaKey;
    }

    const exponent_raw = pub_key_der[exponent_elem.slice.start..exponent_elem.slice.end];
    if (exponent_raw.len == 0) return error.CertificateWeakRsaKey;
    const exp_start = firstNonZeroIndex(exponent_raw) orelse return error.CertificateWeakRsaKey;
    const exp_mag = exponent_raw[exp_start..];
    if ((exp_mag[exp_mag.len - 1] & 1) == 0) return error.CertificateWeakRsaKey;
    if (exp_mag.len == 1 and exp_mag[0] < 3) return error.CertificateWeakRsaKey;
}

/// Returns `true` for cryptographically broken certificate signature algorithms
/// (SHA-1, MD5, and MD2).
pub fn isWeakSignatureAlgorithm(algo: Certificate.Algorithm) bool {
    return switch (algo) {
        .sha1WithRSAEncryption,
        .md2WithRSAEncryption,
        .md5WithRSAEncryption,
        => true,
        .sha224WithRSAEncryption,
        .sha256WithRSAEncryption,
        .sha384WithRSAEncryption,
        .sha512WithRSAEncryption,
        .ecdsa_with_SHA224,
        .ecdsa_with_SHA256,
        .ecdsa_with_SHA384,
        .ecdsa_with_SHA512,
        .curveEd25519,
        => false,
    };
}

pub const ParseExtensionsError = error{
    CertificateFieldHasInvalidLength,
    CertificateFieldHasWrongDataType,
    CertificateHasInvalidBitString,
    CertificateDuplicateExtension,
};

/// Parses X.509 v3 `BasicConstraints`, `KeyUsage`, and `ExtendedKeyUsage` extensions
/// from `parsed`.
pub fn parseExtensions(parsed: Certificate.Parsed) ParseExtensionsError!Extensions {
    return (try parseExtensionsWithSan(parsed)).ext;
}

/// Verifies `host` (DNS name or IPv4/IPv6 literal) against `parsed`'s SAN extension
/// (or CN fallback when SAN is absent and `host` is a DNS name).
pub fn verifyHostName(parsed: Certificate.Parsed, host: []const u8) !void {
    const info = try parseExtensionsWithSan(parsed);
    return verifyHostNameWithSan(parsed, info.san_slice, host);
}

/// Verifies a server-presented DER certificate chain against `host`, `trust`, `now_sec`,
/// and `policy` without heap allocation, supporting out-of-order intermediates,
/// `TRUSTED_FIRST` short-circuiting, and bounded DFS backtracking across cross-signed paths.
pub fn verifyServerChain(
    certs: []const []const u8,
    host: []const u8,
    trust: *TrustStore,
    io: Io,
    now_sec: i64,
    policy: Policy,
) !Certificate.Parsed {
    if (certs.len == 0) return error.EmptyCertificateChain;
    if (certs.len > max_chain_certs) return error.TooManyCertificates;
    if (host.len == 0) return error.CertificateHostMismatch;

    var parsed: [max_chain_certs]Certificate.Parsed = undefined;
    for (certs, 0..) |cert_der, idx| {
        try validateDerCertificateBounds(cert_der);
        parsed[idx] = try Certificate.parse(.{ .buffer = cert_der, .index = 0 });
    }

    const leaf = parsed[0];

    // Validate leaf certificate independently before chain building.
    try checkValidity(leaf, now_sec);
    const leaf_ext_info = try parseExtensionsWithSan(leaf);
    try verifyHostNameWithSan(leaf, leaf_ext_info.san_slice, host);
    try checkKeyPolicy(leaf, policy);
    try checkSignatureAlgorithmPolicy(leaf.signature_algorithm, policy);
    if (policy.require_server_auth_eku and leaf_ext_info.ext.has_eku and
        !leaf_ext_info.ext.has_server_auth and !leaf_ext_info.ext.has_any_eku)
    {
        return error.CertificateInvalidExtendedKeyUsage;
    }

    try trust.lock.lockShared(io);
    defer trust.lock.unlockShared(io);

    if (trust.count() == 0) return error.TlsCertificateNotVerified;

    const ChainError = Certificate.Parsed.VerifyError ||
        ParseExtensionsError ||
        error{
            CertificateWeakRsaKey,
            CertificateWeakSignatureAlgorithm,
            CertificateInvalidExtendedKeyUsage,
            CertificateNotCa,
            CertificatePathLenExceeded,
            CertificateInvalidKeyUsage,
        };

    const Frame = struct {
        cert_idx: usize,
        next_candidate: usize,
        non_self_issued_below: u32,
        trust_checked: bool,
    };

    var stack: [max_chain_certs]Frame = undefined;
    var stack_len: usize = 1;
    stack[0] = .{
        .cert_idx = 0,
        .next_candidate = 1,
        .non_self_issued_below = 0,
        .trust_checked = false,
    };

    var visited: [max_chain_certs]bool = @splat(false);
    visited[0] = true;

    // For memoizing dead ends: if node `idx` could not reach any trust anchor with
    // `non_self_issued_below == d`, it can never succeed at any depth >= d.
    var best_failed_depth: [max_chain_certs]u32 = @splat(std.math.maxInt(u32));

    var last_err: ?ChainError = null;
    var steps: usize = 0;

    while (stack_len > 0 and steps < max_dfs_steps) {
        const frame = &stack[stack_len - 1];
        const current = parsed[frame.cert_idx];

        // 1. TRUSTED_FIRST: check whether `current` is directly verified by a root in `trust`.
        if (!frame.trust_checked) {
            frame.trust_checked = true;
            steps += 1;
            if (verifyAgainstTrustStore(current, trust, now_sec, frame.non_self_issued_below, policy)) |_| {
                return leaf;
            } else |err| switch (err) {
                error.CertificateIssuerNotFound => {},
                else => |e| last_err = e,
            }
        }

        // 2. Search unvisited server-sent certificates for a valid issuer of `current`.
        var pushed = false;
        while (frame.next_candidate < certs.len and steps < max_dfs_steps) {
            const j = frame.next_candidate;
            frame.next_candidate += 1;

            if (visited[j]) continue;

            const candidate = parsed[j];
            if (!std.mem.eql(u8, current.issuer(), candidate.subject())) continue;

            const next_non_self_issued: u32 = frame.non_self_issued_below +
                @as(u32, if (std.mem.eql(u8, candidate.subject(), candidate.issuer())) 0 else 1);

            if (best_failed_depth[j] <= next_non_self_issued) continue;

            steps += 1;
            current.verify(candidate, now_sec) catch |err| {
                if (last_err == null) last_err = err;
                continue;
            };

            validateIntermediate(candidate, now_sec, frame.non_self_issued_below, policy) catch |err| {
                last_err = err;
                continue;
            };

            if (stack_len >= max_chain_certs) {
                last_err = error.CertificatePathLenExceeded;
                continue;
            }

            visited[j] = true;
            stack[stack_len] = .{
                .cert_idx = j,
                .next_candidate = 1,
                .non_self_issued_below = next_non_self_issued,
                .trust_checked = false,
            };
            stack_len += 1;
            pushed = true;
            break;
        }

        if (!pushed) {
            const popped = stack[stack_len - 1];
            stack_len -= 1;
            visited[popped.cert_idx] = false;
            best_failed_depth[popped.cert_idx] = @min(
                best_failed_depth[popped.cert_idx],
                popped.non_self_issued_below,
            );
        }
    }

    if (last_err) |err| return err;
    return error.TlsCertificateNotVerified;
}

// ============================================================================
// Internal Helpers
// ============================================================================

const ExtensionsWithSan = struct {
    ext: Extensions = .{},
    san_slice: ?[]const u8 = null,
};

fn verifyAgainstTrustStore(
    subject: Certificate.Parsed,
    trust: *const TrustStore,
    now_sec: i64,
    intermediates_below: u32,
    policy: Policy,
) !void {
    const bytes_index = trust.bundle.find(subject.issuer()) orelse
        return error.CertificateIssuerNotFound;
    const anchor_cert: Certificate = .{
        .buffer = trust.bundle.bytes.items,
        .index = bytes_index,
    };
    // Every certificate stored in `trust.bundle` was pre-parsed by `Bundle.parseCert`.
    const anchor = anchor_cert.parse() catch unreachable;

    try checkValidity(anchor, now_sec);
    try checkKeyPolicy(anchor, policy);

    if (policy.enforce_basic_constraints) {
        const anchor_ext = try parseExtensions(anchor);
        if (anchor_ext.path_len_constraint) |limit| {
            if (intermediates_below > limit) return error.CertificatePathLenExceeded;
        }
    }

    try subject.verify(anchor, now_sec);
}

fn validateIntermediate(
    cert: Certificate.Parsed,
    now_sec: i64,
    intermediates_below: u32,
    policy: Policy,
) !void {
    try checkValidity(cert, now_sec);
    try checkSignatureAlgorithmPolicy(cert.signature_algorithm, policy);
    try checkKeyPolicy(cert, policy);

    const ext = try parseExtensions(cert);
    if (policy.enforce_basic_constraints) {
        if (!ext.has_basic_constraints or !ext.is_ca) {
            return error.CertificateNotCa;
        }
        if (ext.path_len_constraint) |limit| {
            if (intermediates_below > limit) {
                return error.CertificatePathLenExceeded;
            }
        }
    }
    if (policy.enforce_key_usage and ext.has_key_usage) {
        if ((ext.key_usage_bits & Extensions.ku_key_cert_sign) == 0) {
            return error.CertificateInvalidKeyUsage;
        }
    }
    if (policy.require_server_auth_eku and ext.has_eku and
        !ext.has_server_auth and !ext.has_any_eku)
    {
        return error.CertificateInvalidExtendedKeyUsage;
    }
}

fn checkValidity(cert: Certificate.Parsed, now_sec: i64) error{ CertificateNotYetValid, CertificateExpired }!void {
    if (now_sec < 0 or @as(u64, @intCast(now_sec)) < cert.validity.not_before) {
        return error.CertificateNotYetValid;
    }
    if (@as(u64, @intCast(now_sec)) > cert.validity.not_after) {
        return error.CertificateExpired;
    }
}

fn checkKeyPolicy(cert: Certificate.Parsed, policy: Policy) error{CertificateWeakRsaKey}!void {
    switch (cert.pub_key_algo) {
        .rsaEncryption, .rsassa_pss => try checkRsaKeyBits(cert.pubKey(), policy.min_rsa_bits),
        .X9_62_id_ecPublicKey, .curveEd25519 => {},
    }
}

fn checkSignatureAlgorithmPolicy(
    algo: Certificate.Algorithm,
    policy: Policy,
) error{CertificateWeakSignatureAlgorithm}!void {
    switch (algo) {
        .md2WithRSAEncryption, .md5WithRSAEncryption => return error.CertificateWeakSignatureAlgorithm,
        .sha1WithRSAEncryption => if (!policy.allow_sha1) return error.CertificateWeakSignatureAlgorithm,
        else => {},
    }
}

fn firstNonZeroIndex(bytes: []const u8) ?usize {
    for (bytes, 0..) |b, i| {
        if (b != 0) return i;
    }
    return null;
}

fn parseDerElement(bytes: []const u8, index: usize, end_limit: usize) error{CertificateFieldHasInvalidLength}!der.Element {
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

/// Pre-validates DER certificate boundaries before calling `std.crypto.Certificate.parse`
/// so truncated or malformed wire certificates return an error instead of panicking.
fn validateDerCertificateBounds(cert_bytes: []const u8) error{
    CertificateFieldHasInvalidLength,
    CertificateFieldHasWrongDataType,
    CertificateHasInvalidBitString,
}!void {
    const certificate = try parseDerElement(cert_bytes, 0, cert_bytes.len);
    if (certificate.identifier.class != .universal or
        certificate.identifier.pc != .constructed or
        certificate.identifier.tag != .sequence)
    {
        return error.CertificateFieldHasWrongDataType;
    }

    const tbs = try parseDerElement(cert_bytes, certificate.slice.start, certificate.slice.end);
    if (tbs.identifier.class != .universal or
        tbs.identifier.pc != .constructed or
        tbs.identifier.tag != .sequence)
    {
        return error.CertificateFieldHasWrongDataType;
    }

    const version_elem = try parseDerElement(cert_bytes, tbs.slice.start, tbs.slice.end);
    const has_explicit_version = (@as(u8, @bitCast(version_elem.identifier)) == 0xA0);
    const serial = if (has_explicit_version)
        try parseDerElement(cert_bytes, version_elem.slice.end, tbs.slice.end)
    else
        version_elem;
    const tbs_sig = try parseDerElement(cert_bytes, serial.slice.end, tbs.slice.end);
    const issuer = try parseDerElement(cert_bytes, tbs_sig.slice.end, tbs.slice.end);
    const validity = try parseDerElement(cert_bytes, issuer.slice.end, tbs.slice.end);
    const not_before = try parseDerElement(cert_bytes, validity.slice.start, validity.slice.end);
    _ = try parseDerElement(cert_bytes, not_before.slice.end, validity.slice.end);

    const subject = try parseDerElement(cert_bytes, validity.slice.end, tbs.slice.end);
    var name_i: usize = subject.slice.start;
    while (name_i < subject.slice.end) {
        const rdn = try parseDerElement(cert_bytes, name_i, subject.slice.end);
        var rdn_i: usize = rdn.slice.start;
        while (rdn_i < rdn.slice.end) {
            const atav = try parseDerElement(cert_bytes, rdn_i, rdn.slice.end);
            var atav_i: usize = atav.slice.start;
            while (atav_i < atav.slice.end) {
                const ty_elem = try parseDerElement(cert_bytes, atav_i, atav.slice.end);
                const val = try parseDerElement(cert_bytes, ty_elem.slice.end, atav.slice.end);
                atav_i = val.slice.end;
            }
            rdn_i = atav.slice.end;
        }
        name_i = rdn.slice.end;
    }

    const pub_key_info = try parseDerElement(cert_bytes, subject.slice.end, tbs.slice.end);
    const pub_key_sig_algo = try parseDerElement(cert_bytes, pub_key_info.slice.start, pub_key_info.slice.end);
    const pub_key_algo_elem = try parseDerElement(cert_bytes, pub_key_sig_algo.slice.start, pub_key_sig_algo.slice.end);
    if (std.mem.eql(u8, cert_bytes[pub_key_algo_elem.slice.start..pub_key_algo_elem.slice.end], &oid_ec_pub_key)) {
        _ = try parseDerElement(cert_bytes, pub_key_algo_elem.slice.end, pub_key_sig_algo.slice.end);
    }
    const pub_key_elem = try parseDerElement(cert_bytes, pub_key_sig_algo.slice.end, pub_key_info.slice.end);
    if (pub_key_elem.identifier.tag != .bitstring) return error.CertificateFieldHasWrongDataType;
    if (pub_key_elem.slice.start >= pub_key_elem.slice.end) return error.CertificateHasInvalidBitString;

    if (has_explicit_version and pub_key_info.slice.end < tbs.slice.end) {
        const outer_ext = try parseDerElement(cert_bytes, pub_key_info.slice.end, tbs.slice.end);
        if (outer_ext.identifier.tag == .bitstring) {
            const extensions = try parseDerElement(cert_bytes, outer_ext.slice.start, outer_ext.slice.end);
            var ext_i: usize = extensions.slice.start;
            while (ext_i < extensions.slice.end) {
                const extension = try parseDerElement(cert_bytes, ext_i, extensions.slice.end);
                ext_i = extension.slice.end;
                const oid_elem = try parseDerElement(cert_bytes, extension.slice.start, extension.slice.end);
                const next_elem = try parseDerElement(cert_bytes, oid_elem.slice.end, extension.slice.end);
                if (next_elem.identifier.tag == .boolean) {
                    _ = try parseDerElement(cert_bytes, next_elem.slice.end, extension.slice.end);
                }
            }
        }
    }

    const sig_algo = try parseDerElement(cert_bytes, tbs.slice.end, certificate.slice.end);
    _ = try parseDerElement(cert_bytes, sig_algo.slice.start, sig_algo.slice.end);
    const sig_elem = try parseDerElement(cert_bytes, sig_algo.slice.end, certificate.slice.end);
    if (sig_elem.identifier.tag != .bitstring) return error.CertificateFieldHasWrongDataType;
    if (sig_elem.slice.start >= sig_elem.slice.end) return error.CertificateHasInvalidBitString;
}

fn parseExtensionsWithSan(parsed: Certificate.Parsed) ParseExtensionsError!ExtensionsWithSan {
    var result: ExtensionsWithSan = .{};
    const bytes = parsed.certificate.buffer;
    const tbs = try parseDerElement(bytes, parsed.message_slice.start, parsed.message_slice.end);
    if (tbs.identifier.class != .universal or
        tbs.identifier.pc != .constructed or
        tbs.identifier.tag != .sequence)
    {
        return error.CertificateFieldHasWrongDataType;
    }

    const version_elem = try parseDerElement(bytes, tbs.slice.start, tbs.slice.end);
    const serial = if (@as(u8, @bitCast(version_elem.identifier)) == 0xA0)
        try parseDerElement(bytes, version_elem.slice.end, tbs.slice.end)
    else
        version_elem;
    const tbs_sig = try parseDerElement(bytes, serial.slice.end, tbs.slice.end);
    const issuer = try parseDerElement(bytes, tbs_sig.slice.end, tbs.slice.end);
    const validity = try parseDerElement(bytes, issuer.slice.end, tbs.slice.end);
    const subject = try parseDerElement(bytes, validity.slice.end, tbs.slice.end);
    const pub_key_info = try parseDerElement(bytes, subject.slice.end, tbs.slice.end);

    var saw_extensions = false;
    var pos: usize = pub_key_info.slice.end;
    while (pos < tbs.slice.end) {
        const opt = try parseDerElement(bytes, pos, tbs.slice.end);
        pos = opt.slice.end;

        if (opt.identifier.class != .context_specific) {
            return error.CertificateFieldHasWrongDataType;
        }
        const ctx_tag: u5 = @backingInt(opt.identifier.tag);
        switch (ctx_tag) {
            1, 2 => {
                // issuerUniqueID [1], subjectUniqueID [2] (valid in v2/v3 only).
                if (parsed.version == .v1) return error.CertificateFieldHasWrongDataType;
            },
            3 => {
                // extensions [3] EXPLICIT Extensions (valid in v3 only).
                if (parsed.version != .v3 or opt.identifier.pc != .constructed) {
                    return error.CertificateFieldHasWrongDataType;
                }
                if (saw_extensions) return error.CertificateDuplicateExtension;
                saw_extensions = true;

                const extensions_seq = try parseDerElement(bytes, opt.slice.start, opt.slice.end);
                if (extensions_seq.identifier.class != .universal or
                    extensions_seq.identifier.pc != .constructed or
                    extensions_seq.identifier.tag != .sequence or
                    extensions_seq.slice.end != opt.slice.end)
                {
                    return error.CertificateFieldHasWrongDataType;
                }

                var ext_i: usize = extensions_seq.slice.start;
                while (ext_i < extensions_seq.slice.end) {
                    const ext_seq = try parseDerElement(bytes, ext_i, extensions_seq.slice.end);
                    ext_i = ext_seq.slice.end;
                    if (ext_seq.identifier.class != .universal or
                        ext_seq.identifier.pc != .constructed or
                        ext_seq.identifier.tag != .sequence)
                    {
                        return error.CertificateFieldHasWrongDataType;
                    }

                    const oid_elem = try parseDerElement(bytes, ext_seq.slice.start, ext_seq.slice.end);
                    if (oid_elem.identifier.class != .universal or
                        oid_elem.identifier.pc != .primitive or
                        oid_elem.identifier.tag != .object_identifier)
                    {
                        return error.CertificateFieldHasWrongDataType;
                    }
                    const oid = bytes[oid_elem.slice.start..oid_elem.slice.end];

                    const next_elem = try parseDerElement(bytes, oid_elem.slice.end, ext_seq.slice.end);
                    const ext_val_elem = if (next_elem.identifier.class == .universal and
                        next_elem.identifier.pc == .primitive and
                        next_elem.identifier.tag == .boolean)
                    blk: {
                        if (next_elem.slice.end - next_elem.slice.start != 1) {
                            return error.CertificateFieldHasInvalidLength;
                        }
                        break :blk try parseDerElement(bytes, next_elem.slice.end, ext_seq.slice.end);
                    } else next_elem;

                    if (ext_val_elem.identifier.class != .universal or
                        ext_val_elem.identifier.pc != .primitive or
                        ext_val_elem.identifier.tag != .octetstring or
                        ext_val_elem.slice.end != ext_seq.slice.end)
                    {
                        return error.CertificateFieldHasWrongDataType;
                    }

                    const val = bytes[ext_val_elem.slice.start..ext_val_elem.slice.end];
                    if (std.mem.eql(u8, oid, &oid_basic_constraints)) {
                        if (result.ext.has_basic_constraints) return error.CertificateDuplicateExtension;
                        try parseBasicConstraints(val, &result.ext);
                    } else if (std.mem.eql(u8, oid, &oid_key_usage)) {
                        if (result.ext.has_key_usage) return error.CertificateDuplicateExtension;
                        try parseKeyUsage(val, &result.ext);
                    } else if (std.mem.eql(u8, oid, &oid_ext_key_usage)) {
                        if (result.ext.has_eku) return error.CertificateDuplicateExtension;
                        try parseExtendedKeyUsage(val, &result.ext);
                    } else if (std.mem.eql(u8, oid, &oid_subject_alt_name)) {
                        if (result.san_slice != null) return error.CertificateDuplicateExtension;
                        result.san_slice = val;
                    }
                }
            },
            else => return error.CertificateFieldHasWrongDataType,
        }
    }

    if (result.san_slice == null and parsed.subjectAltName().len > 0) {
        result.san_slice = parsed.subjectAltName();
    }
    return result;
}

fn parseBasicConstraints(val: []const u8, ext: *Extensions) ParseExtensionsError!void {
    const seq = try parseDerElement(val, 0, val.len);
    if (seq.identifier.class != .universal or
        seq.identifier.pc != .constructed or
        seq.identifier.tag != .sequence or
        seq.slice.end != val.len)
    {
        return error.CertificateFieldHasWrongDataType;
    }

    ext.has_basic_constraints = true;
    ext.is_ca = false;
    ext.path_len_constraint = null;

    var pos: usize = seq.slice.start;
    if (pos < seq.slice.end) {
        const first = try parseDerElement(val, pos, seq.slice.end);
        pos = first.slice.end;
        if (first.identifier.class == .universal and
            first.identifier.pc == .primitive and
            first.identifier.tag == .boolean)
        {
            if (first.slice.end - first.slice.start != 1) {
                return error.CertificateFieldHasInvalidLength;
            }
            ext.is_ca = (val[first.slice.start] != 0);
        } else if (first.identifier.class == .universal and
            first.identifier.pc == .primitive and
            first.identifier.tag == .integer)
        {
            ext.path_len_constraint = try parseNonNegativeU32(val[first.slice.start..first.slice.end]);
        } else {
            return error.CertificateFieldHasWrongDataType;
        }
    }

    if (pos < seq.slice.end) {
        if (ext.path_len_constraint != null) return error.CertificateFieldHasInvalidLength;
        const second = try parseDerElement(val, pos, seq.slice.end);
        pos = second.slice.end;
        if (second.identifier.class != .universal or
            second.identifier.pc != .primitive or
            second.identifier.tag != .integer)
        {
            return error.CertificateFieldHasWrongDataType;
        }
        ext.path_len_constraint = try parseNonNegativeU32(val[second.slice.start..second.slice.end]);
    }

    if (pos != seq.slice.end) return error.CertificateFieldHasInvalidLength;
}

fn parseNonNegativeU32(int_bytes: []const u8) error{CertificateFieldHasInvalidLength}!u32 {
    if (int_bytes.len == 0) return error.CertificateFieldHasInvalidLength;
    if ((int_bytes[0] & 0x80) != 0) return error.CertificateFieldHasInvalidLength;

    const first_nz = firstNonZeroIndex(int_bytes) orelse return 0;
    const mag = int_bytes[first_nz..];
    if (mag.len > 4) return std.math.maxInt(u32);

    var value: u32 = 0;
    for (mag) |b| {
        value = (value << 8) | b;
    }
    return value;
}

fn parseKeyUsage(val: []const u8, ext: *Extensions) ParseExtensionsError!void {
    const bs = try parseDerElement(val, 0, val.len);
    if (bs.identifier.class != .universal or
        bs.identifier.pc != .primitive or
        bs.identifier.tag != .bitstring or
        bs.slice.end != val.len)
    {
        return error.CertificateFieldHasWrongDataType;
    }

    const raw = val[bs.slice.start..bs.slice.end];
    if (raw.len == 0) return error.CertificateHasInvalidBitString;
    const unused_bits = raw[0];
    if (unused_bits > 7) return error.CertificateHasInvalidBitString;
    const bit_bytes = raw[1..];
    if (bit_bytes.len == 0 and unused_bits != 0) return error.CertificateHasInvalidBitString;

    const total_bits: usize = if (bit_bytes.len == 0) 0 else bit_bytes.len * 8 - unused_bits;
    const bits_to_read: usize = @min(total_bits, 16);
    var ku_bits: u16 = 0;
    for (0..bits_to_read) |bit_idx| {
        const byte_idx = bit_idx / 8;
        const shift: u3 = @intCast(7 - (bit_idx % 8));
        if (((bit_bytes[byte_idx] >> shift) & 1) != 0) {
            ku_bits |= @as(u16, 1) << @as(u4, @intCast(bit_idx));
        }
    }

    ext.has_key_usage = true;
    ext.key_usage_bits = ku_bits;
}

fn parseExtendedKeyUsage(val: []const u8, ext: *Extensions) ParseExtensionsError!void {
    const seq = try parseDerElement(val, 0, val.len);
    if (seq.identifier.class != .universal or
        seq.identifier.pc != .constructed or
        seq.identifier.tag != .sequence or
        seq.slice.end != val.len)
    {
        return error.CertificateFieldHasWrongDataType;
    }

    ext.has_eku = true;
    var pos: usize = seq.slice.start;
    while (pos < seq.slice.end) {
        const oid_elem = try parseDerElement(val, pos, seq.slice.end);
        pos = oid_elem.slice.end;
        if (oid_elem.identifier.class != .universal or
            oid_elem.identifier.pc != .primitive or
            oid_elem.identifier.tag != .object_identifier)
        {
            return error.CertificateFieldHasWrongDataType;
        }
        const kp_oid = val[oid_elem.slice.start..oid_elem.slice.end];
        if (std.mem.eql(u8, kp_oid, &oid_kp_server_auth)) {
            ext.has_server_auth = true;
        } else if (std.mem.eql(u8, kp_oid, &oid_any_eku)) {
            ext.has_any_eku = true;
        }
    }
}

const ParsedIp = union(enum) {
    v4: [4]u8,
    v6: [16]u8,
};

fn parseIpLiteral(host: []const u8) ?ParsedIp {
    if (net.Ip4Address.parse(host, 0)) |ip4| {
        return .{ .v4 = ip4.bytes };
    } else |_| {}

    const unbracketed = if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']')
        host[1 .. host.len - 1]
    else
        host;
    if (net.Ip6Address.parse(unbracketed, 0)) |ip6| {
        return .{ .v6 = ip6.bytes };
    } else |_| {}

    return null;
}

fn verifyHostNameWithSan(
    parsed: Certificate.Parsed,
    san_slice: ?[]const u8,
    host: []const u8,
) error{ CertificateHostMismatch, CertificateFieldHasInvalidLength, CertificateFieldHasWrongDataType }!void {
    if (host.len == 0) return error.CertificateHostMismatch;
    for (host) |c| {
        if (c <= 0x20 or c == 0x7F) return error.CertificateHostMismatch;
    }

    if (parseIpLiteral(host)) |target_ip| {
        // RFC 5280 / RFC 6125: IP literals MUST match an iPAddress SAN (never dNSName or CN).
        const san_bytes = san_slice orelse return error.CertificateHostMismatch;
        const general_names = try parseDerElement(san_bytes, 0, san_bytes.len);
        if (general_names.identifier.class != .universal or
            general_names.identifier.pc != .constructed or
            general_names.identifier.tag != .sequence or
            general_names.slice.end != san_bytes.len)
        {
            return error.CertificateFieldHasWrongDataType;
        }

        var pos: usize = general_names.slice.start;
        while (pos < general_names.slice.end) {
            const gn = try parseDerElement(san_bytes, pos, general_names.slice.end);
            pos = gn.slice.end;
            if (gn.identifier.class != .context_specific) continue;
            const gn_tag: Certificate.GeneralNameTag = @fromBackingInt(@backingInt(gn.identifier.tag));
            if (gn_tag == .iPAddress) {
                const ip_octets = san_bytes[gn.slice.start..gn.slice.end];
                switch (target_ip) {
                    .v4 => |expected| if (ip_octets.len == 4 and std.mem.eql(u8, ip_octets, &expected)) return,
                    .v6 => |expected| if (ip_octets.len == 16 and std.mem.eql(u8, ip_octets, &expected)) return,
                }
            }
        }
        return error.CertificateHostMismatch;
    }

    // Reject wildcards or brackets in the queried hostname itself.
    if (std.mem.findScalar(u8, host, '*') != null) return error.CertificateHostMismatch;
    if (host[0] == '[' or host[host.len - 1] == ']') return error.CertificateHostMismatch;

    const normalized_host = trimSingleTrailingDot(host);
    if (normalized_host.len == 0) return error.CertificateHostMismatch;

    if (san_slice) |san_bytes| {
        // RFC 6125 §6.4.4: when SAN is present, NEVER fall back to CN.
        const general_names = try parseDerElement(san_bytes, 0, san_bytes.len);
        if (general_names.identifier.class != .universal or
            general_names.identifier.pc != .constructed or
            general_names.identifier.tag != .sequence or
            general_names.slice.end != san_bytes.len)
        {
            return error.CertificateFieldHasWrongDataType;
        }

        var pos: usize = general_names.slice.start;
        while (pos < general_names.slice.end) {
            const gn = try parseDerElement(san_bytes, pos, general_names.slice.end);
            pos = gn.slice.end;
            if (gn.identifier.class != .context_specific) continue;
            const gn_tag: Certificate.GeneralNameTag = @fromBackingInt(@backingInt(gn.identifier.tag));
            if (gn_tag == .dNSName) {
                const dns_name = san_bytes[gn.slice.start..gn.slice.end];
                if (matchDnsName(normalized_host, dns_name)) return;
            }
        }
        return error.CertificateHostMismatch;
    }

    // Legacy fallback to CN only when SAN extension is absent.
    const cn = parsed.commonName();
    if (matchDnsName(normalized_host, cn)) return;
    return error.CertificateHostMismatch;
}

fn trimSingleTrailingDot(s: []const u8) []const u8 {
    if (s.len > 0 and s[s.len - 1] == '.') return s[0 .. s.len - 1];
    return s;
}

fn matchDnsName(host: []const u8, raw_pattern: []const u8) bool {
    if (host.len == 0 or raw_pattern.len == 0) return false;
    for (raw_pattern) |c| {
        if (c <= 0x20 or c == 0x7F) return false;
    }

    const pattern = trimSingleTrailingDot(raw_pattern);
    if (pattern.len == 0) return false;

    if (std.mem.findScalar(u8, pattern, '*') == null) {
        return std.ascii.eqlIgnoreCase(host, pattern);
    }

    // RFC 6125 §6.4.3: wildcard must be the entire leftmost label ("*.rest.of.domain"),
    // no partial wildcards (e.g. "a*.example.com"), no multiple wildcards, no TLD wildcards.
    if (!std.mem.startsWith(u8, pattern, "*.")) return false;
    const suffix = pattern[2..];
    if (suffix.len == 0) return false;
    if (std.mem.findScalar(u8, suffix, '*') != null) return false;
    if (suffix[0] == '.' or suffix[suffix.len - 1] == '.') return false;
    if (std.mem.find(u8, suffix, "..") != null) return false;
    // Reject single-label TLD wildcards like "*.com".
    if (std.mem.findScalar(u8, suffix, '.') == null) return false;

    const dot_pos = std.mem.findScalar(u8, host, '.') orelse return false;
    // Leftmost label must be non-empty (rejects ".example.com" matching "*.example.com").
    if (dot_pos == 0) return false;
    const host_suffix = host[dot_pos + 1 ..];
    return std.ascii.eqlIgnoreCase(suffix, host_suffix);
}

// ============================================================================
// Unit Tests
// ============================================================================

const TestPki = struct {
    const Ed25519 = std.crypto.sign.Ed25519;

    const KeySpec = union(enum) {
        ed25519: Ed25519.KeyPair,
        rsa_synthetic: struct {
            modulus_bits: usize,
            exponent: []const u8 = &.{ 0x01, 0x00, 0x01 },
        },
    };

    const SigSpec = enum {
        ed25519,
        sha1_rsa_fake,
        md5_rsa_fake,
    };

    const SanEntry = union(enum) {
        dns: []const u8,
        ip4: [4]u8,
        ip6: [16]u8,
    };

    const CertSpec = struct {
        subject_cn: []const u8,
        issuer_cn: []const u8,
        subject_key: KeySpec,
        issuer_signer: ?Ed25519.KeyPair = null,
        sig_spec: SigSpec = .ed25519,
        not_before: []const u8 = "200101000000Z",
        not_after: []const u8 = "491231235959Z",
        serial: u8 = 1,
        basic_constraints: ?struct {
            is_ca: bool,
            path_len: ?u32 = null,
            critical: bool = true,
        } = null,
        key_usage: ?struct {
            unused_bits: u8,
            bytes: []const u8,
            critical: bool = true,
        } = null,
        eku_oids: ?[]const []const u8 = null,
        sans: ?[]const SanEntry = null,
        include_issuer_unique_id: bool = false,
        version: enum { v1, v3 } = .v3,
    };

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

    fn buildRsaPubKeyDer(gpa: std.mem.Allocator, modulus_bits: usize, exponent: []const u8) ![]u8 {
        const byte_len = (modulus_bits + 7) / 8;
        const top_bit_in_byte: u3 = @intCast((modulus_bits - 1) % 8);
        const first_byte: u8 = @as(u8, 1) << top_bit_in_byte;
        const needs_sign_zero = (first_byte & 0x80) != 0;

        var mod_bytes: std.ArrayList(u8) = .empty;
        defer mod_bytes.deinit(gpa);
        if (needs_sign_zero) try mod_bytes.append(gpa, 0x00);
        try mod_bytes.append(gpa, first_byte);
        if (byte_len > 1) {
            try mod_bytes.appendNTimes(gpa, 0x55, byte_len - 1);
            mod_bytes.items[mod_bytes.items.len - 1] |= 1;
        }

        var seq_inner: std.ArrayList(u8) = .empty;
        defer seq_inner.deinit(gpa);
        try appendTlv(gpa, &seq_inner, 0x02, mod_bytes.items);
        try appendTlv(gpa, &seq_inner, 0x02, exponent);

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(gpa);
        try appendTlv(gpa, &out, 0x30, seq_inner.items);
        return out.toOwnedSlice(gpa);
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

    fn appendExtension(
        gpa: std.mem.Allocator,
        exts_inner: *std.ArrayList(u8),
        oid: []const u8,
        critical: bool,
        value_der: []const u8,
    ) !void {
        var ext_inner: std.ArrayList(u8) = .empty;
        defer ext_inner.deinit(gpa);
        try appendTlv(gpa, &ext_inner, 0x06, oid);
        if (critical) {
            try appendTlv(gpa, &ext_inner, 0x01, &.{0xFF});
        }
        try appendTlv(gpa, &ext_inner, 0x04, value_der);
        try appendTlv(gpa, exts_inner, 0x30, ext_inner.items);
    }

    fn buildCert(gpa: std.mem.Allocator, spec: CertSpec) ![]u8 {
        var sig_algo: std.ArrayList(u8) = .empty;
        defer sig_algo.deinit(gpa);
        {
            var inner: std.ArrayList(u8) = .empty;
            defer inner.deinit(gpa);
            switch (spec.sig_spec) {
                .ed25519 => try appendTlv(gpa, &inner, 0x06, &.{ 0x2B, 0x65, 0x70 }),
                .sha1_rsa_fake => {
                    try appendTlv(gpa, &inner, 0x06, &.{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05 });
                    try appendTlv(gpa, &inner, 0x05, &.{});
                },
                .md5_rsa_fake => {
                    try appendTlv(gpa, &inner, 0x06, &.{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x04 });
                    try appendTlv(gpa, &inner, 0x05, &.{});
                },
            }
            try appendTlv(gpa, &sig_algo, 0x30, inner.items);
        }

        const issuer_name = try buildName(gpa, spec.issuer_cn);
        defer gpa.free(issuer_name);
        const subject_name = try buildName(gpa, spec.subject_cn);
        defer gpa.free(subject_name);

        var validity: std.ArrayList(u8) = .empty;
        defer validity.deinit(gpa);
        {
            var inner: std.ArrayList(u8) = .empty;
            defer inner.deinit(gpa);
            try appendTlv(gpa, &inner, 0x17, spec.not_before);
            try appendTlv(gpa, &inner, 0x17, spec.not_after);
            try appendTlv(gpa, &validity, 0x30, inner.items);
        }

        var spki: std.ArrayList(u8) = .empty;
        defer spki.deinit(gpa);
        switch (spec.subject_key) {
            .ed25519 => |kp| {
                var inner: std.ArrayList(u8) = .empty;
                defer inner.deinit(gpa);
                var algo_inner: std.ArrayList(u8) = .empty;
                defer algo_inner.deinit(gpa);
                try appendTlv(gpa, &algo_inner, 0x06, &.{ 0x2B, 0x65, 0x70 });
                try appendTlv(gpa, &inner, 0x30, algo_inner.items);

                const pub_bytes = kp.public_key.toBytes();
                var bit_payload: [1 + pub_bytes.len]u8 = undefined;
                bit_payload[0] = 0;
                @memcpy(bit_payload[1..], &pub_bytes);
                try appendTlv(gpa, &inner, 0x03, &bit_payload);
                try appendTlv(gpa, &spki, 0x30, inner.items);
            },
            .rsa_synthetic => |rsa| {
                const rsa_der = try buildRsaPubKeyDer(gpa, rsa.modulus_bits, rsa.exponent);
                defer gpa.free(rsa_der);

                var inner: std.ArrayList(u8) = .empty;
                defer inner.deinit(gpa);
                var algo_inner: std.ArrayList(u8) = .empty;
                defer algo_inner.deinit(gpa);
                try appendTlv(gpa, &algo_inner, 0x06, &.{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 });
                try appendTlv(gpa, &algo_inner, 0x05, &.{});
                try appendTlv(gpa, &inner, 0x30, algo_inner.items);

                var bit_payload: std.ArrayList(u8) = .empty;
                defer bit_payload.deinit(gpa);
                try bit_payload.append(gpa, 0x00);
                try bit_payload.appendSlice(gpa, rsa_der);
                try appendTlv(gpa, &inner, 0x03, bit_payload.items);
                try appendTlv(gpa, &spki, 0x30, inner.items);
            },
        }

        var tbs_inner: std.ArrayList(u8) = .empty;
        defer tbs_inner.deinit(gpa);
        if (spec.version == .v3) {
            try appendTlv(gpa, &tbs_inner, 0xA0, &.{ 0x02, 0x01, 0x02 });
        }
        try appendTlv(gpa, &tbs_inner, 0x02, &.{spec.serial});
        try tbs_inner.appendSlice(gpa, sig_algo.items);
        try tbs_inner.appendSlice(gpa, issuer_name);
        try tbs_inner.appendSlice(gpa, validity.items);
        try tbs_inner.appendSlice(gpa, subject_name);
        try tbs_inner.appendSlice(gpa, spki.items);

        if (spec.include_issuer_unique_id) {
            try appendTlv(gpa, &tbs_inner, 0x81, &.{ 0x00, 0xAB, 0xCD });
        }

        var exts_inner: std.ArrayList(u8) = .empty;
        defer exts_inner.deinit(gpa);

        if (spec.basic_constraints) |bc| {
            var bc_inner: std.ArrayList(u8) = .empty;
            defer bc_inner.deinit(gpa);
            if (bc.is_ca) {
                try appendTlv(gpa, &bc_inner, 0x01, &.{0xFF});
            }
            if (bc.path_len) |pl| {
                const pl_byte: u8 = @intCast(pl);
                try appendTlv(gpa, &bc_inner, 0x02, &.{pl_byte});
            }
            var bc_seq: std.ArrayList(u8) = .empty;
            defer bc_seq.deinit(gpa);
            try appendTlv(gpa, &bc_seq, 0x30, bc_inner.items);
            try appendExtension(gpa, &exts_inner, &oid_basic_constraints, bc.critical, bc_seq.items);
        }

        if (spec.key_usage) |ku| {
            var bs_payload: std.ArrayList(u8) = .empty;
            defer bs_payload.deinit(gpa);
            try bs_payload.append(gpa, ku.unused_bits);
            try bs_payload.appendSlice(gpa, ku.bytes);
            var bs_der: std.ArrayList(u8) = .empty;
            defer bs_der.deinit(gpa);
            try appendTlv(gpa, &bs_der, 0x03, bs_payload.items);
            try appendExtension(gpa, &exts_inner, &oid_key_usage, ku.critical, bs_der.items);
        }

        if (spec.eku_oids) |oids| {
            var eku_inner: std.ArrayList(u8) = .empty;
            defer eku_inner.deinit(gpa);
            for (oids) |oid| {
                try appendTlv(gpa, &eku_inner, 0x06, oid);
            }
            var eku_seq: std.ArrayList(u8) = .empty;
            defer eku_seq.deinit(gpa);
            try appendTlv(gpa, &eku_seq, 0x30, eku_inner.items);
            try appendExtension(gpa, &exts_inner, &oid_ext_key_usage, false, eku_seq.items);
        }

        if (spec.sans) |sans| {
            var san_inner: std.ArrayList(u8) = .empty;
            defer san_inner.deinit(gpa);
            for (sans) |entry| {
                switch (entry) {
                    .dns => |name| try appendTlv(gpa, &san_inner, 0x82, name),
                    .ip4 => |ip| try appendTlv(gpa, &san_inner, 0x87, &ip),
                    .ip6 => |ip| try appendTlv(gpa, &san_inner, 0x87, &ip),
                }
            }
            var san_seq: std.ArrayList(u8) = .empty;
            defer san_seq.deinit(gpa);
            try appendTlv(gpa, &san_seq, 0x30, san_inner.items);
            try appendExtension(gpa, &exts_inner, &oid_subject_alt_name, false, san_seq.items);
        }

        if (exts_inner.items.len > 0) {
            var exts_seq: std.ArrayList(u8) = .empty;
            defer exts_seq.deinit(gpa);
            try appendTlv(gpa, &exts_seq, 0x30, exts_inner.items);
            try appendTlv(gpa, &tbs_inner, 0xA3, exts_seq.items);
        }

        var tbs: std.ArrayList(u8) = .empty;
        defer tbs.deinit(gpa);
        try appendTlv(gpa, &tbs, 0x30, tbs_inner.items);

        var cert_inner: std.ArrayList(u8) = .empty;
        defer cert_inner.deinit(gpa);
        try cert_inner.appendSlice(gpa, tbs.items);
        try cert_inner.appendSlice(gpa, sig_algo.items);

        if (spec.sig_spec == .ed25519) {
            const signer = spec.issuer_signer orelse switch (spec.subject_key) {
                .ed25519 => |kp| kp,
                .rsa_synthetic => unreachable,
            };
            const sig = try signer.sign(tbs.items, null);
            const sig_bytes = sig.toBytes();
            var sig_bit: [1 + sig_bytes.len]u8 = undefined;
            sig_bit[0] = 0;
            @memcpy(sig_bit[1..], &sig_bytes);
            try appendTlv(gpa, &cert_inner, 0x03, &sig_bit);
        } else {
            var fake_sig: [1 + 64]u8 = @splat(0x42);
            fake_sig[0] = 0;
            try appendTlv(gpa, &cert_inner, 0x03, &fake_sig);
        }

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
        try pem.appendSlice(gpa, b64);
        try pem.appendSlice(gpa, "\n-----END CERTIFICATE-----\n");
        return pem.toOwnedSlice(gpa);
    }

    fn makeTrustStore(gpa: std.mem.Allocator, io: Io, root_ders: []const []const u8) !TrustStore {
        var all_pem: std.ArrayList(u8) = .empty;
        defer all_pem.deinit(gpa);
        for (root_ders) |root_der| {
            const pem = try derToPem(gpa, root_der);
            defer gpa.free(pem);
            try all_pem.appendSlice(gpa, pem);
        }
        return TrustStore.fromPem(gpa, io, all_pem.items);
    }

    fn keyPair(seed_byte: u8) !Ed25519.KeyPair {
        return Ed25519.KeyPair.generateDeterministic(@splat(seed_byte));
    }
};

const test_now_sec: i64 = 1_800_000_000; // 2027-01-15 UTC (inside 2020..2049)

test "checkRsaKeyBits enforces exact bit bounds and rejects malformed/weak DER" {
    const gpa = std.testing.allocator;

    const rsa_1024 = try TestPki.buildRsaPubKeyDer(gpa, 1024, &.{ 0x01, 0x00, 0x01 });
    defer gpa.free(rsa_1024);
    try std.testing.expectError(error.CertificateWeakRsaKey, checkRsaKeyBits(rsa_1024, 2048));

    const rsa_2047 = try TestPki.buildRsaPubKeyDer(gpa, 2047, &.{ 0x01, 0x00, 0x01 });
    defer gpa.free(rsa_2047);
    try std.testing.expectError(error.CertificateWeakRsaKey, checkRsaKeyBits(rsa_2047, 2048));

    const rsa_2048 = try TestPki.buildRsaPubKeyDer(gpa, 2048, &.{ 0x01, 0x00, 0x01 });
    defer gpa.free(rsa_2048);
    try checkRsaKeyBits(rsa_2048, 2048);

    const rsa_4096 = try TestPki.buildRsaPubKeyDer(gpa, 4096, &.{ 0x01, 0x00, 0x01 });
    defer gpa.free(rsa_4096);
    try checkRsaKeyBits(rsa_4096, 2048);

    const rsa_8192 = try TestPki.buildRsaPubKeyDer(gpa, 8192, &.{ 0x01, 0x00, 0x01 });
    defer gpa.free(rsa_8192);
    try checkRsaKeyBits(rsa_8192, 2048);

    const rsa_8193 = try TestPki.buildRsaPubKeyDer(gpa, 8193, &.{ 0x01, 0x00, 0x01 });
    defer gpa.free(rsa_8193);
    try std.testing.expectError(error.CertificateWeakRsaKey, checkRsaKeyBits(rsa_8193, 2048));

    // Even or trivial exponent (e = 2, e = 1) must be rejected.
    const rsa_bad_exp = try TestPki.buildRsaPubKeyDer(gpa, 2048, &.{0x02});
    defer gpa.free(rsa_bad_exp);
    try std.testing.expectError(error.CertificateWeakRsaKey, checkRsaKeyBits(rsa_bad_exp, 2048));

    // Truncated / garbage DER must return error, never panic.
    try std.testing.expectError(error.CertificateWeakRsaKey, checkRsaKeyBits(&.{}, 2048));
    try std.testing.expectError(error.CertificateWeakRsaKey, checkRsaKeyBits(&.{ 0x30, 0x82, 0x01 }, 2048));
    try std.testing.expectError(error.CertificateWeakRsaKey, checkRsaKeyBits(&.{ 0x30, 0x00 }, 2048));

    // Zero-padded short modulus (128 leading 0x00 bytes + 1024-bit modulus) must still be rejected.
    var padded_mod: [256]u8 = @splat(0);
    padded_mod[128] = 0x80;
    padded_mod[255] = 0x01;
    var seq_inner: std.ArrayList(u8) = .empty;
    defer seq_inner.deinit(gpa);
    try TestPki.appendTlv(gpa, &seq_inner, 0x02, &padded_mod);
    try TestPki.appendTlv(gpa, &seq_inner, 0x02, &.{ 0x01, 0x00, 0x01 });
    var padded_der: std.ArrayList(u8) = .empty;
    defer padded_der.deinit(gpa);
    try TestPki.appendTlv(gpa, &padded_der, 0x30, seq_inner.items);
    try std.testing.expectError(error.CertificateWeakRsaKey, checkRsaKeyBits(padded_der.items, 2048));
}

test "isWeakSignatureAlgorithm flags SHA-1, MD5, and MD2 only" {
    try std.testing.expect(isWeakSignatureAlgorithm(.sha1WithRSAEncryption));
    try std.testing.expect(isWeakSignatureAlgorithm(.md5WithRSAEncryption));
    try std.testing.expect(isWeakSignatureAlgorithm(.md2WithRSAEncryption));

    try std.testing.expect(!isWeakSignatureAlgorithm(.sha256WithRSAEncryption));
    try std.testing.expect(!isWeakSignatureAlgorithm(.sha384WithRSAEncryption));
    try std.testing.expect(!isWeakSignatureAlgorithm(.sha512WithRSAEncryption));
    try std.testing.expect(!isWeakSignatureAlgorithm(.ecdsa_with_SHA256));
    try std.testing.expect(!isWeakSignatureAlgorithm(.ecdsa_with_SHA384));
    try std.testing.expect(!isWeakSignatureAlgorithm(.ecdsa_with_SHA512));
    try std.testing.expect(!isWeakSignatureAlgorithm(.curveEd25519));
}

test "parseExtensions extracts BasicConstraints, KeyUsage MSB-first bits, and EKU" {
    const gpa = std.testing.allocator;
    const kp = try TestPki.keyPair(0x01);

    const oid_client_auth = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 };

    // CA cert with BasicConstraints(cA=true, pathLen=2), KeyUsage(keyCertSign | cRLSign = 0x06, unused=1),
    // EKU(serverAuth), and an optional issuerUniqueID before [3] extensions.
    const ca_der = try TestPki.buildCert(gpa, .{
        .subject_cn = "Ext CA",
        .issuer_cn = "Ext CA",
        .subject_key = .{ .ed25519 = kp },
        .basic_constraints = .{ .is_ca = true, .path_len = 2, .critical = true },
        .key_usage = .{ .unused_bits = 1, .bytes = &.{0x06}, .critical = true },
        .eku_oids = &.{&oid_kp_server_auth},
        .include_issuer_unique_id = true,
    });
    defer gpa.free(ca_der);

    const parsed = try Certificate.parse(.{ .buffer = ca_der, .index = 0 });
    const ext = try parseExtensions(parsed);

    try std.testing.expect(ext.has_basic_constraints);
    try std.testing.expect(ext.is_ca);
    try std.testing.expectEqual(@as(?u32, 2), ext.path_len_constraint);
    try std.testing.expect(ext.has_key_usage);
    try std.testing.expectEqual(Extensions.ku_key_cert_sign | Extensions.ku_crl_sign, ext.key_usage_bits);
    try std.testing.expect(ext.has_eku);
    try std.testing.expect(ext.has_server_auth);
    try std.testing.expect(!ext.has_any_eku);

    // Leaf cert with digitalSignature(0) + keyEncipherment(2) + decipherOnly(8), EKU=[clientAuth, anyEKU].
    // Bit 0 = 0x80, Bit 2 = 0x20 => byte 0 = 0xA0; Bit 8 = 0x80 => byte 1 = 0x80; unused = 7.
    const leaf_der = try TestPki.buildCert(gpa, .{
        .subject_cn = "leaf.example.com",
        .issuer_cn = "Ext CA",
        .subject_key = .{ .ed25519 = kp },
        .basic_constraints = .{ .is_ca = false, .critical = false },
        .key_usage = .{ .unused_bits = 7, .bytes = &.{ 0xA0, 0x80 }, .critical = false },
        .eku_oids = &.{ &oid_client_auth, &oid_any_eku },
    });
    defer gpa.free(leaf_der);

    const parsed_leaf = try Certificate.parse(.{ .buffer = leaf_der, .index = 0 });
    const leaf_ext = try parseExtensions(parsed_leaf);

    try std.testing.expect(leaf_ext.has_basic_constraints);
    try std.testing.expect(!leaf_ext.is_ca);
    try std.testing.expectEqual(@as(?u32, null), leaf_ext.path_len_constraint);
    try std.testing.expect(leaf_ext.has_key_usage);
    try std.testing.expectEqual(
        Extensions.ku_digital_signature | Extensions.ku_key_encipherment | Extensions.ku_decipher_only,
        leaf_ext.key_usage_bits,
    );
    try std.testing.expect(leaf_ext.has_eku);
    try std.testing.expect(!leaf_ext.has_server_auth);
    try std.testing.expect(leaf_ext.has_any_eku);

    // v1 cert has no extensions.
    const v1_der = try TestPki.buildCert(gpa, .{
        .subject_cn = "V1 Root",
        .issuer_cn = "V1 Root",
        .subject_key = .{ .ed25519 = kp },
        .version = .v1,
    });
    defer gpa.free(v1_der);
    const parsed_v1 = try Certificate.parse(.{ .buffer = v1_der, .index = 0 });
    const v1_ext = try parseExtensions(parsed_v1);
    try std.testing.expect(!v1_ext.has_basic_constraints);
    try std.testing.expect(!v1_ext.has_key_usage);
    try std.testing.expect(!v1_ext.has_eku);
}

test "verifyHostName enforces RFC 6125 wildcards and RFC 5280 IP SANs" {
    const gpa = std.testing.allocator;
    const kp = try TestPki.keyPair(0x02);

    const cert_der = try TestPki.buildCert(gpa, .{
        .subject_cn = "fallback.other.org",
        .issuer_cn = "Root",
        .subject_key = .{ .ed25519 = kp },
        .sans = &.{
            .{ .dns = "*.example.com" },
            .{ .dns = "a*.partial.example.com" },
            .{ .dns = "*.com" },
            .{ .dns = "127.0.0.2" },
            .{ .dns = "*.0.0.1" },
            .{ .ip4 = .{ 127, 0, 0, 1 } },
            .{ .ip6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } },
        },
    });
    defer gpa.free(cert_der);
    const parsed = try Certificate.parse(.{ .buffer = cert_der, .index = 0 });

    // Valid DNS wildcard and case-insensitivity.
    try verifyHostName(parsed, "api.example.com");
    try verifyHostName(parsed, "API.EXAMPLE.COM");
    try verifyHostName(parsed, "api.example.com.");

    // Valid IPv4 and IPv6 SAN matches.
    try verifyHostName(parsed, "127.0.0.1");
    try verifyHostName(parsed, "::1");
    try verifyHostName(parsed, "[::1]");
    try verifyHostName(parsed, "0:0:0:0:0:0:0:1");

    // Must NOT fall back to CN when SAN is present.
    try std.testing.expectError(error.CertificateHostMismatch, verifyHostName(parsed, "fallback.other.org"));

    // CN fallback applies for DNS when SAN is absent, but NEVER for IP literals.
    const cn_only_dns_der = try TestPki.buildCert(gpa, .{
        .subject_cn = "only-cn.example.com",
        .issuer_cn = "Root",
        .subject_key = .{ .ed25519 = kp },
    });
    defer gpa.free(cn_only_dns_der);
    const parsed_cn_dns = try Certificate.parse(.{ .buffer = cn_only_dns_der, .index = 0 });
    try verifyHostName(parsed_cn_dns, "only-cn.example.com");
    try std.testing.expectError(error.CertificateHostMismatch, verifyHostName(parsed_cn_dns, "other.example.com"));

    const cn_only_ip_der = try TestPki.buildCert(gpa, .{
        .subject_cn = "127.0.0.1",
        .issuer_cn = "Root",
        .subject_key = .{ .ed25519 = kp },
    });
    defer gpa.free(cn_only_ip_der);
    const parsed_cn_ip = try Certificate.parse(.{ .buffer = cn_only_ip_der, .index = 0 });
    try std.testing.expectError(error.CertificateHostMismatch, verifyHostName(parsed_cn_ip, "127.0.0.1"));

    // Multi-label and bare domain must not match *.example.com.
    try std.testing.expectError(error.CertificateHostMismatch, verifyHostName(parsed, "a.b.example.com"));
    try std.testing.expectError(error.CertificateHostMismatch, verifyHostName(parsed, "example.com"));
    try std.testing.expectError(error.CertificateHostMismatch, verifyHostName(parsed, ".example.com"));

    // Partial wildcard and TLD wildcard must be rejected.
    try std.testing.expectError(error.CertificateHostMismatch, verifyHostName(parsed, "ab.partial.example.com"));
    try std.testing.expectError(error.CertificateHostMismatch, verifyHostName(parsed, "a*.partial.example.com"));
    try std.testing.expectError(error.CertificateHostMismatch, verifyHostName(parsed, "evil.com"));

    // IP literals must NEVER match dNSName SANs or wildcard dNSName SANs.
    try std.testing.expectError(error.CertificateHostMismatch, verifyHostName(parsed, "127.0.0.2"));
    try std.testing.expectError(error.CertificateHostMismatch, verifyHostName(parsed, "10.0.0.1"));
}

test "verifyServerChain validates chains, out-of-order + TRUSTED_FIRST, and backtracking" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const root_kp = try TestPki.keyPair(0x10);
    const inter1_kp = try TestPki.keyPair(0x11);
    const inter2_kp = try TestPki.keyPair(0x12);
    const leaf_kp = try TestPki.keyPair(0x13);
    const untrusted_root_kp = try TestPki.keyPair(0x14);

    const root_der = try TestPki.buildCert(gpa, .{
        .subject_cn = "Trusted Root",
        .issuer_cn = "Trusted Root",
        .subject_key = .{ .ed25519 = root_kp },
        .basic_constraints = .{ .is_ca = true },
        .key_usage = .{ .unused_bits = 1, .bytes = &.{0x06} },
    });
    defer gpa.free(root_der);

    const expired_root_der = try TestPki.buildCert(gpa, .{
        .subject_cn = "Trusted Root",
        .issuer_cn = "Trusted Root",
        .subject_key = .{ .ed25519 = untrusted_root_kp },
        .not_before = "100101000000Z",
        .not_after = "150101000000Z",
        .basic_constraints = .{ .is_ca = true },
        .key_usage = .{ .unused_bits = 1, .bytes = &.{0x06} },
    });
    defer gpa.free(expired_root_der);

    const inter1_der = try TestPki.buildCert(gpa, .{
        .subject_cn = "Inter 1",
        .issuer_cn = "Trusted Root",
        .subject_key = .{ .ed25519 = inter1_kp },
        .issuer_signer = root_kp,
        .basic_constraints = .{ .is_ca = true, .path_len = 1 },
        .key_usage = .{ .unused_bits = 2, .bytes = &.{0x04} },
    });
    defer gpa.free(inter1_der);

    const inter2_der = try TestPki.buildCert(gpa, .{
        .subject_cn = "Inter 2",
        .issuer_cn = "Inter 1",
        .subject_key = .{ .ed25519 = inter2_kp },
        .issuer_signer = inter1_kp,
        .basic_constraints = .{ .is_ca = true, .path_len = 0 },
        .key_usage = .{ .unused_bits = 2, .bytes = &.{0x04} },
    });
    defer gpa.free(inter2_der);

    // Dead-end cross-signed Inter 2 (same subject & key, issued by untrusted root).
    const inter2_dead_end_der = try TestPki.buildCert(gpa, .{
        .subject_cn = "Inter 2",
        .issuer_cn = "Untrusted Old Root",
        .subject_key = .{ .ed25519 = inter2_kp },
        .issuer_signer = untrusted_root_kp,
        .basic_constraints = .{ .is_ca = true, .path_len = 0 },
        .key_usage = .{ .unused_bits = 2, .bytes = &.{0x04} },
    });
    defer gpa.free(inter2_dead_end_der);

    const leaf_der = try TestPki.buildCert(gpa, .{
        .subject_cn = "app.example.com",
        .issuer_cn = "Inter 2",
        .subject_key = .{ .ed25519 = leaf_kp },
        .issuer_signer = inter2_kp,
        .eku_oids = &.{&oid_kp_server_auth},
        .sans = &.{.{ .dns = "app.example.com" }},
    });
    defer gpa.free(leaf_der);

    var trust = try TestPki.makeTrustStore(gpa, io, &.{root_der});
    defer trust.deinit(gpa);

    // 1. Standard ordered 3-level chain (pathLen 1 -> pathLen 0 -> leaf passes).
    _ = try verifyServerChain(&.{ leaf_der, inter2_der, inter1_der }, "app.example.com", &trust, io, test_now_sec, .{});

    // 2. Out-of-order chain with an expired root thrown in the middle (TRUSTED_FIRST short-circuits!).
    _ = try verifyServerChain(
        &.{ leaf_der, expired_root_der, inter1_der, inter2_der },
        "app.example.com",
        &trust,
        io,
        test_now_sec,
        .{},
    );

    // 3. Backtracking across a dead-end cross-signed intermediate before reaching the valid branch.
    _ = try verifyServerChain(
        &.{ leaf_der, inter2_dead_end_der, inter1_der, inter2_der },
        "app.example.com",
        &trust,
        io,
        test_now_sec,
        .{},
    );
}

test "verifyServerChain enforces BasicConstraints, pathLen, KeyUsage, EKU, RSA bits, SHA-1, expiry, and bounds" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const root_kp = try TestPki.keyPair(0x20);
    const inter1_kp = try TestPki.keyPair(0x21);
    const inter2_kp = try TestPki.keyPair(0x22);
    const leaf_kp = try TestPki.keyPair(0x23);

    const oid_client_auth = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 };

    const root_der = try TestPki.buildCert(gpa, .{
        .subject_cn = "Policy Root",
        .issuer_cn = "Policy Root",
        .subject_key = .{ .ed25519 = root_kp },
        .basic_constraints = .{ .is_ca = true },
        .key_usage = .{ .unused_bits = 1, .bytes = &.{0x06} },
    });
    defer gpa.free(root_der);

    var trust = try TestPki.makeTrustStore(gpa, io, &.{root_der});
    defer trust.deinit(gpa);

    // Bounds & input validation.
    try std.testing.expectError(error.EmptyCertificateChain, verifyServerChain(&.{}, "a.example.com", &trust, io, test_now_sec, .{}));
    var too_many: [max_chain_certs + 1][]const u8 = @splat(root_der);
    try std.testing.expectError(error.TooManyCertificates, verifyServerChain(&too_many, "a.example.com", &trust, io, test_now_sec, .{}));
    try std.testing.expectError(error.CertificateHostMismatch, verifyServerChain(&.{root_der}, "", &trust, io, test_now_sec, .{}));

    var empty_trust: TrustStore = .{};
    const direct_leaf = try TestPki.buildCert(gpa, .{
        .subject_cn = "ok.example.com",
        .issuer_cn = "Policy Root",
        .subject_key = .{ .ed25519 = leaf_kp },
        .issuer_signer = root_kp,
        .sans = &.{.{ .dns = "ok.example.com" }},
    });
    defer gpa.free(direct_leaf);
    try std.testing.expectError(
        error.TlsCertificateNotVerified,
        verifyServerChain(&.{direct_leaf}, "ok.example.com", &empty_trust, io, test_now_sec, .{}),
    );

    // Truncated / malformed DER cert must return an error, never panic.
    try std.testing.expectError(
        error.CertificateFieldHasInvalidLength,
        verifyServerChain(&.{&.{ 0x30, 0x82, 0x01 }}, "ok.example.com", &trust, io, test_now_sec, .{}),
    );

    // Expired & not-yet-valid leaf.
    try std.testing.expectError(
        error.CertificateNotYetValid,
        verifyServerChain(&.{direct_leaf}, "ok.example.com", &trust, io, 1_000_000_000, .{}),
    );
    try std.testing.expectError(
        error.CertificateExpired,
        verifyServerChain(&.{direct_leaf}, "ok.example.com", &trust, io, 3_000_000_000, .{}),
    );

    // Wrong EKU (clientAuth only) rejected by default, allowed if require_server_auth_eku = false.
    const client_only_leaf = try TestPki.buildCert(gpa, .{
        .subject_cn = "ok.example.com",
        .issuer_cn = "Policy Root",
        .subject_key = .{ .ed25519 = leaf_kp },
        .issuer_signer = root_kp,
        .eku_oids = &.{&oid_client_auth},
        .sans = &.{.{ .dns = "ok.example.com" }},
    });
    defer gpa.free(client_only_leaf);
    try std.testing.expectError(
        error.CertificateInvalidExtendedKeyUsage,
        verifyServerChain(&.{client_only_leaf}, "ok.example.com", &trust, io, test_now_sec, .{}),
    );
    _ = try verifyServerChain(&.{client_only_leaf}, "ok.example.com", &trust, io, test_now_sec, .{
        .require_server_auth_eku = false,
    });

    // Weak RSA-1024 leaf key rejected.
    const rsa1024_leaf = try TestPki.buildCert(gpa, .{
        .subject_cn = "ok.example.com",
        .issuer_cn = "Policy Root",
        .subject_key = .{ .rsa_synthetic = .{ .modulus_bits = 1024 } },
        .issuer_signer = root_kp,
        .sans = &.{.{ .dns = "ok.example.com" }},
    });
    defer gpa.free(rsa1024_leaf);
    try std.testing.expectError(
        error.CertificateWeakRsaKey,
        verifyServerChain(&.{rsa1024_leaf}, "ok.example.com", &trust, io, test_now_sec, .{}),
    );

    // SHA-1 leaf rejected when allow_sha1 = false.
    const sha1_leaf = try TestPki.buildCert(gpa, .{
        .subject_cn = "ok.example.com",
        .issuer_cn = "Policy Root",
        .subject_key = .{ .ed25519 = leaf_kp },
        .sig_spec = .sha1_rsa_fake,
        .sans = &.{.{ .dns = "ok.example.com" }},
    });
    defer gpa.free(sha1_leaf);
    try std.testing.expectError(
        error.CertificateWeakSignatureAlgorithm,
        verifyServerChain(&.{sha1_leaf}, "ok.example.com", &trust, io, test_now_sec, .{}),
    );

    // Non-CA intermediate (cA=false) rejected with CertificateNotCa.
    const non_ca_inter = try TestPki.buildCert(gpa, .{
        .subject_cn = "Non-CA Inter",
        .issuer_cn = "Policy Root",
        .subject_key = .{ .ed25519 = inter1_kp },
        .issuer_signer = root_kp,
        .basic_constraints = .{ .is_ca = false },
        .key_usage = .{ .unused_bits = 2, .bytes = &.{0x04} },
    });
    defer gpa.free(non_ca_inter);
    const leaf_from_non_ca = try TestPki.buildCert(gpa, .{
        .subject_cn = "ok.example.com",
        .issuer_cn = "Non-CA Inter",
        .subject_key = .{ .ed25519 = leaf_kp },
        .issuer_signer = inter1_kp,
        .sans = &.{.{ .dns = "ok.example.com" }},
    });
    defer gpa.free(leaf_from_non_ca);
    try std.testing.expectError(
        error.CertificateNotCa,
        verifyServerChain(&.{ leaf_from_non_ca, non_ca_inter }, "ok.example.com", &trust, io, test_now_sec, .{}),
    );

    // Intermediate with KeyUsage lacking keyCertSign (digitalSignature = 0x80 only) rejected.
    const bad_ku_inter = try TestPki.buildCert(gpa, .{
        .subject_cn = "Bad KU Inter",
        .issuer_cn = "Policy Root",
        .subject_key = .{ .ed25519 = inter1_kp },
        .issuer_signer = root_kp,
        .basic_constraints = .{ .is_ca = true },
        .key_usage = .{ .unused_bits = 7, .bytes = &.{0x80} },
    });
    defer gpa.free(bad_ku_inter);
    const leaf_from_bad_ku = try TestPki.buildCert(gpa, .{
        .subject_cn = "ok.example.com",
        .issuer_cn = "Bad KU Inter",
        .subject_key = .{ .ed25519 = leaf_kp },
        .issuer_signer = inter1_kp,
        .sans = &.{.{ .dns = "ok.example.com" }},
    });
    defer gpa.free(leaf_from_bad_ku);
    try std.testing.expectError(
        error.CertificateInvalidKeyUsage,
        verifyServerChain(&.{ leaf_from_bad_ku, bad_ku_inter }, "ok.example.com", &trust, io, test_now_sec, .{}),
    );

    // pathLenConstraint=0 on Inter1 with Inter2 below it -> CertificatePathLenExceeded.
    const pathlen0_inter1 = try TestPki.buildCert(gpa, .{
        .subject_cn = "PathLen0 Inter1",
        .issuer_cn = "Policy Root",
        .subject_key = .{ .ed25519 = inter1_kp },
        .issuer_signer = root_kp,
        .basic_constraints = .{ .is_ca = true, .path_len = 0 },
        .key_usage = .{ .unused_bits = 2, .bytes = &.{0x04} },
    });
    defer gpa.free(pathlen0_inter1);
    const inter2_under_pl0 = try TestPki.buildCert(gpa, .{
        .subject_cn = "Sub Inter2",
        .issuer_cn = "PathLen0 Inter1",
        .subject_key = .{ .ed25519 = inter2_kp },
        .issuer_signer = inter1_kp,
        .basic_constraints = .{ .is_ca = true },
        .key_usage = .{ .unused_bits = 2, .bytes = &.{0x04} },
    });
    defer gpa.free(inter2_under_pl0);
    const leaf_under_pl0 = try TestPki.buildCert(gpa, .{
        .subject_cn = "ok.example.com",
        .issuer_cn = "Sub Inter2",
        .subject_key = .{ .ed25519 = leaf_kp },
        .issuer_signer = inter2_kp,
        .sans = &.{.{ .dns = "ok.example.com" }},
    });
    defer gpa.free(leaf_under_pl0);
    try std.testing.expectError(
        error.CertificatePathLenExceeded,
        verifyServerChain(&.{ leaf_under_pl0, inter2_under_pl0, pathlen0_inter1 }, "ok.example.com", &trust, io, test_now_sec, .{}),
    );

    // Intermediate missing BasicConstraints completely -> CertificateNotCa.
    const no_bc_inter = try TestPki.buildCert(gpa, .{
        .subject_cn = "No-BC Inter",
        .issuer_cn = "Policy Root",
        .subject_key = .{ .ed25519 = inter1_kp },
        .issuer_signer = root_kp,
    });
    defer gpa.free(no_bc_inter);
    const leaf_from_no_bc = try TestPki.buildCert(gpa, .{
        .subject_cn = "ok.example.com",
        .issuer_cn = "No-BC Inter",
        .subject_key = .{ .ed25519 = leaf_kp },
        .issuer_signer = inter1_kp,
        .sans = &.{.{ .dns = "ok.example.com" }},
    });
    defer gpa.free(leaf_from_no_bc);
    try std.testing.expectError(
        error.CertificateNotCa,
        verifyServerChain(&.{ leaf_from_no_bc, no_bc_inter }, "ok.example.com", &trust, io, test_now_sec, .{}),
    );

    // Expired intermediate rejected even when leaf and root are valid.
    const expired_inter = try TestPki.buildCert(gpa, .{
        .subject_cn = "Expired Inter",
        .issuer_cn = "Policy Root",
        .subject_key = .{ .ed25519 = inter1_kp },
        .issuer_signer = root_kp,
        .not_before = "100101000000Z",
        .not_after = "150101000000Z",
        .basic_constraints = .{ .is_ca = true },
        .key_usage = .{ .unused_bits = 2, .bytes = &.{0x04} },
    });
    defer gpa.free(expired_inter);
    const leaf_from_expired_inter = try TestPki.buildCert(gpa, .{
        .subject_cn = "ok.example.com",
        .issuer_cn = "Expired Inter",
        .subject_key = .{ .ed25519 = leaf_kp },
        .issuer_signer = inter1_kp,
        .sans = &.{.{ .dns = "ok.example.com" }},
    });
    defer gpa.free(leaf_from_expired_inter);
    try std.testing.expectError(
        error.CertificateExpired,
        verifyServerChain(&.{ leaf_from_expired_inter, expired_inter }, "ok.example.com", &trust, io, test_now_sec, .{}),
    );

    // Intermediate with SHA-1 or MD5 signature algorithm rejected.
    const sha1_inter = try TestPki.buildCert(gpa, .{
        .subject_cn = "SHA1 Inter",
        .issuer_cn = "Policy Root",
        .subject_key = .{ .ed25519 = inter1_kp },
        .sig_spec = .sha1_rsa_fake,
        .basic_constraints = .{ .is_ca = true },
        .key_usage = .{ .unused_bits = 2, .bytes = &.{0x04} },
    });
    defer gpa.free(sha1_inter);
    const leaf_from_sha1_inter = try TestPki.buildCert(gpa, .{
        .subject_cn = "ok.example.com",
        .issuer_cn = "SHA1 Inter",
        .subject_key = .{ .ed25519 = leaf_kp },
        .issuer_signer = inter1_kp,
        .sans = &.{.{ .dns = "ok.example.com" }},
    });
    defer gpa.free(leaf_from_sha1_inter);
    try std.testing.expectError(
        error.CertificateWeakSignatureAlgorithm,
        verifyServerChain(&.{ leaf_from_sha1_inter, sha1_inter }, "ok.example.com", &trust, io, test_now_sec, .{}),
    );

    // MD5 leaf rejected even when allow_sha1 = true.
    const md5_leaf = try TestPki.buildCert(gpa, .{
        .subject_cn = "ok.example.com",
        .issuer_cn = "Policy Root",
        .subject_key = .{ .ed25519 = leaf_kp },
        .sig_spec = .md5_rsa_fake,
        .sans = &.{.{ .dns = "ok.example.com" }},
    });
    defer gpa.free(md5_leaf);
    try std.testing.expectError(
        error.CertificateWeakSignatureAlgorithm,
        verifyServerChain(&.{md5_leaf}, "ok.example.com", &trust, io, test_now_sec, .{ .allow_sha1 = true }),
    );

    // Tampered leaf signature rejected with CertificateSignatureInvalid.
    const tampered_leaf = try gpa.dupe(u8, direct_leaf);
    defer gpa.free(tampered_leaf);
    tampered_leaf[tampered_leaf.len - 1] ^= 0x01;
    try std.testing.expectError(
        error.CertificateSignatureInvalid,
        verifyServerChain(&.{tampered_leaf}, "ok.example.com", &trust, io, test_now_sec, .{}),
    );

    // Root anchor pathLenConstraint=0 rejects an intermediate CA below it.
    const pl0_root_der = try TestPki.buildCert(gpa, .{
        .subject_cn = "PL0 Root",
        .issuer_cn = "PL0 Root",
        .subject_key = .{ .ed25519 = root_kp },
        .basic_constraints = .{ .is_ca = true, .path_len = 0 },
        .key_usage = .{ .unused_bits = 1, .bytes = &.{0x06} },
    });
    defer gpa.free(pl0_root_der);
    var pl0_trust = try TestPki.makeTrustStore(gpa, io, &.{pl0_root_der});
    defer pl0_trust.deinit(gpa);
    const inter_under_pl0_root = try TestPki.buildCert(gpa, .{
        .subject_cn = "Inter Under PL0 Root",
        .issuer_cn = "PL0 Root",
        .subject_key = .{ .ed25519 = inter1_kp },
        .issuer_signer = root_kp,
        .basic_constraints = .{ .is_ca = true },
        .key_usage = .{ .unused_bits = 2, .bytes = &.{0x04} },
    });
    defer gpa.free(inter_under_pl0_root);
    const leaf_under_pl0_root = try TestPki.buildCert(gpa, .{
        .subject_cn = "ok.example.com",
        .issuer_cn = "Inter Under PL0 Root",
        .subject_key = .{ .ed25519 = leaf_kp },
        .issuer_signer = inter1_kp,
        .sans = &.{.{ .dns = "ok.example.com" }},
    });
    defer gpa.free(leaf_under_pl0_root);
    try std.testing.expectError(
        error.CertificatePathLenExceeded,
        verifyServerChain(&.{ leaf_under_pl0_root, inter_under_pl0_root }, "ok.example.com", &pl0_trust, io, test_now_sec, .{}),
    );

    // Valid IPv4 and IPv6 SAN end-to-end chain verification.
    const ip_leaf = try TestPki.buildCert(gpa, .{
        .subject_cn = "ip-server",
        .issuer_cn = "Policy Root",
        .subject_key = .{ .ed25519 = leaf_kp },
        .issuer_signer = root_kp,
        .eku_oids = &.{&oid_kp_server_auth},
        .sans = &.{
            .{ .ip4 = .{ 127, 0, 0, 1 } },
            .{ .ip6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } },
        },
    });
    defer gpa.free(ip_leaf);
    _ = try verifyServerChain(&.{ip_leaf}, "127.0.0.1", &trust, io, test_now_sec, .{});
    _ = try verifyServerChain(&.{ip_leaf}, "::1", &trust, io, test_now_sec, .{});
}

test "parseExtensions succeeds across all system CA root certificates" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var store = TrustStore.fromSystem(gpa, io) catch |err| switch (err) {
        error.InvalidTrustStore, error.FileNotFound => return error.SkipZigTest,
        else => return err,
    };
    defer store.deinit(gpa);

    var it = store.bundle.map.valueIterator();
    var parsed_count: usize = 0;
    while (it.next()) |offset_ptr| {
        const cert = try Certificate.parse(.{
            .buffer = store.bundle.bytes.items,
            .index = offset_ptr.*,
        });
        _ = try parseExtensions(cert);
        parsed_count += 1;
    }
    try std.testing.expectEqual(store.count(), parsed_count);
}

test "verifyServerChain bounds adversarial clique DFS without exponential blowup" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const root_kp = try TestPki.keyPair(0x30);
    const evil_kp = try TestPki.keyPair(0x31);

    const root_der = try TestPki.buildCert(gpa, .{
        .subject_cn = "Trusted Root",
        .issuer_cn = "Trusted Root",
        .subject_key = .{ .ed25519 = root_kp },
        .basic_constraints = .{ .is_ca = true },
    });
    defer gpa.free(root_der);

    var trust = try TestPki.makeTrustStore(gpa, io, &.{root_der});
    defer trust.deinit(gpa);

    // 16 mutually-verifying untrusted certs with identical DN (worst-case K_16 clique).
    var evil_ders: [max_chain_certs][]u8 = undefined;
    var count_built: usize = 0;
    defer for (evil_ders[0..count_built]) |b| gpa.free(b);

    for (0..max_chain_certs) |i| {
        evil_ders[i] = try TestPki.buildCert(gpa, .{
            .subject_cn = "evil.example.com",
            .issuer_cn = "evil.example.com",
            .subject_key = .{ .ed25519 = evil_kp },
            .issuer_signer = evil_kp,
            .serial = @intCast(i + 1),
            .basic_constraints = .{ .is_ca = true },
            .sans = &.{.{ .dns = "evil.example.com" }},
        });
        count_built += 1;
    }

    var slices: [max_chain_certs][]const u8 = undefined;
    for (0..max_chain_certs) |i| slices[i] = evil_ders[i];

    try std.testing.expectError(
        error.TlsCertificateNotVerified,
        verifyServerChain(&slices, "evil.example.com", &trust, io, test_now_sec, .{}),
    );
}
