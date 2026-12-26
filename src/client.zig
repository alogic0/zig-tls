//! Hardened, zero-libc, pure-Zig TLS 1.3 and TLS 1.2 client.
//!
//! Adapted from Zig 0.17.1 `std.crypto.tls.Client` with:
//! * Fail-closed certificate & hostname verification via `x509.verifyServerChain`
//!   (no `.no_verification` escape hatch).
//! * SHA-1 signature schemes removed from `ClientHello` and handshake verification.
//! * TLS 1.2 `ECDHE_ECDSA_*` AEAD cipher suites (`AES_128_GCM_SHA256`,
//!   `AES_256_GCM_SHA384`, `CHACHA20_POLY1305_SHA256`).
//! * RFC 6066 SNI omission for IP literals while still enforcing IP SAN verification.
//! * RFC 7301 ALPN (`0x0010`) negotiation and strict server-choice validation.
//! * RFC 8446 §4.6.3 `KeyUpdate` handling split cleanly across reader/writer
//!   ownership so concurrent read + write threads never data-race.
const builtin = @import("builtin");
const native_endian = builtin.cpu.arch.endian();

const std = @import("std");
const tls = std.crypto.tls;
const mem = std.mem;
const crypto = std.crypto;
const assert = std.debug.assert;
const Certificate = std.crypto.Certificate;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

const TrustStore = @import("trust.zig").TrustStore;
const x509 = @import("x509.zig");

const max_ciphertext_len = tls.max_ciphertext_len;
const hmacExpandLabel = tls.hmacExpandLabel;
const hkdfExpandLabel = tls.hkdfExpandLabel;
const int = tls.int;
const array = tls.array;

pub const Client = struct {
    /// Encrypted stream from the server to the client.
    /// The buffer is asserted to have capacity at least `min_buffer_len`.
    input: *Reader,
    /// Decrypted stream from the server to the client.
    /// Accessed exclusively by the reader side after `init` returns.
    reader: Reader,

    /// Encrypted stream from the client to the server.
    /// The buffer is asserted to have capacity at least `min_buffer_len`.
    output: *Writer,
    /// Plaintext stream from the client to the server.
    /// Accessed exclusively by the writer side after `init` returns.
    writer: Writer,

    /// Populated when `error.TlsAlert` is returned from reading.
    alert: ?tls.Alert = null,
    read_err: ?ReadError = null,
    write_err: ?WriteError = null,
    tls_version: tls.ProtocolVersion,
    read_seq: u64,
    write_seq: u64,
    /// When this is true, the stream may still not be at the end because there
    /// may be decrypted bytes buffered in `reader`.
    received_close_notify: bool,
    allow_truncation_attacks: bool,
    /// Immutable tag after `init`; reader only accesses server-direction keys
    /// and writer only accesses client-direction keys.
    application_cipher: tls.ApplicationCipher,
    alpn_buf: [max_alpn_len]u8 = undefined,
    alpn_len: u8 = 0,
    /// Set atomically by the reader when a TLS 1.3 server sends
    /// `KeyUpdate(update_requested)`. Consumed exclusively on the writer path
    /// (serialized by `Session.write_mutex`) so the reader never mutates
    /// client write keys, `write_seq`, or `output`.
    pending_client_key_update: std.atomic.Value(bool) = .init(false),

    pub const min_buffer_len = tls.max_ciphertext_record_len;
    pub const entropy_len = 240;
    pub const max_alpn_len = 255;
    pub const max_alpn_ext_wire_len = 512;
    const max_host_len = 255;
    const max_handshake_buf_len = 32 * 1024;
    const max_client_hello_record_len = 3072;

    pub const ReadError = error{
        /// The alert description will be stored in `alert`.
        TlsAlert,
        TlsBadLength,
        TlsBadRecordMac,
        TlsConnectionTruncated,
        TlsDecodeError,
        TlsRecordOverflow,
        TlsUnexpectedMessage,
        TlsIllegalParameter,
        TlsSequenceOverflow,
    };

    pub const WriteError = error{
        TlsSequenceOverflow,
    };

    pub const Options = struct {
        host: []const u8,
        trust: *TrustStore,
        io: std.Io,
        read_buffer: []u8,
        write_buffer: []u8,
        entropy: *const [Client.entropy_len]u8,
        realtime_now: std.Io.Timestamp,
        alpn_protocols: []const []const u8 = &.{},
        policy: x509.Policy = .{},
        allow_truncation_attacks: bool = false,
        alert: ?*tls.Alert = null,

        pub const entropy_len = Client.entropy_len;
    };

    /// Initiates a TLS 1.3 or TLS 1.2 handshake with mandatory fail-closed
    /// X.509 chain and hostname/IP verification.
    ///
    /// `options.host` and `options.alpn_protocols` are only borrowed during `init`.
    /// `input` and `output` are asserted to have buffer capacity >= `min_buffer_len`.
    pub fn init(input: *Reader, output: *Writer, options: Options) !Client {
        assert(input.buffer.len >= min_buffer_len);
        assert(output.buffer.len >= min_buffer_len);
        assert(options.read_buffer.len >= max_ciphertext_len);

        if (options.host.len == 0 or options.host.len > max_host_len) {
            return error.CertificateHostMismatch;
        }
        if (options.trust.count() == 0) {
            return error.TlsCertificateNotVerified;
        }

        const client_hello_rand = options.entropy[0..32].*;
        const legacy_session_id = options.entropy[32..64].*;
        var server_hello_rand: [32]u8 = undefined;

        var key_share = KeyShare.init(options.entropy[64..240]) catch |err| switch (err) {
            error.IdentityElement => return error.InsufficientEntropy,
        };
        defer secureZeroValue(&key_share);

        var client_hello_buf: [max_client_hello_record_len]u8 = undefined;
        const client_hello_record = try encodeClientHello(
            &client_hello_buf,
            &client_hello_rand,
            &legacy_session_id,
            &key_share,
            options.host,
            options.alpn_protocols,
        );
        const client_hello_handshake = client_hello_record[tls.record_header_len..];

        try output.writeAll(client_hello_record);
        try output.flush();

        var tls_version: tls.ProtocolVersion = undefined;
        var write_seq: u64 = 0;
        var read_seq: u64 = 0;
        var alpn_buf: [max_alpn_len]u8 = undefined;
        var alpn_len: u8 = 0;

        const CipherState = enum {
            cleartext,
            handshake,
            application,
        };
        var pending_cipher_state: CipherState = .cleartext;
        var cipher_state: CipherState = .cleartext;

        const HandshakeState = enum {
            hello,
            encrypted_extensions,
            certificate,
            certificate_verify,
            server_key_exchange,
            server_hello_done,
            finished,
        };
        var handshake_state: HandshakeState = .hello;

        const Tls12AuthKind = enum {
            none,
            rsa,
            ecdsa,
        };
        var tls12_auth_kind: Tls12AuthKind = .none;

        var handshake_cipher: tls.HandshakeCipher = undefined;
        defer secureZeroValue(&handshake_cipher);

        var main_cert_pub_key: CertificatePublicKey = undefined;
        var tls12_negotiated_group: ?tls.NamedGroup = null;
        const now_sec = options.realtime_now.toSeconds();

        var cleartext_fragment_start: usize = 0;
        var cleartext_fragment_end: usize = 0;
        var cleartext_buf: [max_handshake_buf_len]u8 = undefined;

        fragment: while (true) {
            if (cleartext_fragment_start > 0) {
                const remaining = cleartext_fragment_end - cleartext_fragment_start;
                if (remaining > 0) {
                    @memmove(
                        cleartext_buf[0..remaining],
                        cleartext_buf[cleartext_fragment_start..cleartext_fragment_end],
                    );
                }
                cleartext_fragment_start = 0;
                cleartext_fragment_end = remaining;
            }

            const record_header = (input.takeArray(tls.record_header_len) catch |err| switch (err) {
                error.EndOfStream => return error.TlsConnectionTruncated,
                error.ReadFailed => |e| return e,
            }).*;
            const record_ct: tls.ContentType = @fromBackingInt(record_header[0]);
            const record_len = mem.readInt(u16, record_header[3..5], .big);
            if (record_len > tls.max_ciphertext_len) return error.TlsRecordOverflow;
            const record_buffer = input.take(record_len) catch |err| switch (err) {
                error.EndOfStream => return error.TlsConnectionTruncated,
                error.ReadFailed => |e| return e,
            };
            var record_decoder: tls.Decoder = .fromTheirSlice(record_buffer);

            var ctd, const ct = content: switch (cipher_state) {
                .cleartext => switch (record_ct) {
                    .handshake => {
                        if (record_buffer.len > cleartext_buf.len - cleartext_fragment_end) {
                            return error.TlsRecordOverflow;
                        }
                        @memcpy(cleartext_buf[cleartext_fragment_end..][0..record_buffer.len], record_buffer);
                        cleartext_fragment_end += record_buffer.len;
                        break :content .{
                            tls.Decoder.fromTheirSlice(cleartext_buf[0..cleartext_fragment_end]),
                            tls.ContentType.handshake,
                        };
                    },
                    .change_cipher_spec => {
                        if (cleartext_fragment_end != 0) return error.TlsUnexpectedMessage;
                        break :content .{ record_decoder, record_ct };
                    },
                    else => break :content .{ record_decoder, record_ct },
                },
                .handshake => {
                    assert(tls_version == .tls_1_3);
                    // RFC 8446 §5: middlebox-compatibility ChangeCipherSpec records
                    // may appear before the peer's Finished message.
                    if (record_ct == .change_cipher_spec) {
                        if (cleartext_fragment_end != 0) return error.TlsUnexpectedMessage;
                        if (record_len != 1 or record_buffer[0] != @backingInt(tls.ChangeCipherSpecType.change_cipher_spec)) {
                            return error.TlsIllegalParameter;
                        }
                        continue :fragment;
                    }
                    if (record_ct == .alert) {
                        break :content .{ record_decoder, tls.ContentType.alert };
                    }
                    if (record_ct != .application_data) return error.TlsUnexpectedMessage;
                    try record_decoder.ensure(record_len);
                    const payload_start = cleartext_fragment_end;
                    const inner_len = switch (handshake_cipher) {
                        inline else => |*p| blk: {
                            const pv = &p.version.tls_1_3;
                            const P = @TypeOf(p.*).A;
                            if (record_len < P.AEAD.tag_length) return error.TlsRecordOverflow;
                            const ciphertext = record_decoder.slice(record_len - P.AEAD.tag_length);
                            const cleartext_fragment_buf = cleartext_buf[payload_start..];
                            if (ciphertext.len > cleartext_fragment_buf.len) return error.TlsRecordOverflow;
                            const cleartext = cleartext_fragment_buf[0..ciphertext.len];
                            const auth_tag = record_decoder.array(P.AEAD.tag_length).*;
                            const nonce = nonce: {
                                const V = @Vector(P.AEAD.nonce_length, u8);
                                const pad: [P.AEAD.nonce_length - 8]u8 = @splat(0);
                                const operand: V = pad ++ @as([8]u8, @bitCast(@byteSwap(read_seq)));
                                break :nonce @as(V, pv.server_handshake_iv) ^ operand;
                            };
                            P.AEAD.decrypt(cleartext, ciphertext, auth_tag, &record_header, nonce, pv.server_handshake_key) catch
                                return error.TlsBadRecordMac;
                            const trimmed_len = mem.trimEnd(u8, cleartext, "\x00").len;
                            if (trimmed_len == 0) return error.TlsDecodeError;
                            break :blk trimmed_len - 1;
                        },
                    };
                    if (inner_len > tls.max_ciphertext_inner_record_len) return error.TlsRecordOverflow;
                    read_seq += 1;
                    const inner_ct: tls.ContentType = @fromBackingInt(@intCast(cleartext_buf[payload_start + inner_len]));
                    switch (inner_ct) {
                        .handshake => {
                            cleartext_fragment_end = payload_start + inner_len;
                            break :content .{
                                tls.Decoder.fromTheirSlice(cleartext_buf[0..cleartext_fragment_end]),
                                tls.ContentType.handshake,
                            };
                        },
                        .alert => break :content .{
                            tls.Decoder.fromTheirSlice(cleartext_buf[payload_start .. payload_start + inner_len]),
                            tls.ContentType.alert,
                        },
                        else => return error.TlsUnexpectedMessage,
                    }
                },
                .application => {
                    assert(tls_version == .tls_1_2);
                    if (record_ct != .handshake and record_ct != .alert) return error.TlsUnexpectedMessage;
                    try record_decoder.ensure(record_len);
                    const payload_start = cleartext_fragment_end;
                    const message_len = switch (handshake_cipher) {
                        inline else => |*p| blk: {
                            const pv = &p.version.tls_1_2;
                            const P = @TypeOf(p.*).A;
                            if (record_len < P.record_iv_length + P.mac_length) return error.TlsRecordOverflow;
                            const mlen: u16 = record_len - P.record_iv_length - P.mac_length;
                            if (mlen > tls.max_ciphertext_inner_record_len) return error.TlsRecordOverflow;
                            const cleartext_fragment_buf = cleartext_buf[payload_start..];
                            if (mlen > cleartext_fragment_buf.len) return error.TlsRecordOverflow;
                            const cleartext = cleartext_fragment_buf[0..mlen];
                            const ad = mem.toBytes(big(read_seq)) ++
                                record_header[0 .. 1 + 2] ++
                                mem.toBytes(big(mlen));
                            const record_iv = record_decoder.array(P.record_iv_length).*;
                            const masked_read_seq = read_seq &
                                comptime std.math.shl(u64, std.math.maxInt(u64), 8 * P.record_iv_length);
                            const nonce: [P.AEAD.nonce_length]u8 = nonce: {
                                const V = @Vector(P.AEAD.nonce_length, u8);
                                const pad: [P.AEAD.nonce_length - 8]u8 = @splat(0);
                                const operand: V = pad ++ @as([8]u8, @bitCast(@byteSwap(masked_read_seq)));
                                break :nonce @as(V, pv.app_cipher.server_write_IV ++ record_iv) ^ operand;
                            };
                            const ciphertext = record_decoder.slice(mlen);
                            const auth_tag = record_decoder.array(P.mac_length);
                            P.AEAD.decrypt(cleartext, ciphertext, auth_tag.*, ad, nonce, pv.app_cipher.server_write_key) catch
                                return error.TlsBadRecordMac;
                            break :blk mlen;
                        },
                    };
                    read_seq += 1;
                    if (record_ct == .alert) {
                        break :content .{
                            tls.Decoder.fromTheirSlice(cleartext_buf[payload_start .. payload_start + message_len]),
                            tls.ContentType.alert,
                        };
                    }
                    cleartext_fragment_end = payload_start + message_len;
                    break :content .{
                        tls.Decoder.fromTheirSlice(cleartext_buf[0..cleartext_fragment_end]),
                        tls.ContentType.handshake,
                    };
                },
            };

            switch (ct) {
                .alert => {
                    try ctd.ensure(2);
                    if (options.alert) |a| a.* = .{
                        .level = ctd.decode(tls.Alert.Level),
                        .description = ctd.decode(tls.Alert.Description),
                    };
                    return error.TlsAlert;
                },
                .change_cipher_spec => {
                    try ctd.ensure(1);
                    if (ctd.decode(tls.ChangeCipherSpecType) != .change_cipher_spec or !ctd.eof()) {
                        return error.TlsIllegalParameter;
                    }
                    if (pending_cipher_state != .application or handshake_state != .finished) {
                        return error.TlsUnexpectedMessage;
                    }
                    cipher_state = .application;
                },
                .handshake => while (true) {
                    ctd.ensure(4) catch continue :fragment;
                    const handshake_type = ctd.decode(tls.HandshakeType);
                    const handshake_len = ctd.decode(u24);
                    var hsd = ctd.sub(handshake_len) catch continue :fragment;
                    const wrapped_handshake = ctd.buf[ctd.idx - handshake_len - 4 .. ctd.idx];
                    switch (handshake_type) {
                        .server_hello => {
                            if (cipher_state != .cleartext) return error.TlsUnexpectedMessage;
                            if (handshake_state != .hello) return error.TlsUnexpectedMessage;
                            try hsd.ensure(2 + 32 + 1);
                            const legacy_version = hsd.decode(u16);
                            @memcpy(&server_hello_rand, hsd.array(32));
                            if (mem.eql(u8, &server_hello_rand, &tls.hello_retry_request_sequence)) {
                                // This client pre-shares every supported group and does not handle HRR.
                                return error.TlsUnexpectedMessage;
                            }
                            const legacy_session_id_echo_len = hsd.decode(u8);
                            try hsd.ensure(legacy_session_id_echo_len + 2 + 1);
                            const legacy_session_id_echo = hsd.slice(legacy_session_id_echo_len);
                            const cipher_suite_tag = hsd.decode(tls.CipherSuite);
                            const compression_method = hsd.decode(u8);
                            if (compression_method != @backingInt(tls.CompressionMethod.null)) {
                                return error.TlsIllegalParameter;
                            }

                            var supported_version: ?u16 = null;
                            var saw_server_hello_alpn = false;
                            if (!hsd.eof()) {
                                try hsd.ensure(2);
                                const extensions_size = hsd.decode(u16);
                                var all_extd = try hsd.sub(extensions_size);
                                if (!hsd.eof()) return error.TlsDecodeError;
                                while (!all_extd.eof()) {
                                    try all_extd.ensure(2 + 2);
                                    const et = all_extd.decode(tls.ExtensionType);
                                    const ext_size = all_extd.decode(u16);
                                    var extd = try all_extd.sub(ext_size);
                                    switch (et) {
                                        .supported_versions => {
                                            if (supported_version != null) return error.TlsIllegalParameter;
                                            try extd.ensure(2);
                                            supported_version = extd.decode(u16);
                                            if (!extd.eof()) return error.TlsDecodeError;
                                        },
                                        .key_share => {
                                            if (key_share.getSharedSecret() != null) return error.TlsIllegalParameter;
                                            try extd.ensure(4);
                                            const named_group = extd.decode(tls.NamedGroup);
                                            const key_size = extd.decode(u16);
                                            try extd.ensure(key_size);
                                            try key_share.exchange(named_group, extd.slice(key_size));
                                            if (!extd.eof()) return error.TlsDecodeError;
                                        },
                                        .application_layer_protocol_negotiation => {
                                            if (saw_server_hello_alpn) return error.TlsIllegalParameter;
                                            saw_server_hello_alpn = true;
                                            alpn_len = try parseAlpnExtension(&extd, options.alpn_protocols, &alpn_buf);
                                        },
                                        else => {},
                                    }
                                }
                            }

                            tls_version = @fromBackingInt(@intCast(supported_version orelse legacy_version));
                            switch (tls_version) {
                                .tls_1_3 => {
                                    if (supported_version == null) return error.TlsIllegalParameter;
                                    if (legacy_version != @backingInt(tls.ProtocolVersion.tls_1_2)) return error.TlsIllegalParameter;
                                    if (!mem.eql(u8, legacy_session_id_echo, &legacy_session_id)) return error.TlsIllegalParameter;
                                    // RFC 8446 §4.2: ALPN MUST appear in EncryptedExtensions, not ServerHello.
                                    if (saw_server_hello_alpn) return error.TlsIllegalParameter;
                                    if (!ctd.eof()) return error.TlsUnexpectedMessage;
                                },
                                .tls_1_2 => {
                                    // RFC 8446 §4.1.3 downgrade protection.
                                    if (mem.eql(u8, server_hello_rand[24..31], "DOWNGRD") and
                                        server_hello_rand[31] >> 1 == 0x00) return error.TlsIllegalParameter;
                                    if (key_share.getSharedSecret() != null) return error.TlsIllegalParameter;
                                },
                                else => return error.TlsIllegalParameter,
                            }

                            switch (cipher_suite_tag) {
                                inline .AES_128_GCM_SHA256,
                                .AES_256_GCM_SHA384,
                                .CHACHA20_POLY1305_SHA256,
                                .AEGIS_256_SHA512,
                                .AEGIS_128L_SHA256,

                                .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                                .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                                .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,

                                .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                                .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                                .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                                => |tag| {
                                    handshake_cipher = @unionInit(tls.HandshakeCipher, @tagName(tag.with()), .{
                                        .transcript_hash = .init(.{}),
                                        .version = undefined,
                                    });
                                    const p = &@field(handshake_cipher, @tagName(tag.with()));
                                    p.transcript_hash.update(client_hello_handshake);
                                    p.transcript_hash.update(wrapped_handshake);
                                },
                                else => return error.TlsIllegalParameter,
                            }

                            switch (tls_version) {
                                .tls_1_3 => {
                                    switch (cipher_suite_tag) {
                                        inline .AES_128_GCM_SHA256,
                                        .AES_256_GCM_SHA384,
                                        .CHACHA20_POLY1305_SHA256,
                                        .AEGIS_256_SHA512,
                                        .AEGIS_128L_SHA256,
                                        => |tag| {
                                            const sk = key_share.getSharedSecret() orelse return error.TlsIllegalParameter;
                                            const p = &@field(handshake_cipher, @tagName(tag.with()));
                                            const P = @TypeOf(p.*).A;
                                            const hello_hash = p.transcript_hash.peek();
                                            const zeroes: [P.Hash.digest_length]u8 = @splat(0);
                                            const early_secret = P.Hkdf.extract(&[1]u8{0}, &zeroes);
                                            const empty_hash = tls.emptyHash(P.Hash);
                                            p.version = .{ .tls_1_3 = undefined };
                                            const pv = &p.version.tls_1_3;
                                            const hs_derived_secret = hkdfExpandLabel(P.Hkdf, early_secret, "derived", &empty_hash, P.Hash.digest_length);
                                            pv.handshake_secret = P.Hkdf.extract(&hs_derived_secret, sk);
                                            const ap_derived_secret = hkdfExpandLabel(P.Hkdf, pv.handshake_secret, "derived", &empty_hash, P.Hash.digest_length);
                                            pv.master_secret = P.Hkdf.extract(&ap_derived_secret, &zeroes);
                                            const client_secret = hkdfExpandLabel(P.Hkdf, pv.handshake_secret, "c hs traffic", &hello_hash, P.Hash.digest_length);
                                            const server_secret = hkdfExpandLabel(P.Hkdf, pv.handshake_secret, "s hs traffic", &hello_hash, P.Hash.digest_length);
                                            pv.client_finished_key = hkdfExpandLabel(P.Hkdf, client_secret, "finished", "", P.Hmac.key_length);
                                            pv.server_finished_key = hkdfExpandLabel(P.Hkdf, server_secret, "finished", "", P.Hmac.key_length);
                                            pv.client_handshake_key = hkdfExpandLabel(P.Hkdf, client_secret, "key", "", P.AEAD.key_length);
                                            pv.server_handshake_key = hkdfExpandLabel(P.Hkdf, server_secret, "key", "", P.AEAD.key_length);
                                            pv.client_handshake_iv = hkdfExpandLabel(P.Hkdf, client_secret, "iv", "", P.AEAD.nonce_length);
                                            pv.server_handshake_iv = hkdfExpandLabel(P.Hkdf, server_secret, "iv", "", P.AEAD.nonce_length);
                                        },
                                        else => return error.TlsIllegalParameter,
                                    }
                                    // Transition directly to `.handshake` so servers both with and
                                    // without middlebox-compat ChangeCipherSpec work seamlessly.
                                    cipher_state = .handshake;
                                    pending_cipher_state = .handshake;
                                    handshake_state = .encrypted_extensions;
                                },
                                .tls_1_2 => switch (cipher_suite_tag) {
                                    .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                                    .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                                    .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                                    => {
                                        tls12_auth_kind = .rsa;
                                        handshake_state = .certificate;
                                    },
                                    .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                                    .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                                    .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                                    => {
                                        tls12_auth_kind = .ecdsa;
                                        handshake_state = .certificate;
                                    },
                                    else => return error.TlsIllegalParameter,
                                },
                                else => return error.TlsIllegalParameter,
                            }
                        },
                        .encrypted_extensions => {
                            if (tls_version != .tls_1_3) return error.TlsUnexpectedMessage;
                            if (cipher_state != .handshake) return error.TlsUnexpectedMessage;
                            if (handshake_state != .encrypted_extensions) return error.TlsUnexpectedMessage;
                            switch (handshake_cipher) {
                                inline else => |*p| p.transcript_hash.update(wrapped_handshake),
                            }
                            try hsd.ensure(2);
                            const total_ext_size = hsd.decode(u16);
                            var all_extd = try hsd.sub(total_ext_size);
                            if (!hsd.eof()) return error.TlsDecodeError;
                            var saw_alpn = false;
                            while (!all_extd.eof()) {
                                try all_extd.ensure(4);
                                const et = all_extd.decode(tls.ExtensionType);
                                const ext_size = all_extd.decode(u16);
                                var extd = try all_extd.sub(ext_size);
                                switch (et) {
                                    .application_layer_protocol_negotiation => {
                                        if (saw_alpn) return error.TlsIllegalParameter;
                                        saw_alpn = true;
                                        alpn_len = try parseAlpnExtension(&extd, options.alpn_protocols, &alpn_buf);
                                    },
                                    .server_name => {},
                                    else => {},
                                }
                            }
                            handshake_state = .certificate;
                        },
                        .certificate => {
                            if (cipher_state == .application) return error.TlsUnexpectedMessage;
                            if (handshake_state != .certificate) return error.TlsUnexpectedMessage;
                            switch (handshake_cipher) {
                                inline else => |*p| p.transcript_hash.update(wrapped_handshake),
                            }

                            switch (tls_version) {
                                .tls_1_3 => {
                                    try hsd.ensure(1 + 3);
                                    const cert_req_ctx_len = hsd.decode(u8);
                                    if (cert_req_ctx_len != 0) return error.TlsIllegalParameter;
                                },
                                .tls_1_2 => try hsd.ensure(3),
                                else => unreachable,
                            }
                            const certs_size = hsd.decode(u24);
                            var certs_decoder = try hsd.sub(certs_size);
                            if (!hsd.eof()) return error.TlsDecodeError;

                            var raw_certs: [x509.max_chain_certs][]const u8 = undefined;
                            var cert_count: usize = 0;

                            while (!certs_decoder.eof()) {
                                try certs_decoder.ensure(3);
                                const cert_size = certs_decoder.decode(u24);
                                if (cert_size == 0) return error.TlsDecodeError;
                                const certd = try certs_decoder.sub(cert_size);

                                if (tls_version == .tls_1_3) {
                                    try certs_decoder.ensure(2);
                                    const total_ext_size = certs_decoder.decode(u16);
                                    _ = try certs_decoder.sub(total_ext_size);
                                }

                                if (cert_count >= x509.max_chain_certs) return error.TooManyCertificates;
                                raw_certs[cert_count] = certd.rest();
                                cert_count += 1;
                            }

                            if (cert_count == 0) return error.TlsCertificateNotVerified;

                            const leaf = try x509.verifyServerChain(
                                raw_certs[0..cert_count],
                                options.host,
                                options.trust,
                                options.io,
                                now_sec,
                                options.policy,
                            );

                            if (tls_version == .tls_1_2) {
                                switch (tls12_auth_kind) {
                                    .ecdsa => if (leaf.pub_key_algo != .X9_62_id_ecPublicKey) {
                                        return error.TlsIllegalParameter;
                                    },
                                    .rsa => switch (leaf.pub_key_algo) {
                                        .rsaEncryption, .rsassa_pss => {},
                                        else => return error.TlsIllegalParameter,
                                    },
                                    .none => unreachable,
                                }
                            }

                            switch (leaf.pub_key_algo) {
                                .rsaEncryption, .rsassa_pss => try x509.checkRsaKeyBits(leaf.pubKey(), options.policy.min_rsa_bits),
                                else => {},
                            }

                            try main_cert_pub_key.init(leaf.pub_key_algo, leaf.pubKey());

                            handshake_state = switch (tls_version) {
                                .tls_1_3 => .certificate_verify,
                                .tls_1_2 => .server_key_exchange,
                                else => unreachable,
                            };
                        },
                        .server_key_exchange => {
                            if (tls_version != .tls_1_2) return error.TlsUnexpectedMessage;
                            if (cipher_state != .cleartext) return error.TlsUnexpectedMessage;
                            if (handshake_state != .server_key_exchange) return error.TlsUnexpectedMessage;

                            switch (handshake_cipher) {
                                inline else => |*p| p.transcript_hash.update(wrapped_handshake),
                            }
                            try hsd.ensure(1 + 2 + 1);
                            const curve_type = hsd.decode(u8);
                            if (curve_type != 0x03) return error.TlsIllegalParameter; // named_curve
                            const named_group = hsd.decode(tls.NamedGroup);
                            switch (named_group) {
                                .secp256r1, .secp384r1, .x25519 => {},
                                else => return error.TlsIllegalParameter,
                            }
                            tls12_negotiated_group = named_group;
                            const key_size = hsd.decode(u8);
                            try hsd.ensure(key_size);
                            const server_pub_key = hsd.slice(key_size);
                            try main_cert_pub_key.verifySignature(
                                &hsd,
                                &.{ &client_hello_rand, &server_hello_rand, hsd.buf[0..hsd.idx] },
                                .{
                                    .allow_rsa_pkcs1 = true,
                                    .min_rsa_bits = options.policy.min_rsa_bits,
                                },
                            );
                            if (!hsd.eof()) return error.TlsDecodeError;
                            try key_share.exchange(named_group, server_pub_key);
                            handshake_state = .server_hello_done;
                        },
                        .server_hello_done => {
                            if (tls_version != .tls_1_2) return error.TlsUnexpectedMessage;
                            if (cipher_state != .cleartext) return error.TlsUnexpectedMessage;
                            if (handshake_state != .server_hello_done) return error.TlsUnexpectedMessage;
                            if (!hsd.eof()) return error.TlsDecodeError;

                            const public_key_bytes: []const u8 = switch (tls12_negotiated_group orelse return error.TlsIllegalParameter) {
                                .secp256r1 => &key_share.secp256r1_kp.public_key.toUncompressedSec1(),
                                .secp384r1 => &key_share.secp384r1_kp.public_key.toUncompressedSec1(),
                                .x25519 => &key_share.x25519_kp.public_key,
                                else => return error.TlsIllegalParameter,
                            };

                            const client_key_exchange_prefix = .{@backingInt(tls.ContentType.handshake)} ++
                                int(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
                                int(u16, @intCast(public_key_bytes.len + 5)) ++ // record length
                                .{@backingInt(tls.HandshakeType.client_key_exchange)} ++
                                int(u24, @intCast(public_key_bytes.len + 1)) ++ // handshake message length
                                .{@as(u8, @intCast(public_key_bytes.len))}; // public key length
                            const client_change_cipher_spec_msg = .{@backingInt(tls.ContentType.change_cipher_spec)} ++
                                int(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
                                array(u16, tls.ChangeCipherSpecType, .{.change_cipher_spec});
                            const pre_master_secret = key_share.getSharedSecret().?;
                            switch (handshake_cipher) {
                                inline else => |*p| {
                                    const P = @TypeOf(p.*).A;
                                    p.transcript_hash.update(wrapped_handshake);
                                    p.transcript_hash.update(client_key_exchange_prefix[tls.record_header_len..]);
                                    p.transcript_hash.update(public_key_bytes);
                                    const master_secret = hmacExpandLabel(P.Hmac, pre_master_secret, &.{
                                        "master secret",
                                        &client_hello_rand,
                                        &server_hello_rand,
                                    }, 48);
                                    const key_block = hmacExpandLabel(
                                        P.Hmac,
                                        &master_secret,
                                        &.{ "key expansion", &server_hello_rand, &client_hello_rand },
                                        @sizeOf(P.Tls_1_2),
                                    );
                                    const client_verify_cleartext = .{@backingInt(tls.HandshakeType.finished)} ++
                                        array(u24, u8, hmacExpandLabel(
                                            P.Hmac,
                                            &master_secret,
                                            &.{ "client finished", &p.transcript_hash.peek() },
                                            P.verify_data_length,
                                        ));
                                    p.transcript_hash.update(&client_verify_cleartext);
                                    p.version = .{ .tls_1_2 = .{
                                        .expected_server_verify_data = hmacExpandLabel(
                                            P.Hmac,
                                            &master_secret,
                                            &.{ "server finished", &p.transcript_hash.finalResult() },
                                            P.verify_data_length,
                                        ),
                                        .app_cipher = mem.bytesToValue(P.Tls_1_2, &key_block),
                                    } };
                                    const pv = &p.version.tls_1_2;
                                    const nonce: [P.AEAD.nonce_length]u8 = nonce: {
                                        const V = @Vector(P.AEAD.nonce_length, u8);
                                        const pad: [P.AEAD.nonce_length - 8]u8 = @splat(0);
                                        const operand: V = pad ++ @as([8]u8, @bitCast(@byteSwap(write_seq)));
                                        break :nonce @as(V, pv.app_cipher.client_write_IV ++ pv.app_cipher.client_salt) ^ operand;
                                    };
                                    var client_verify_msg = .{@backingInt(tls.ContentType.handshake)} ++
                                        int(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
                                        array(u16, u8, nonce[P.fixed_iv_length..].* ++
                                            @as([client_verify_cleartext.len + P.mac_length]u8, undefined));
                                    P.AEAD.encrypt(
                                        client_verify_msg[client_verify_msg.len - P.mac_length -
                                            client_verify_cleartext.len ..][0..client_verify_cleartext.len],
                                        client_verify_msg[client_verify_msg.len - P.mac_length ..][0..P.mac_length],
                                        &client_verify_cleartext,
                                        mem.toBytes(big(write_seq)) ++ client_verify_msg[0 .. 1 + 2] ++ int(u16, client_verify_cleartext.len),
                                        nonce,
                                        pv.app_cipher.client_write_key,
                                    );
                                    var all_msgs_vec: [4][]const u8 = .{
                                        &client_key_exchange_prefix,
                                        public_key_bytes,
                                        &client_change_cipher_spec_msg,
                                        &client_verify_msg,
                                    };
                                    try output.writeVecAll(&all_msgs_vec);
                                    try output.flush();
                                },
                            }
                            write_seq += 1;
                            pending_cipher_state = .application;
                            handshake_state = .finished;
                        },
                        .certificate_verify => {
                            if (tls_version != .tls_1_3) return error.TlsUnexpectedMessage;
                            if (cipher_state != .handshake) return error.TlsUnexpectedMessage;
                            if (handshake_state != .certificate_verify) return error.TlsUnexpectedMessage;
                            switch (handshake_cipher) {
                                inline else => |*p| {
                                    const pad: [64]u8 = @splat(' ');
                                    try main_cert_pub_key.verifySignature(
                                        &hsd,
                                        &.{
                                            pad ++ "TLS 1.3, server CertificateVerify\x00",
                                            &p.transcript_hash.peek(),
                                        },
                                        .{
                                            // RFC 8446 §4.2.3: RSASSA-PKCS1-v1_5 MUST NOT be used
                                            // in TLS 1.3 CertificateVerify signatures.
                                            .allow_rsa_pkcs1 = false,
                                            .min_rsa_bits = options.policy.min_rsa_bits,
                                        },
                                    );
                                    if (!hsd.eof()) return error.TlsDecodeError;
                                    p.transcript_hash.update(wrapped_handshake);
                                },
                            }
                            handshake_state = .finished;
                        },
                        .finished => {
                            if (handshake_state != .finished) return error.TlsUnexpectedMessage;
                            switch (tls_version) {
                                .tls_1_3 => if (cipher_state != .handshake) return error.TlsUnexpectedMessage,
                                .tls_1_2 => if (cipher_state != .application) return error.TlsUnexpectedMessage,
                                else => unreachable,
                            }
                            if (!ctd.eof()) return error.TlsUnexpectedMessage;

                            const client_change_cipher_spec_msg = .{@backingInt(tls.ContentType.change_cipher_spec)} ++
                                int(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
                                array(u16, tls.ChangeCipherSpecType, .{.change_cipher_spec});

                            const app_cipher = app_cipher: switch (handshake_cipher) {
                                inline else => |*p, tag| switch (tls_version) {
                                    .tls_1_3 => {
                                        const pv = &p.version.tls_1_3;
                                        const P = @TypeOf(p.*).A;
                                        try hsd.ensure(P.Hmac.mac_length);
                                        const server_verify_data = hsd.array(P.Hmac.mac_length).*;
                                        if (!hsd.eof()) return error.TlsDecodeError;
                                        const finished_digest = p.transcript_hash.peek();
                                        p.transcript_hash.update(wrapped_handshake);
                                        const expected_server_verify_data = tls.hmac(P.Hmac, &finished_digest, pv.server_finished_key);
                                        if (!std.crypto.timing_safe.eql([P.Hmac.mac_length]u8, expected_server_verify_data, server_verify_data)) {
                                            return error.TlsDecryptError;
                                        }
                                        const handshake_hash = p.transcript_hash.finalResult();
                                        const verify_data = tls.hmac(P.Hmac, &handshake_hash, pv.client_finished_key);
                                        const out_cleartext = .{@backingInt(tls.HandshakeType.finished)} ++
                                            array(u24, u8, verify_data) ++
                                            .{@backingInt(tls.ContentType.handshake)};

                                        const wrapped_len = out_cleartext.len + P.AEAD.tag_length;
                                        var finished_msg = .{@backingInt(tls.ContentType.application_data)} ++
                                            int(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
                                            array(u16, u8, @as([wrapped_len]u8, undefined));

                                        const ad = finished_msg[0..tls.record_header_len];
                                        const ciphertext = finished_msg[tls.record_header_len..][0..out_cleartext.len];
                                        const auth_tag = finished_msg[finished_msg.len - P.AEAD.tag_length ..];
                                        const nonce = pv.client_handshake_iv;
                                        P.AEAD.encrypt(ciphertext, auth_tag, &out_cleartext, ad, nonce, pv.client_handshake_key);

                                        var all_msgs_vec: [2][]const u8 = .{
                                            &client_change_cipher_spec_msg,
                                            &finished_msg,
                                        };
                                        try output.writeVecAll(&all_msgs_vec);
                                        try output.flush();

                                        const client_secret = hkdfExpandLabel(P.Hkdf, pv.master_secret, "c ap traffic", &handshake_hash, P.Hash.digest_length);
                                        const server_secret = hkdfExpandLabel(P.Hkdf, pv.master_secret, "s ap traffic", &handshake_hash, P.Hash.digest_length);
                                        break :app_cipher @unionInit(tls.ApplicationCipher, @tagName(tag), .{ .tls_1_3 = .{
                                            .client_secret = client_secret,
                                            .server_secret = server_secret,
                                            .client_key = hkdfExpandLabel(P.Hkdf, client_secret, "key", "", P.AEAD.key_length),
                                            .server_key = hkdfExpandLabel(P.Hkdf, server_secret, "key", "", P.AEAD.key_length),
                                            .client_iv = hkdfExpandLabel(P.Hkdf, client_secret, "iv", "", P.AEAD.nonce_length),
                                            .server_iv = hkdfExpandLabel(P.Hkdf, server_secret, "iv", "", P.AEAD.nonce_length),
                                        } });
                                    },
                                    .tls_1_2 => {
                                        const pv = &p.version.tls_1_2;
                                        const P = @TypeOf(p.*).A;
                                        try hsd.ensure(P.verify_data_length);
                                        const server_verify_data = hsd.array(P.verify_data_length).*;
                                        if (!hsd.eof()) return error.TlsDecodeError;
                                        if (!std.crypto.timing_safe.eql([P.verify_data_length]u8, pv.expected_server_verify_data, server_verify_data)) {
                                            return error.TlsDecryptError;
                                        }
                                        break :app_cipher @unionInit(tls.ApplicationCipher, @tagName(tag), .{ .tls_1_2 = pv.app_cipher });
                                    },
                                    else => unreachable,
                                },
                            };

                            return .{
                                .input = input,
                                .reader = .{
                                    .buffer = options.read_buffer,
                                    .vtable = &.{
                                        .stream = stream,
                                        .readVec = readVec,
                                    },
                                    .seek = 0,
                                    .end = 0,
                                },
                                .output = output,
                                .writer = .{
                                    .buffer = options.write_buffer,
                                    .vtable = &.{
                                        .drain = drain,
                                        .flush = flush,
                                    },
                                },
                                .tls_version = tls_version,
                                .read_seq = switch (tls_version) {
                                    .tls_1_3 => 0,
                                    .tls_1_2 => read_seq,
                                    else => unreachable,
                                },
                                .write_seq = switch (tls_version) {
                                    .tls_1_3 => 0,
                                    .tls_1_2 => write_seq,
                                    else => unreachable,
                                },
                                .received_close_notify = false,
                                .allow_truncation_attacks = options.allow_truncation_attacks,
                                .application_cipher = app_cipher,
                                .alpn_buf = alpn_buf,
                                .alpn_len = alpn_len,
                                .pending_client_key_update = .init(false),
                            };
                        },
                        else => return error.TlsUnexpectedMessage,
                    }
                    if (ctd.eof()) break;
                    cleartext_fragment_start = ctd.idx;
                },
                else => return error.TlsUnexpectedMessage,
            }
            cleartext_fragment_start = 0;
            cleartext_fragment_end = 0;
        }
    }

    pub fn negotiatedAlpn(c: *const Client) ?[]const u8 {
        return if (c.alpn_len == 0) null else c.alpn_buf[0..c.alpn_len];
    }

    pub fn protocolVersion(c: *const Client) tls.ProtocolVersion {
        return c.tls_version;
    }

    pub fn eof(c: *const Client) bool {
        return c.received_close_notify;
    }

    /// Returns true if a TLS 1.3 server sent `KeyUpdate(update_requested)` and
    /// the writer side has not yet emitted `KeyUpdate(update_not_requested)` and
    /// rotated client write keys.
    pub fn hasPendingKeyUpdate(c: *const Client) bool {
        return c.pending_client_key_update.load(.acquire);
    }

    /// Completes a pending server-requested TLS 1.3 `KeyUpdate` strictly on the
    /// writer side (RFC 8446 §4.6.3): encrypts `KeyUpdate(update_not_requested)`
    /// under the current client write key, then rotates `client_secret`/`client_key`/
    /// `client_iv` and resets `write_seq = 0`.
    ///
    /// Caller must hold the writer lock if concurrent writes are possible.
    pub fn sendPendingKeyUpdate(c: *Client, flush_output: bool) Writer.Error!void {
        if (c.tls_version != .tls_1_3) return;
        if (!c.pending_client_key_update.load(.acquire)) return;

        // Reserve output buffer space before consuming the pending flag so a
        // cancelable flush failure cannot silently drop the KeyUpdate response.
        const ciphertext_buf = try c.output.writableSliceGreedy(min_buffer_len);
        if (!c.pending_client_key_update.swap(false, .acq_rel)) return;

        const key_update_msg = [_]u8{
            @backingInt(tls.HandshakeType.key_update),
            0x00,
            0x00,
            0x01,
            @backingInt(tls.KeyUpdateRequest.update_not_requested),
        };
        const prepared = try prepareCiphertextRecord(c, ciphertext_buf, &key_update_msg, .handshake);
        assert(prepared.cleartext_len == key_update_msg.len);
        c.output.advance(prepared.ciphertext_end);

        switch (c.application_cipher) {
            inline else => |*p| {
                const pv = &p.tls_1_3;
                const P = @TypeOf(p.*);
                const client_secret = hkdfExpandLabel(P.Hkdf, pv.client_secret, "traffic upd", "", P.Hash.digest_length);
                pv.client_secret = client_secret;
                pv.client_key = hkdfExpandLabel(P.Hkdf, client_secret, "key", "", P.AEAD.key_length);
                pv.client_iv = hkdfExpandLabel(P.Hkdf, client_secret, "iv", "", P.AEAD.nonce_length);
            },
        }
        c.write_seq = 0;

        if (flush_output) {
            try c.output.flush();
        }
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const c: *Client = @alignCast(@fieldParentPtr("writer", w));
        try c.sendPendingKeyUpdate(false);
        const output = c.output;
        const ciphertext_buf = try output.writableSliceGreedy(min_buffer_len);
        var ciphertext_end: usize = 0;
        var total_clear: usize = 0;
        done: {
            {
                const buf = w.buffered();
                const prepared = try prepareCiphertextRecord(c, ciphertext_buf[ciphertext_end..], buf, .application_data);
                total_clear += prepared.cleartext_len;
                ciphertext_end += prepared.ciphertext_end;
                if (prepared.cleartext_len < buf.len) break :done;
            }
            for (data[0 .. data.len - 1]) |buf| {
                const prepared = try prepareCiphertextRecord(c, ciphertext_buf[ciphertext_end..], buf, .application_data);
                total_clear += prepared.cleartext_len;
                ciphertext_end += prepared.ciphertext_end;
                if (prepared.cleartext_len < buf.len) break :done;
            }
            const buf = data[data.len - 1];
            for (0..splat) |_| {
                const prepared = try prepareCiphertextRecord(c, ciphertext_buf[ciphertext_end..], buf, .application_data);
                total_clear += prepared.cleartext_len;
                ciphertext_end += prepared.ciphertext_end;
                if (prepared.cleartext_len < buf.len) break :done;
            }
        }
        output.advance(ciphertext_end);
        return w.consume(total_clear);
    }

    fn flushToOutput(c: *Client) Writer.Error!void {
        try c.sendPendingKeyUpdate(false);
        const w = &c.writer;
        const output = c.output;
        while (w.end > 0) {
            const ciphertext_buf = try output.writableSliceGreedy(min_buffer_len);
            const prepared = try prepareCiphertextRecord(c, ciphertext_buf, w.buffered(), .application_data);
            output.advance(prepared.ciphertext_end);
            _ = w.consume(prepared.cleartext_len);
            if (w.end > 0) try output.flush();
        }
    }

    fn flush(w: *Writer) Writer.Error!void {
        const c: *Client = @alignCast(@fieldParentPtr("writer", w));
        try flushToOutput(c);
        try c.output.flush();
    }

    /// Writes optional final plaintext `data`, encrypts any buffered plaintext,
    /// appends an encrypted `close_notify` alert, and optionally flushes `output`.
    pub fn writeEnd(c: *Client, data: []const u8, flush_output: bool) Writer.Error!void {
        if (data.len > 0) {
            try c.writer.writeAll(data);
        }
        try flushToOutput(c);
        const output = c.output;
        const ciphertext_buf = try output.writableSliceGreedy(min_buffer_len);
        const prepared = try prepareCiphertextRecord(c, ciphertext_buf, &tls.close_notify_alert, .alert);
        output.advance(prepared.ciphertext_end);
        if (flush_output) {
            try output.flush();
        }
    }

    /// Sends an encrypted `close_notify` alert and flushes `output`.
    pub fn end(c: *Client) Writer.Error!void {
        return c.writeEnd(&.{}, true);
    }

    fn prepareCiphertextRecord(
        c: *Client,
        ciphertext_buf: []u8,
        bytes: []const u8,
        inner_content_type: tls.ContentType,
    ) Writer.Error!struct {
        ciphertext_end: usize,
        cleartext_len: usize,
    } {
        var cleartext_buf: [max_ciphertext_len]u8 = undefined;
        var ciphertext_end: usize = 0;
        var bytes_i: usize = 0;
        switch (c.application_cipher) {
            inline else => |*p| switch (c.tls_version) {
                .tls_1_3 => {
                    const pv = &p.tls_1_3;
                    const P = @TypeOf(p.*);
                    const overhead_len = tls.record_header_len + P.AEAD.tag_length + 1;
                    while (true) {
                        const encrypted_content_len: u16 = @min(
                            bytes.len - bytes_i,
                            tls.max_ciphertext_inner_record_len,
                            ciphertext_buf.len -| (overhead_len + ciphertext_end),
                        );
                        if (encrypted_content_len == 0) return .{
                            .ciphertext_end = ciphertext_end,
                            .cleartext_len = bytes_i,
                        };
                        const next_write_seq = std.math.add(u64, c.write_seq, 1) catch {
                            c.write_err = error.TlsSequenceOverflow;
                            return error.WriteFailed;
                        };

                        @memcpy(cleartext_buf[0..encrypted_content_len], bytes[bytes_i..][0..encrypted_content_len]);
                        cleartext_buf[encrypted_content_len] = @backingInt(inner_content_type);
                        bytes_i += encrypted_content_len;
                        const ciphertext_len = encrypted_content_len + 1;
                        const cleartext = cleartext_buf[0..ciphertext_len];

                        const ad = ciphertext_buf[ciphertext_end..][0..tls.record_header_len];
                        ad.* = .{@backingInt(tls.ContentType.application_data)} ++
                            int(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
                            int(u16, ciphertext_len + P.AEAD.tag_length);
                        ciphertext_end += ad.len;
                        const ciphertext = ciphertext_buf[ciphertext_end..][0..ciphertext_len];
                        ciphertext_end += ciphertext_len;
                        const auth_tag = ciphertext_buf[ciphertext_end..][0..P.AEAD.tag_length];
                        ciphertext_end += auth_tag.len;
                        const nonce = nonce: {
                            const V = @Vector(P.AEAD.nonce_length, u8);
                            const pad: [P.AEAD.nonce_length - 8]u8 = @splat(0);
                            const operand: V = pad ++ mem.toBytes(big(c.write_seq));
                            break :nonce @as(V, pv.client_iv) ^ operand;
                        };
                        P.AEAD.encrypt(ciphertext, auth_tag, cleartext, ad, nonce, pv.client_key);
                        c.write_seq = next_write_seq;
                    }
                },
                .tls_1_2 => {
                    const pv = &p.tls_1_2;
                    const P = @TypeOf(p.*);
                    const overhead_len = tls.record_header_len + P.record_iv_length + P.mac_length;
                    while (true) {
                        const message_len: u16 = @min(
                            bytes.len - bytes_i,
                            tls.max_ciphertext_inner_record_len,
                            ciphertext_buf.len -| (overhead_len + ciphertext_end),
                        );
                        if (message_len == 0) return .{
                            .ciphertext_end = ciphertext_end,
                            .cleartext_len = bytes_i,
                        };
                        const next_write_seq = std.math.add(u64, c.write_seq, 1) catch {
                            c.write_err = error.TlsSequenceOverflow;
                            return error.WriteFailed;
                        };

                        @memcpy(cleartext_buf[0..message_len], bytes[bytes_i..][0..message_len]);
                        bytes_i += message_len;
                        const cleartext = cleartext_buf[0..message_len];

                        const record_header = ciphertext_buf[ciphertext_end..][0..tls.record_header_len];
                        ciphertext_end += tls.record_header_len;
                        record_header.* = .{@backingInt(inner_content_type)} ++
                            int(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
                            int(u16, P.record_iv_length + message_len + P.mac_length);
                        const ad = mem.toBytes(big(c.write_seq)) ++ record_header[0 .. 1 + 2] ++ int(u16, message_len);
                        const record_iv = ciphertext_buf[ciphertext_end..][0..P.record_iv_length];
                        ciphertext_end += P.record_iv_length;
                        const nonce: [P.AEAD.nonce_length]u8 = nonce: {
                            const V = @Vector(P.AEAD.nonce_length, u8);
                            const pad: [P.AEAD.nonce_length - 8]u8 = @splat(0);
                            const operand: V = pad ++ @as([8]u8, @bitCast(@byteSwap(c.write_seq)));
                            break :nonce @as(V, pv.client_write_IV ++ pv.client_salt) ^ operand;
                        };
                        record_iv.* = nonce[P.fixed_iv_length..].*;
                        const ciphertext = ciphertext_buf[ciphertext_end..][0..message_len];
                        ciphertext_end += message_len;
                        const auth_tag = ciphertext_buf[ciphertext_end..][0..P.mac_length];
                        ciphertext_end += P.mac_length;
                        P.AEAD.encrypt(ciphertext, auth_tag, cleartext, ad, nonce, pv.client_write_key);
                        c.write_seq = next_write_seq;
                    }
                },
                else => unreachable,
            },
        }
    }

    fn stream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        _ = w;
        _ = limit;
        const c: *Client = @alignCast(@fieldParentPtr("reader", r));
        return readIndirect(c);
    }

    fn readVec(r: *Reader, data: [][]u8) Reader.Error!usize {
        _ = data;
        const c: *Client = @alignCast(@fieldParentPtr("reader", r));
        return readIndirect(c);
    }

    fn readIndirect(c: *Client) Reader.Error!usize {
        const r = &c.reader;
        if (c.eof()) return error.EndOfStream;
        const input = c.input;
        const record_header = input.peek(tls.record_header_len) catch |err| switch (err) {
            error.EndOfStream => {
                if (c.allow_truncation_attacks) {
                    c.received_close_notify = true;
                    return error.EndOfStream;
                } else {
                    return failRead(c, error.TlsConnectionTruncated);
                }
            },
            error.ReadFailed => |e| return e,
        };
        const ct: tls.ContentType = @fromBackingInt(@intCast(record_header[0]));
        const record_len = mem.readInt(u16, record_header[3..][0..2], .big);
        if (record_len > max_ciphertext_len) return failRead(c, error.TlsRecordOverflow);
        const record_end = tls.record_header_len + record_len;
        if (record_end > input.buffered().len) {
            input.fillMore() catch |err| switch (err) {
                error.EndOfStream => return failRead(c, error.TlsConnectionTruncated),
                error.ReadFailed => |e| return e,
            };
            if (record_end > input.buffered().len) return 0;
        }

        const cleartext_len, const inner_ct: tls.ContentType = cleartext: switch (c.application_cipher) {
            inline else => |*p| switch (c.tls_version) {
                .tls_1_3 => {
                    if (ct != .application_data) return failRead(c, error.TlsUnexpectedMessage);
                    const pv = &p.tls_1_3;
                    const P = @TypeOf(p.*);
                    if (record_len < P.AEAD.tag_length) return failRead(c, error.TlsRecordOverflow);
                    const ad = input.take(tls.record_header_len) catch unreachable;
                    const ciphertext_len = record_len - P.AEAD.tag_length;
                    const ciphertext = input.take(ciphertext_len) catch unreachable;
                    const auth_tag = (input.takeArray(P.AEAD.tag_length) catch unreachable).*;
                    const nonce = nonce: {
                        const V = @Vector(P.AEAD.nonce_length, u8);
                        const pad: [P.AEAD.nonce_length - 8]u8 = @splat(0);
                        const operand: V = pad ++ mem.toBytes(big(c.read_seq));
                        break :nonce @as(V, pv.server_iv) ^ operand;
                    };
                    if (!rebaseChecked(r, ciphertext.len)) return failRead(c, error.TlsRecordOverflow);
                    const cleartext = r.buffer[r.end..][0..ciphertext.len];
                    P.AEAD.decrypt(cleartext, ciphertext, auth_tag, ad, nonce, pv.server_key) catch
                        return failRead(c, error.TlsBadRecordMac);
                    const msg = mem.trimEnd(u8, cleartext, "\x00");
                    if (msg.len == 0) return failRead(c, error.TlsDecodeError);
                    const inner_len = msg.len - 1;
                    if (inner_len > tls.max_ciphertext_inner_record_len) return failRead(c, error.TlsRecordOverflow);
                    break :cleartext .{ inner_len, @fromBackingInt(@intCast(msg[inner_len])) };
                },
                .tls_1_2 => {
                    const pv = &p.tls_1_2;
                    const P = @TypeOf(p.*);
                    if (record_len < P.record_iv_length + P.mac_length) return failRead(c, error.TlsRecordOverflow);
                    const message_len: u16 = record_len - P.record_iv_length - P.mac_length;
                    if (message_len > tls.max_ciphertext_inner_record_len) return failRead(c, error.TlsRecordOverflow);
                    const ad_header = input.take(tls.record_header_len) catch unreachable;
                    const ad = mem.toBytes(big(c.read_seq)) ++
                        ad_header[0 .. 1 + 2] ++
                        mem.toBytes(big(message_len));
                    const record_iv = (input.takeArray(P.record_iv_length) catch unreachable).*;
                    const masked_read_seq = c.read_seq &
                        comptime std.math.shl(u64, std.math.maxInt(u64), 8 * P.record_iv_length);
                    const nonce: [P.AEAD.nonce_length]u8 = nonce: {
                        const V = @Vector(P.AEAD.nonce_length, u8);
                        const pad: [P.AEAD.nonce_length - 8]u8 = @splat(0);
                        const operand: V = pad ++ @as([8]u8, @bitCast(@byteSwap(masked_read_seq)));
                        break :nonce @as(V, pv.server_write_IV ++ record_iv) ^ operand;
                    };
                    const ciphertext = input.take(message_len) catch unreachable;
                    const auth_tag = (input.takeArray(P.mac_length) catch unreachable).*;
                    if (!rebaseChecked(r, ciphertext.len)) return failRead(c, error.TlsRecordOverflow);
                    const cleartext = r.buffer[r.end..][0..ciphertext.len];
                    P.AEAD.decrypt(cleartext, ciphertext, auth_tag, ad, nonce, pv.server_write_key) catch
                        return failRead(c, error.TlsBadRecordMac);
                    break :cleartext .{ cleartext.len, ct };
                },
                else => unreachable,
            },
        };
        const cleartext = r.buffer[r.end..][0..cleartext_len];
        c.read_seq = std.math.add(u64, c.read_seq, 1) catch return failRead(c, error.TlsSequenceOverflow);
        switch (inner_ct) {
            .alert => {
                if (cleartext.len != 2) return failRead(c, error.TlsDecodeError);
                const alert: tls.Alert = .{
                    .level = @fromBackingInt(@intCast(cleartext[0])),
                    .description = @fromBackingInt(@intCast(cleartext[1])),
                };
                switch (alert.description) {
                    .close_notify => {
                        c.received_close_notify = true;
                        return 0;
                    },
                    .user_canceled => return failRead(c, error.TlsUnexpectedMessage),
                    else => {
                        c.alert = alert;
                        return failRead(c, error.TlsAlert);
                    },
                }
            },
            .handshake => {
                if (c.tls_version != .tls_1_3) return failRead(c, error.TlsUnexpectedMessage);
                if (cleartext.len == 0) return failRead(c, error.TlsDecodeError);
                var ct_i: usize = 0;
                while (ct_i < cleartext.len) {
                    if (cleartext.len - ct_i < 4) return failRead(c, error.TlsDecodeError);
                    const handshake_type: tls.HandshakeType = @fromBackingInt(@intCast(cleartext[ct_i]));
                    ct_i += 1;
                    const handshake_len = mem.readInt(u24, cleartext[ct_i..][0..3], .big);
                    ct_i += 3;
                    if (handshake_len > cleartext.len - ct_i) return failRead(c, error.TlsBadLength);
                    const next_handshake_i = ct_i + handshake_len;
                    const handshake = cleartext[ct_i..next_handshake_i];
                    switch (handshake_type) {
                        .new_session_ticket => {
                            // Session tickets are intentionally ignored (no 0-RTT / resumption).
                        },
                        .key_update => {
                            if (handshake.len != 1) return failRead(c, error.TlsDecodeError);
                            const update_req: tls.KeyUpdateRequest = @fromBackingInt(@intCast(handshake[0]));
                            switch (update_req) {
                                .update_not_requested, .update_requested => {},
                                _ => return failRead(c, error.TlsIllegalParameter),
                            }
                            // Reader rotates ONLY server-to-client read keys + read_seq.
                            switch (c.application_cipher) {
                                inline else => |*p| {
                                    const pv = &p.tls_1_3;
                                    const P = @TypeOf(p.*);
                                    const server_secret = hkdfExpandLabel(P.Hkdf, pv.server_secret, "traffic upd", "", P.Hash.digest_length);
                                    pv.server_secret = server_secret;
                                    pv.server_key = hkdfExpandLabel(P.Hkdf, server_secret, "key", "", P.AEAD.key_length);
                                    pv.server_iv = hkdfExpandLabel(P.Hkdf, server_secret, "iv", "", P.AEAD.nonce_length);
                                },
                            }
                            c.read_seq = 0;

                            // Never touch client write keys or `output` from the reader path!
                            // Signal the writer side atomically to emit KeyUpdate(update_not_requested)
                            // under the old key before rotating client write keys.
                            if (update_req == .update_requested) {
                                c.pending_client_key_update.store(true, .release);
                            }
                        },
                        else => return failRead(c, error.TlsUnexpectedMessage),
                    }
                    ct_i = next_handshake_i;
                }
                return 0;
            },
            .application_data => {
                r.end += cleartext.len;
                return 0;
            },
            else => return failRead(c, error.TlsUnexpectedMessage),
        }
    }

    fn rebaseChecked(r: *Reader, capacity: usize) bool {
        if (r.buffer.len - r.end >= capacity) return true;
        const data = r.buffer[r.seek..r.end];
        @memmove(r.buffer[0..data.len], data);
        r.seek = 0;
        r.end = data.len;
        return r.buffer.len - r.end >= capacity;
    }

    fn failRead(c: *Client, err: ReadError) error{ReadFailed} {
        c.read_err = err;
        return error.ReadFailed;
    }
};

/// Returns true if `host` is an IPv4 or IPv6 literal (including bracketed IPv6).
/// Per RFC 6066 §3, literal IP addresses MUST NOT be sent in the TLS SNI extension.
pub fn isIpLiteral(host: []const u8) bool {
    if (std.Io.net.IpAddress.parse(host, 0)) |_| {
        return true;
    } else |_| {}
    if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']') {
        if (std.Io.net.IpAddress.parse(host[1 .. host.len - 1], 0)) |_| {
            return true;
        } else |_| {}
    }
    return false;
}

/// Encodes an RFC 7301 ALPN (`0x0010`) extension into `out`, returning the
/// encoded slice (empty if `protocols.len == 0`).
pub fn encodeAlpnExtension(
    out: *[Client.max_alpn_ext_wire_len]u8,
    protocols: []const []const u8,
) error{TlsIllegalParameter}![]const u8 {
    if (protocols.len == 0) return out[0..0];

    var list_len: usize = 0;
    for (protocols) |proto| {
        if (proto.len == 0 or proto.len > Client.max_alpn_len) {
            return error.TlsIllegalParameter;
        }
        list_len += 1 + proto.len;
        if (6 + list_len > out.len) {
            return error.TlsIllegalParameter;
        }
    }

    var w: Writer = .fixed(out);
    w.writeAll(&int(u16, @backingInt(tls.ExtensionType.application_layer_protocol_negotiation))) catch unreachable;
    w.writeAll(&int(u16, @intCast(list_len + 2))) catch unreachable;
    w.writeAll(&int(u16, @intCast(list_len))) catch unreachable;
    for (protocols) |proto| {
        w.writeByte(@intCast(proto.len)) catch unreachable;
        w.writeAll(proto) catch unreachable;
    }
    return w.buffered();
}

/// Parses and validates an RFC 7301 ALPN server extension payload.
pub fn parseAlpnExtension(
    extd: *tls.Decoder,
    offered_protocols: []const []const u8,
    out_buf: *[Client.max_alpn_len]u8,
) error{ TlsDecodeError, TlsIllegalParameter }!u8 {
    if (offered_protocols.len == 0) return error.TlsIllegalParameter;
    try extd.ensure(2);
    const list_len = extd.decode(u16);
    if (list_len == 0) return error.TlsIllegalParameter;
    var listd = try extd.sub(list_len);
    if (!extd.eof()) return error.TlsDecodeError;

    try listd.ensure(1);
    const selected_len = listd.decode(u8);
    if (selected_len == 0) return error.TlsIllegalParameter;
    // RFC 7301 §3.1: server MUST select exactly one protocol name.
    if (listd.their_end - listd.idx != selected_len) return error.TlsIllegalParameter;
    try listd.ensure(selected_len);
    const selected = listd.slice(selected_len);

    for (offered_protocols) |offered| {
        if (mem.eql(u8, offered, selected)) {
            @memcpy(out_buf[0..selected_len], selected);
            return selected_len;
        }
    }
    return error.TlsIllegalParameter;
}

fn encodeClientHello(
    out: *[Client.max_client_hello_record_len]u8,
    client_hello_rand: *const [32]u8,
    legacy_session_id: *const [32]u8,
    key_share: *const KeyShare,
    host: []const u8,
    alpn_protocols: []const []const u8,
) error{TlsIllegalParameter}![]const u8 {
    var alpn_buf: [Client.max_alpn_ext_wire_len]u8 = undefined;
    const alpn_ext = try encodeAlpnExtension(&alpn_buf, alpn_protocols);

    const send_sni = !isIpLiteral(host);
    const host_len: u16 = @intCast(host.len);
    const sni_ext_len: usize = if (send_sni) 2 + 2 + 2 + 1 + 2 + host.len else 0;

    const fixed_extensions = tls.extension(.supported_versions, array(u8, tls.ProtocolVersion, .{
        .tls_1_3,
        .tls_1_2,
    })) ++ tls.extension(.signature_algorithms, array(u16, tls.SignatureScheme, advertised_signature_schemes)) ++
        tls.extension(.supported_groups, array(u16, tls.NamedGroup, .{
            .x25519_ml_kem768,
            .secp256r1,
            .secp384r1,
            .x25519,
        })) ++ tls.extension(.psk_key_exchange_modes, array(u8, tls.PskKeyExchangeMode, .{
        .psk_dhe_ke,
    })) ++ tls.extension(.key_share, array(
        u16,
        u8,
        int(u16, @backingInt(tls.NamedGroup.x25519_ml_kem768)) ++
            array(u16, u8, key_share.ml_kem768_kp.public_key.toBytes() ++ key_share.x25519_kp.public_key) ++
            int(u16, @backingInt(tls.NamedGroup.secp256r1)) ++
            array(u16, u8, key_share.secp256r1_kp.public_key.toUncompressedSec1()) ++
            int(u16, @backingInt(tls.NamedGroup.secp384r1)) ++
            array(u16, u8, key_share.secp384r1_kp.public_key.toUncompressedSec1()) ++
            int(u16, @backingInt(tls.NamedGroup.x25519)) ++
            array(u16, u8, key_share.x25519_kp.public_key),
    ));

    const extensions_total_len: u16 = @intCast(fixed_extensions.len + sni_ext_len + alpn_ext.len);
    const compression_methods = array(u8, tls.CompressionMethod, .{.null});
    const client_hello_body_len: u24 = @intCast(
        2 + // legacy_version (tls_1_2)
            client_hello_rand.len +
            1 + legacy_session_id.len +
            cipher_suites_wire.len +
            compression_methods.len +
            2 + // extensions length
            extensions_total_len,
    );
    const handshake_len: u16 = @intCast(4 + client_hello_body_len);

    var w: Writer = .fixed(out);
    // TLS record header
    w.writeByte(@backingInt(tls.ContentType.handshake)) catch unreachable;
    w.writeAll(&int(u16, @backingInt(tls.ProtocolVersion.tls_1_0))) catch unreachable;
    w.writeAll(&int(u16, handshake_len)) catch unreachable;

    // Handshake header
    w.writeByte(@backingInt(tls.HandshakeType.client_hello)) catch unreachable;
    w.writeAll(&int(u24, client_hello_body_len)) catch unreachable;

    // ClientHello body
    w.writeAll(&int(u16, @backingInt(tls.ProtocolVersion.tls_1_2))) catch unreachable;
    w.writeAll(client_hello_rand) catch unreachable;
    w.writeByte(@intCast(legacy_session_id.len)) catch unreachable;
    w.writeAll(legacy_session_id) catch unreachable;
    w.writeAll(&cipher_suites_wire) catch unreachable;
    w.writeAll(&compression_methods) catch unreachable;
    w.writeAll(&int(u16, extensions_total_len)) catch unreachable;
    w.writeAll(&fixed_extensions) catch unreachable;

    if (send_sni) {
        w.writeAll(&int(u16, @backingInt(tls.ExtensionType.server_name))) catch unreachable;
        w.writeAll(&int(u16, 2 + 1 + 2 + host_len)) catch unreachable;
        w.writeAll(&int(u16, 1 + 2 + host_len)) catch unreachable;
        w.writeByte(0x00) catch unreachable; // host_name
        w.writeAll(&int(u16, host_len)) catch unreachable;
        w.writeAll(host) catch unreachable;
    }

    if (alpn_ext.len > 0) {
        w.writeAll(alpn_ext) catch unreachable;
    }

    return w.buffered();
}

fn secureZeroValue(ptr: anytype) void {
    const T = @TypeOf(ptr.*);
    const bytes: *[@sizeOf(T)]u8 = @ptrCast(ptr);
    std.crypto.secureZero(u8, bytes);
}

fn big(x: anytype) @TypeOf(x) {
    return switch (native_endian) {
        .big => x,
        .little => @byteSwap(x),
    };
}

const KeyShare = struct {
    ml_kem768_kp: crypto.kem.ml_kem.MLKem768.KeyPair,
    secp256r1_kp: crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair,
    secp384r1_kp: crypto.sign.ecdsa.EcdsaP384Sha384.KeyPair,
    x25519_kp: crypto.dh.X25519.KeyPair,
    sk_buf: [sk_max_len]u8,
    sk_len: std.math.IntFittingRange(0, sk_max_len),

    const sk_max_len = @max(
        crypto.dh.X25519.shared_length + crypto.kem.ml_kem.MLKem768.shared_length,
        crypto.ecc.P256.scalar.encoded_length,
        crypto.ecc.P384.scalar.encoded_length,
        crypto.dh.X25519.shared_length,
    );

    fn init(seed: *const [176]u8) error{IdentityElement}!KeyShare {
        return .{
            .ml_kem768_kp = try .generateDeterministic(seed[0..64].*),
            .secp256r1_kp = try .generateDeterministic(seed[64..96].*),
            .secp384r1_kp = try .generateDeterministic(seed[96..144].*),
            .x25519_kp = .generateDeterministic(seed[144..176].*),
            .sk_buf = undefined,
            .sk_len = 0,
        };
    }

    fn exchange(
        ks: *KeyShare,
        named_group: tls.NamedGroup,
        server_pub_key: []const u8,
    ) error{ TlsIllegalParameter, TlsDecryptFailure }!void {
        switch (named_group) {
            .x25519_ml_kem768 => {
                const hksl = crypto.kem.ml_kem.MLKem768.ciphertext_length;
                const xksl = hksl + crypto.dh.X25519.public_length;
                if (server_pub_key.len != xksl) return error.TlsIllegalParameter;

                const hsk = ks.ml_kem768_kp.secret_key.decaps(server_pub_key[0..hksl]) catch
                    return error.TlsDecryptFailure;
                const xsk = crypto.dh.X25519.scalarmult(ks.x25519_kp.secret_key, server_pub_key[hksl..xksl].*) catch
                    return error.TlsDecryptFailure;
                @memcpy(ks.sk_buf[0..hsk.len], &hsk);
                @memcpy(ks.sk_buf[hsk.len..][0..xsk.len], &xsk);
                ks.sk_len = hsk.len + xsk.len;
            },
            .secp256r1 => {
                const PublicKey = crypto.sign.ecdsa.EcdsaP256Sha256.PublicKey;
                const pk = PublicKey.fromSec1(server_pub_key) catch return error.TlsDecryptFailure;
                const mul = pk.p.mulPublic(ks.secp256r1_kp.secret_key.bytes, .big) catch
                    return error.TlsDecryptFailure;
                const sk = mul.affineCoordinates().x.toBytes(.big);
                @memcpy(ks.sk_buf[0..sk.len], &sk);
                ks.sk_len = sk.len;
            },
            .secp384r1 => {
                const PublicKey = crypto.sign.ecdsa.EcdsaP384Sha384.PublicKey;
                const pk = PublicKey.fromSec1(server_pub_key) catch return error.TlsDecryptFailure;
                const mul = pk.p.mulPublic(ks.secp384r1_kp.secret_key.bytes, .big) catch
                    return error.TlsDecryptFailure;
                const sk = mul.affineCoordinates().x.toBytes(.big);
                @memcpy(ks.sk_buf[0..sk.len], &sk);
                ks.sk_len = sk.len;
            },
            .x25519 => {
                const ksl = crypto.dh.X25519.public_length;
                if (server_pub_key.len != ksl) return error.TlsIllegalParameter;
                const sk = crypto.dh.X25519.scalarmult(ks.x25519_kp.secret_key, server_pub_key[0..ksl].*) catch
                    return error.TlsDecryptFailure;
                @memcpy(ks.sk_buf[0..sk.len], &sk);
                ks.sk_len = sk.len;
            },
            else => return error.TlsIllegalParameter,
        }
    }

    fn getSharedSecret(ks: *const KeyShare) ?[]const u8 {
        return if (ks.sk_len > 0) ks.sk_buf[0..ks.sk_len] else null;
    }
};

fn SchemeEcdsa(comptime scheme: tls.SignatureScheme) type {
    return switch (scheme) {
        .ecdsa_secp256r1_sha256 => crypto.sign.ecdsa.EcdsaP256Sha256,
        .ecdsa_secp384r1_sha384 => crypto.sign.ecdsa.EcdsaP384Sha384,
        else => @compileError("bad scheme"),
    };
}

fn SchemeRsa(comptime scheme: tls.SignatureScheme) type {
    return switch (scheme) {
        .rsa_pkcs1_sha256,
        .rsa_pkcs1_sha384,
        .rsa_pkcs1_sha512,
        => Certificate.rsa.PKCS1v1_5Signature,
        .rsa_pss_rsae_sha256,
        .rsa_pss_rsae_sha384,
        .rsa_pss_rsae_sha512,
        .rsa_pss_pss_sha256,
        .rsa_pss_pss_sha384,
        .rsa_pss_pss_sha512,
        => Certificate.rsa.PSSSignature,
        else => @compileError("bad scheme"),
    };
}

fn SchemeEddsa(comptime scheme: tls.SignatureScheme) type {
    return switch (scheme) {
        .ed25519 => crypto.sign.Ed25519,
        else => @compileError("bad scheme"),
    };
}

fn SchemeHash(comptime scheme: tls.SignatureScheme) type {
    return switch (scheme) {
        .rsa_pkcs1_sha256,
        .ecdsa_secp256r1_sha256,
        .rsa_pss_rsae_sha256,
        .rsa_pss_pss_sha256,
        => crypto.hash.sha2.Sha256,
        .rsa_pkcs1_sha384,
        .ecdsa_secp384r1_sha384,
        .rsa_pss_rsae_sha384,
        .rsa_pss_pss_sha384,
        => crypto.hash.sha2.Sha384,
        .rsa_pkcs1_sha512,
        .rsa_pss_rsae_sha512,
        .rsa_pss_pss_sha512,
        => crypto.hash.sha2.Sha512,
        else => @compileError("bad scheme"),
    };
}

const CertificatePublicKey = struct {
    algo: Certificate.Parsed.PubKeyAlgo,
    buf: [600]u8,
    len: u16,

    fn init(
        cert_pub_key: *CertificatePublicKey,
        algo: Certificate.Parsed.PubKeyAlgo,
        pub_key: []const u8,
    ) error{CertificatePublicKeyInvalid}!void {
        if (pub_key.len > cert_pub_key.buf.len) return error.CertificatePublicKeyInvalid;
        cert_pub_key.algo = algo;
        @memcpy(cert_pub_key.buf[0..pub_key.len], pub_key);
        cert_pub_key.len = @intCast(pub_key.len);
    }

    const VerifyOptions = struct {
        allow_rsa_pkcs1: bool,
        min_rsa_bits: usize,
    };

    fn verifySignature(
        cert_pub_key: *const CertificatePublicKey,
        sigd: *tls.Decoder,
        msg: []const []const u8,
        verify_opts: VerifyOptions,
    ) !void {
        const pub_key = cert_pub_key.buf[0..cert_pub_key.len];

        try sigd.ensure(2 + 2);
        const scheme = sigd.decode(tls.SignatureScheme);
        const sig_len = sigd.decode(u16);
        try sigd.ensure(sig_len);
        const encoded_sig = sigd.slice(sig_len);

        if (!verify_opts.allow_rsa_pkcs1) {
            switch (scheme) {
                .rsa_pkcs1_sha256, .rsa_pkcs1_sha384, .rsa_pkcs1_sha512 => return error.TlsBadSignatureScheme,
                else => {},
            }
        }

        const expected_category: Certificate.AlgorithmCategory = switch (scheme) {
            .ecdsa_secp256r1_sha256,
            .ecdsa_secp384r1_sha384,
            => .X9_62_id_ecPublicKey,
            .rsa_pkcs1_sha256,
            .rsa_pkcs1_sha384,
            .rsa_pkcs1_sha512,
            .rsa_pss_rsae_sha256,
            .rsa_pss_rsae_sha384,
            .rsa_pss_rsae_sha512,
            => .rsaEncryption,
            .rsa_pss_pss_sha256,
            .rsa_pss_pss_sha384,
            .rsa_pss_pss_sha512,
            => .rsassa_pss,
            .ed25519 => .curveEd25519,
            else => return error.TlsBadSignatureScheme,
        };
        if (std.meta.activeTag(cert_pub_key.algo) != expected_category) {
            return error.TlsBadSignatureScheme;
        }

        switch (scheme) {
            inline .ecdsa_secp256r1_sha256,
            .ecdsa_secp384r1_sha384,
            => |comptime_scheme| {
                const expected_curve: Certificate.NamedCurve = switch (comptime_scheme) {
                    .ecdsa_secp256r1_sha256 => .X9_62_prime256v1,
                    .ecdsa_secp384r1_sha384 => .secp384r1,
                    else => comptime unreachable,
                };
                if (cert_pub_key.algo.X9_62_id_ecPublicKey != expected_curve) {
                    return error.TlsBadSignatureScheme;
                }
                const Ecdsa = SchemeEcdsa(comptime_scheme);
                const sig = try Ecdsa.Signature.fromDer(encoded_sig);
                const key = try Ecdsa.PublicKey.fromSec1(pub_key);
                var ver = try sig.verifier(key);
                for (msg) |part| ver.update(part);
                try ver.verify();
            },
            inline .rsa_pkcs1_sha256,
            .rsa_pkcs1_sha384,
            .rsa_pkcs1_sha512,
            .rsa_pss_rsae_sha256,
            .rsa_pss_rsae_sha384,
            .rsa_pss_rsae_sha512,
            .rsa_pss_pss_sha256,
            .rsa_pss_pss_sha384,
            .rsa_pss_pss_sha512,
            => |comptime_scheme| {
                try x509.checkRsaKeyBits(pub_key, verify_opts.min_rsa_bits);
                const RsaSignature = SchemeRsa(comptime_scheme);
                const Hash = SchemeHash(comptime_scheme);
                const PublicKey = Certificate.rsa.PublicKey;
                const components = try PublicKey.parseDer(pub_key);
                const exponent = components.exponent;
                const modulus = components.modulus;
                switch (modulus.len) {
                    inline 256, 384, 512 => |modulus_len| {
                        if (encoded_sig.len != modulus_len) return error.InvalidSignature;
                        const key: PublicKey = try .fromBytes(exponent, modulus);
                        const sig = RsaSignature.fromBytes(modulus_len, encoded_sig);
                        try RsaSignature.concatVerify(modulus_len, &sig, msg, key, Hash);
                    },
                    else => return error.TlsBadRsaSignatureBitCount,
                }
            },
            inline .ed25519 => |comptime_scheme| {
                const Eddsa = SchemeEddsa(comptime_scheme);
                if (encoded_sig.len != Eddsa.Signature.encoded_length) return error.InvalidEncoding;
                const sig = Eddsa.Signature.fromBytes(encoded_sig[0..Eddsa.Signature.encoded_length].*);
                if (pub_key.len != Eddsa.PublicKey.encoded_length) return error.InvalidEncoding;
                const key = try Eddsa.PublicKey.fromBytes(pub_key[0..Eddsa.PublicKey.encoded_length].*);
                var ver = try sig.verifier(key);
                for (msg) |part| ver.update(part);
                try ver.verify();
            },
            else => unreachable,
        }
    }
};

/// Strong signature schemes advertised in `ClientHello` (SHA-1 completely excluded).
pub const advertised_signature_schemes = [_]tls.SignatureScheme{
    .ecdsa_secp256r1_sha256,
    .ecdsa_secp384r1_sha384,
    .rsa_pss_rsae_sha256,
    .rsa_pss_rsae_sha384,
    .rsa_pss_rsae_sha512,
    .rsa_pss_pss_sha256,
    .rsa_pss_pss_sha384,
    .rsa_pss_pss_sha512,
    .rsa_pkcs1_sha256,
    .rsa_pkcs1_sha384,
    .rsa_pkcs1_sha512,
    .ed25519,
};

/// Strong AEAD cipher suites advertised in `ClientHello`: TLS 1.3 suites plus
/// TLS 1.2 `ECDHE_ECDSA_*` and `ECDHE_RSA_*` suites.
pub const advertised_cipher_suites = if (crypto.core.aes.has_hardware_support)
    [_]tls.CipherSuite{
        .AEGIS_128L_SHA256,
        .AEGIS_256_SHA512,
        .AES_128_GCM_SHA256,
        .AES_256_GCM_SHA384,
        .CHACHA20_POLY1305_SHA256,
        .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    }
else
    [_]tls.CipherSuite{
        .CHACHA20_POLY1305_SHA256,
        .AEGIS_128L_SHA256,
        .AEGIS_256_SHA512,
        .AES_128_GCM_SHA256,
        .AES_256_GCM_SHA384,
        .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    };

const cipher_suites_wire = array(u16, tls.CipherSuite, advertised_cipher_suites);

// ============================================================================
// Offline Unit Tests
// ============================================================================

fn testReadError(input_buf: []const u8, tls_version: tls.ProtocolVersion, cipher: tls.ApplicationCipher) Client.ReadError {
    var input_reader: Reader = .fixed(input_buf);
    var read_buf: [tls.max_ciphertext_record_len]u8 = undefined;
    var c: Client = .{
        .input = &input_reader,
        .reader = .{
            .buffer = &read_buf,
            .vtable = &.{ .stream = Client.stream, .readVec = Client.readVec },
            .seek = 0,
            .end = 0,
        },
        .output = undefined,
        .writer = undefined,
        .tls_version = tls_version,
        .read_seq = 0,
        .write_seq = 0,
        .received_close_notify = false,
        .allow_truncation_attacks = false,
        .application_cipher = cipher,
    };
    var w: Writer = .failing;
    std.testing.expectError(error.ReadFailed, c.reader.stream(&w, .unlimited)) catch
        @panic("expected ReadFailed");
    return c.read_err.?;
}

test "cipher suite list contains TLS 1.2 ECDHE_ECDSA and excludes weak suites" {
    var has_ecdsa_aes128 = false;
    var has_ecdsa_aes256 = false;
    var has_ecdsa_chacha = false;
    var has_rsa_aes128 = false;
    var has_tls13_aes128 = false;

    for (advertised_cipher_suites) |suite| {
        switch (suite) {
            .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => has_ecdsa_aes128 = true,
            .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => has_ecdsa_aes256 = true,
            .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => has_ecdsa_chacha = true,
            .ECDHE_RSA_WITH_AES_128_GCM_SHA256 => has_rsa_aes128 = true,
            .AES_128_GCM_SHA256 => has_tls13_aes128 = true,
            else => {},
        }
    }

    try std.testing.expect(has_ecdsa_aes128);
    try std.testing.expect(has_ecdsa_aes256);
    try std.testing.expect(has_ecdsa_chacha);
    try std.testing.expect(has_rsa_aes128);
    try std.testing.expect(has_tls13_aes128);
}

test "signature schemes exclude SHA-1 completely" {
    for (advertised_signature_schemes) |scheme| {
        try std.testing.expect(scheme != .rsa_pkcs1_sha1);
        try std.testing.expect(scheme != .ecdsa_sha1);
    }
}

test "ALPN wire encoding positive and adversarial cases" {
    var buf: [Client.max_alpn_ext_wire_len]u8 = undefined;

    // Empty protocol list omits ALPN extension.
    const empty = try encodeAlpnExtension(&buf, &.{});
    try std.testing.expectEqual(@as(usize, 0), empty.len);

    // Valid multi-protocol encoding.
    const encoded = try encodeAlpnExtension(&buf, &.{ "postgresql", "h2" });
    const expected = [_]u8{
        0x00, 0x10, // extension_type = application_layer_protocol_negotiation
        0x00, 0x10, // extension_data_len = 16 (2 + 11 + 3)
        0x00, 0x0e, // protocol_name_list_len = 14
        0x0a, 'p',
        'o',  's',
        't',  'g',
        'r',  'e',
        's',  'q',
        'l',  0x02,
        'h',  '2',
    };
    try std.testing.expectEqualSlices(u8, &expected, encoded);

    // Empty protocol name rejected.
    try std.testing.expectError(error.TlsIllegalParameter, encodeAlpnExtension(&buf, &.{""}));

    // Protocol > 255 bytes rejected.
    const long_proto: [256]u8 = @splat('a');
    try std.testing.expectError(error.TlsIllegalParameter, encodeAlpnExtension(&buf, &.{&long_proto}));

    // Total wire length > 512 bytes rejected.
    const p255: [255]u8 = @splat('b');
    try std.testing.expectError(error.TlsIllegalParameter, encodeAlpnExtension(&buf, &.{ &p255, &p255 }));
}

test "ALPN response parsing positive and adversarial cases" {
    var out: [Client.max_alpn_len]u8 = undefined;

    // Valid server selection matching one of offered protocols.
    var valid_wire = [_]u8{ 0x00, 0x03, 0x02, 'h', '2' };
    var d_valid: tls.Decoder = .fromTheirSlice(&valid_wire);
    const len = try parseAlpnExtension(&d_valid, &.{ "http/1.1", "h2" }, &out);
    try std.testing.expectEqualStrings("h2", out[0..len]);

    // Unsolicited ALPN when client offered none.
    var d_unsolicited: tls.Decoder = .fromTheirSlice(&valid_wire);
    try std.testing.expectError(error.TlsIllegalParameter, parseAlpnExtension(&d_unsolicited, &.{}, &out));

    // Server selected protocol not in client's offered list.
    var d_unoffered: tls.Decoder = .fromTheirSlice(&valid_wire);
    try std.testing.expectError(error.TlsIllegalParameter, parseAlpnExtension(&d_unoffered, &.{"postgresql"}, &out));

    // Server returned two protocols instead of exactly one.
    var two_protos = [_]u8{ 0x00, 0x06, 0x02, 'h', '2', 0x02, 'h', '3' };
    var d_two: tls.Decoder = .fromTheirSlice(&two_protos);
    try std.testing.expectError(error.TlsIllegalParameter, parseAlpnExtension(&d_two, &.{ "h2", "h3" }, &out));

    // Empty protocol list.
    var zero_list = [_]u8{ 0x00, 0x00 };
    var d_zero_list: tls.Decoder = .fromTheirSlice(&zero_list);
    try std.testing.expectError(error.TlsIllegalParameter, parseAlpnExtension(&d_zero_list, &.{"h2"}, &out));

    // Zero-length protocol entry.
    var zero_proto = [_]u8{ 0x00, 0x01, 0x00 };
    var d_zero_proto: tls.Decoder = .fromTheirSlice(&zero_proto);
    try std.testing.expectError(error.TlsIllegalParameter, parseAlpnExtension(&d_zero_proto, &.{"h2"}, &out));

    // Trailing garbage after list.
    var trailing = [_]u8{ 0x00, 0x03, 0x02, 'h', '2', 0x00 };
    var d_trailing: tls.Decoder = .fromTheirSlice(&trailing);
    try std.testing.expectError(error.TlsDecodeError, parseAlpnExtension(&d_trailing, &.{"h2"}, &out));
}

test "RFC 6066 SNI omitted for IP literals and included for DNS hostnames" {
    try std.testing.expect(isIpLiteral("127.0.0.1"));
    try std.testing.expect(isIpLiteral("::1"));
    try std.testing.expect(isIpLiteral("2001:db8::1"));
    try std.testing.expect(isIpLiteral("[::1]"));
    try std.testing.expect(!isIpLiteral("localhost"));
    try std.testing.expect(!isIpLiteral("db.example.com"));

    const seed: [176]u8 = @splat(0x42);
    const ks = try KeyShare.init(&seed);
    const rand: [32]u8 = @splat(0x11);
    const sid: [32]u8 = @splat(0x22);

    const inspectClientHello = struct {
        fn run(
            r: *const [32]u8,
            s: *const [32]u8,
            k: *const KeyShare,
            host: []const u8,
            alpn: []const []const u8,
        ) !struct {
            has_sni: bool,
            has_alpn: bool,
            has_sha1_sig: bool,
            has_ecdsa_tls12: bool,
        } {
            var buf: [Client.max_client_hello_record_len]u8 = undefined;
            const rec = try encodeClientHello(&buf, r, s, k, host, alpn);
            var d: tls.Decoder = .fromTheirSlice(@constCast(rec));
            try d.ensure(5 + 4);
            try std.testing.expectEqual(tls.ContentType.handshake, d.decode(tls.ContentType));
            _ = d.decode(u16); // legacy record version
            const rec_len = d.decode(u16);
            try std.testing.expectEqual(@as(usize, rec_len), rec.len - 5);

            try std.testing.expectEqual(tls.HandshakeType.client_hello, d.decode(tls.HandshakeType));
            const hs_len = d.decode(u24);
            var hsd = try d.sub(hs_len);
            try std.testing.expect(d.eof());

            try hsd.ensure(2 + 32 + 1);
            _ = hsd.decode(u16); // tls_1_2
            _ = hsd.array(32); // random
            const sid_len = hsd.decode(u8);
            try hsd.ensure(sid_len + 2);
            _ = hsd.slice(sid_len);

            const cs_len = hsd.decode(u16);
            var csd = try hsd.sub(cs_len);
            var has_ecdsa_tls12 = false;
            while (!csd.eof()) {
                try csd.ensure(2);
                const suite = csd.decode(tls.CipherSuite);
                if (suite == .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256) has_ecdsa_tls12 = true;
            }

            try hsd.ensure(1);
            const comp_len = hsd.decode(u8);
            try hsd.ensure(comp_len + 2);
            _ = hsd.slice(comp_len);

            const exts_len = hsd.decode(u16);
            var extsd = try hsd.sub(exts_len);
            try std.testing.expect(hsd.eof());

            var has_sni = false;
            var has_alpn = false;
            var has_sha1_sig = false;
            while (!extsd.eof()) {
                try extsd.ensure(4);
                const et = extsd.decode(tls.ExtensionType);
                const elen = extsd.decode(u16);
                var extd = try extsd.sub(elen);
                switch (et) {
                    .server_name => has_sni = true,
                    .application_layer_protocol_negotiation => has_alpn = true,
                    .signature_algorithms => {
                        try extd.ensure(2);
                        const slen = extd.decode(u16);
                        var sd = try extd.sub(slen);
                        while (!sd.eof()) {
                            try sd.ensure(2);
                            const scheme = sd.decode(tls.SignatureScheme);
                            if (scheme == .rsa_pkcs1_sha1 or scheme == .ecdsa_sha1) has_sha1_sig = true;
                        }
                    },
                    else => {},
                }
            }
            return .{
                .has_sni = has_sni,
                .has_alpn = has_alpn,
                .has_sha1_sig = has_sha1_sig,
                .has_ecdsa_tls12 = has_ecdsa_tls12,
            };
        }
    };

    const dns_res = try inspectClientHello.run(&rand, &sid, &ks, "db.example.com", &.{"postgresql"});
    try std.testing.expect(dns_res.has_sni);
    try std.testing.expect(dns_res.has_alpn);
    try std.testing.expect(!dns_res.has_sha1_sig);
    try std.testing.expect(dns_res.has_ecdsa_tls12);

    const ip4_res = try inspectClientHello.run(&rand, &sid, &ks, "127.0.0.1", &.{});
    try std.testing.expect(!ip4_res.has_sni);
    try std.testing.expect(!ip4_res.has_alpn);
    try std.testing.expect(!ip4_res.has_sha1_sig);
    try std.testing.expect(ip4_res.has_ecdsa_tls12);

    const ip6_res = try inspectClientHello.run(&rand, &sid, &ks, "::1", &.{"h2"});
    try std.testing.expect(!ip6_res.has_sni);
    try std.testing.expect(ip6_res.has_alpn);
}

test "empty inner plaintext" {
    const AEAD = crypto.aead.chacha_poly.ChaCha20Poly1305;
    const key: [AEAD.key_length]u8 = @splat(0);
    const iv: [AEAD.nonce_length]u8 = @splat(0);

    const plaintext = [1]u8{0x00};
    var ciphertext: [plaintext.len]u8 = undefined;
    var tag: [AEAD.tag_length]u8 = undefined;
    const content_len: u16 = plaintext.len + AEAD.tag_length;
    const record_header = [_]u8{ 0x17, 0x03, 0x03 } ++ mem.toBytes(big(content_len));
    AEAD.encrypt(&ciphertext, &tag, &plaintext, &record_header, iv, key);

    try std.testing.expectEqual(error.TlsDecodeError, testReadError(
        &record_header ++ ciphertext ++ tag,
        .tls_1_3,
        .{ .CHACHA20_POLY1305_SHA256 = .{ .tls_1_3 = .{
            .server_key = key,
            .server_iv = iv,
            .client_secret = undefined,
            .server_secret = undefined,
            .client_key = undefined,
            .client_iv = undefined,
        } } },
    ));
}

test "record shorter than tag" {
    const AEAD = crypto.aead.chacha_poly.ChaCha20Poly1305;
    const record_len: u16 = AEAD.tag_length - 1;
    const header = [_]u8{ 0x17, 0x03, 0x03 } ++ mem.toBytes(big(record_len));
    const wire = header ++ @as([record_len]u8, @splat(0));

    try std.testing.expectEqual(error.TlsRecordOverflow, testReadError(
        &wire,
        .tls_1_3,
        .{ .CHACHA20_POLY1305_SHA256 = .{ .tls_1_3 = .{
            .server_key = undefined,
            .server_iv = undefined,
            .client_secret = undefined,
            .server_secret = undefined,
            .client_key = undefined,
            .client_iv = undefined,
        } } },
    ));
}

test "TLS 1.2 record shorter than IV plus tag" {
    const P = tls.ApplicationCipherT(crypto.aead.aes_gcm.Aes128Gcm, crypto.hash.sha2.Sha256, 8);
    const record_len: u16 = P.record_iv_length + P.mac_length - 1;
    const header = [_]u8{ 0x17, 0x03, 0x03 } ++ mem.toBytes(big(record_len));

    try std.testing.expectEqual(error.TlsRecordOverflow, testReadError(
        &(header ++ @as([record_len]u8, @splat(0))),
        .tls_1_2,
        .{ .AES_128_GCM_SHA256 = .{ .tls_1_2 = mem.zeroes(P.Tls_1_2) } },
    ));
}

test "zero-length and truncated post-handshake records fail cleanly" {
    const Chacha = crypto.aead.chacha_poly.ChaCha20Poly1305;

    // Zero-length key_update body -> TlsDecodeError.
    {
        const plaintext = [_]u8{ 0x18, 0x00, 0x00, 0x00, 0x16 };
        const header = [_]u8{ 0x17, 0x03, 0x03 } ++ mem.toBytes(big(@as(u16, plaintext.len + Chacha.tag_length)));
        var ct: [plaintext.len]u8 = undefined;
        var tag: [Chacha.tag_length]u8 = undefined;
        Chacha.encrypt(&ct, &tag, &plaintext, &header, @splat(0), @splat(0));
        try std.testing.expectEqual(error.TlsDecodeError, testReadError(
            &(header ++ ct ++ tag),
            .tls_1_3,
            .{ .CHACHA20_POLY1305_SHA256 = .{ .tls_1_3 = .{
                .server_key = @splat(0),
                .server_iv = @splat(0),
                .client_secret = undefined,
                .server_secret = undefined,
                .client_key = undefined,
                .client_iv = undefined,
            } } },
        ));
    }

    // Truncated 2-byte post-handshake record -> TlsDecodeError (never panics).
    {
        const plaintext = [_]u8{ 0x18, 0x00, 0x16 };
        const header = [_]u8{ 0x17, 0x03, 0x03 } ++ mem.toBytes(big(@as(u16, plaintext.len + Chacha.tag_length)));
        var ct: [plaintext.len]u8 = undefined;
        var tag: [Chacha.tag_length]u8 = undefined;
        Chacha.encrypt(&ct, &tag, &plaintext, &header, @splat(0), @splat(0));
        try std.testing.expectEqual(error.TlsDecodeError, testReadError(
            &(header ++ ct ++ tag),
            .tls_1_3,
            .{ .CHACHA20_POLY1305_SHA256 = .{ .tls_1_3 = .{
                .server_key = @splat(0),
                .server_iv = @splat(0),
                .client_secret = undefined,
                .server_secret = undefined,
                .client_key = undefined,
                .client_iv = undefined,
            } } },
        ));
    }
}

test "TLS 1.3 KeyUpdate(update_requested) defers client key rotation to writer safely" {
    const P = tls.ApplicationCipherT(crypto.aead.chacha_poly.ChaCha20Poly1305, crypto.hash.sha2.Sha256, 0);
    const AEAD = P.AEAD;

    const initial_client_secret: [P.Hash.digest_length]u8 = @splat(0xaa);
    const initial_server_secret: [P.Hash.digest_length]u8 = @splat(0xbb);
    const initial_client_key = hkdfExpandLabel(P.Hkdf, initial_client_secret, "key", "", AEAD.key_length);
    const initial_client_iv = hkdfExpandLabel(P.Hkdf, initial_client_secret, "iv", "", AEAD.nonce_length);
    const initial_server_key = hkdfExpandLabel(P.Hkdf, initial_server_secret, "key", "", AEAD.key_length);
    const initial_server_iv = hkdfExpandLabel(P.Hkdf, initial_server_secret, "iv", "", AEAD.nonce_length);

    // Server sends KeyUpdate(update_requested = 1) at seq 0.
    const ku_plaintext = [_]u8{ 0x18, 0x00, 0x00, 0x01, 0x01, 0x16 };
    const ku_header = [_]u8{ 0x17, 0x03, 0x03 } ++ mem.toBytes(big(@as(u16, ku_plaintext.len + AEAD.tag_length)));
    var ku_ct: [ku_plaintext.len]u8 = undefined;
    var ku_tag: [AEAD.tag_length]u8 = undefined;
    AEAD.encrypt(&ku_ct, &ku_tag, &ku_plaintext, &ku_header, initial_server_iv, initial_server_key);
    const wire_in = ku_header ++ ku_ct ++ ku_tag;

    var input_reader: Reader = .fixed(&wire_in);
    var out_storage: [Client.min_buffer_len * 2]u8 = undefined;
    var out_writer: Writer = .fixed(&out_storage);
    var read_buf: [Client.min_buffer_len]u8 = undefined;
    var write_buf: [Client.min_buffer_len]u8 = undefined;

    var c: Client = .{
        .input = &input_reader,
        .reader = .{
            .buffer = &read_buf,
            .vtable = &.{ .stream = Client.stream, .readVec = Client.readVec },
            .seek = 0,
            .end = 0,
        },
        .output = &out_writer,
        .writer = .{
            .buffer = &write_buf,
            .vtable = &.{ .drain = Client.drain, .flush = Client.flush },
        },
        .tls_version = .tls_1_3,
        .read_seq = 0,
        .write_seq = 7,
        .received_close_notify = false,
        .allow_truncation_attacks = false,
        .application_cipher = .{ .CHACHA20_POLY1305_SHA256 = .{ .tls_1_3 = .{
            .client_secret = initial_client_secret,
            .server_secret = initial_server_secret,
            .client_key = initial_client_key,
            .server_key = initial_server_key,
            .client_iv = initial_client_iv,
            .server_iv = initial_server_iv,
        } } },
    };

    // Reading the KeyUpdate record rotates server keys, sets pending flag,
    // and MUST NOT mutate client_key, client_iv, or write_seq!
    var bufs: [1][]u8 = .{""};
    try std.testing.expectEqual(@as(usize, 0), try Client.readVec(&c.reader, &bufs));
    try std.testing.expect(c.hasPendingKeyUpdate());
    try std.testing.expectEqual(@as(u64, 0), c.read_seq);
    try std.testing.expectEqual(@as(u64, 7), c.write_seq);
    try std.testing.expectEqualSlices(u8, &initial_client_key, &c.application_cipher.CHACHA20_POLY1305_SHA256.tls_1_3.client_key);
    try std.testing.expect(!mem.eql(u8, &initial_server_key, &c.application_cipher.CHACHA20_POLY1305_SHA256.tls_1_3.server_key));

    // Writer emits KeyUpdate(update_not_requested) under OLD client key (seq 7),
    // then rotates client keys and resets write_seq = 0.
    try c.sendPendingKeyUpdate(false);
    try std.testing.expect(!c.hasPendingKeyUpdate());
    try std.testing.expectEqual(@as(u64, 0), c.write_seq);
    try std.testing.expect(!mem.eql(u8, &initial_client_key, &c.application_cipher.CHACHA20_POLY1305_SHA256.tls_1_3.client_key));

    // Decrypt the emitted KeyUpdate record using the OLD client key & seq 7.
    const emitted = out_writer.buffered();
    try std.testing.expectEqual(@as(usize, 5 + 6 + AEAD.tag_length), emitted.len);
    const old_nonce = nonce: {
        const V = @Vector(AEAD.nonce_length, u8);
        const pad: [AEAD.nonce_length - 8]u8 = @splat(0);
        const operand: V = pad ++ mem.toBytes(big(@as(u64, 7)));
        break :nonce @as(V, initial_client_iv) ^ operand;
    };
    var decrypted: [6]u8 = undefined;
    try AEAD.decrypt(
        &decrypted,
        emitted[5 .. 5 + 6],
        emitted[5 + 6 ..][0..AEAD.tag_length].*,
        emitted[0..5],
        old_nonce,
        initial_client_key,
    );
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x18, 0x00, 0x00, 0x01, 0x00, 0x16 }, &decrypted);
}

test "Client.init fails closed on empty host and empty trust store" {
    const io = std.testing.io;
    var empty_trust: TrustStore = .{};
    var in_buf: [Client.min_buffer_len]u8 = undefined;
    var out_buf: [Client.min_buffer_len]u8 = undefined;
    var tls_read_buf: [Client.min_buffer_len]u8 = undefined;
    var tls_write_buf: [Client.min_buffer_len]u8 = undefined;
    const entropy: [Client.entropy_len]u8 = @splat(0x55);

    var input_r: Reader = .fixed(&in_buf);
    var output_w: Writer = .fixed(&out_buf);

    try std.testing.expectError(
        error.CertificateHostMismatch,
        Client.init(&input_r, &output_w, .{
            .host = "",
            .trust = &empty_trust,
            .io = io,
            .read_buffer = &tls_read_buf,
            .write_buffer = &tls_write_buf,
            .entropy = &entropy,
            .realtime_now = .zero,
        }),
    );

    try std.testing.expectError(
        error.TlsCertificateNotVerified,
        Client.init(&input_r, &output_w, .{
            .host = "example.com",
            .trust = &empty_trust,
            .io = io,
            .read_buffer = &tls_read_buf,
            .write_buffer = &tls_write_buf,
            .entropy = &entropy,
            .realtime_now = .zero,
        }),
    );
}

test "Client.writeEnd encrypts final payload and close_notify alert" {
    const P = tls.ApplicationCipherT(crypto.aead.chacha_poly.ChaCha20Poly1305, crypto.hash.sha2.Sha256, 0);
    const AEAD = P.AEAD;
    const key: [AEAD.key_length]u8 = @splat(0x33);
    const iv: [AEAD.nonce_length]u8 = @splat(0x44);

    var input_r: Reader = .fixed(&.{});
    var out_storage: [Client.min_buffer_len * 2]u8 = undefined;
    var out_w: Writer = .fixed(&out_storage);
    var read_buf: [Client.min_buffer_len]u8 = undefined;
    var write_buf: [Client.min_buffer_len]u8 = undefined;

    var c: Client = .{
        .input = &input_r,
        .reader = .{
            .buffer = &read_buf,
            .vtable = &.{ .stream = Client.stream, .readVec = Client.readVec },
            .seek = 0,
            .end = 0,
        },
        .output = &out_w,
        .writer = .{
            .buffer = &write_buf,
            .vtable = &.{ .drain = Client.drain, .flush = Client.flush },
        },
        .tls_version = .tls_1_3,
        .read_seq = 0,
        .write_seq = 0,
        .received_close_notify = false,
        .allow_truncation_attacks = false,
        .application_cipher = .{ .CHACHA20_POLY1305_SHA256 = .{ .tls_1_3 = .{
            .client_secret = @splat(0),
            .server_secret = @splat(0),
            .client_key = key,
            .server_key = @splat(0),
            .client_iv = iv,
            .server_iv = @splat(0),
        } } },
    };

    try c.writeEnd("bye", true);
    const wire = out_w.buffered();

    // Record 0: "bye" + inner content type application_data (0x17).
    const r0_len = mem.readInt(u16, wire[3..5], .big);
    try std.testing.expectEqual(@as(u16, 4 + AEAD.tag_length), r0_len);
    var r0_plain: [4]u8 = undefined;
    try AEAD.decrypt(&r0_plain, wire[5..9], wire[9 .. 9 + AEAD.tag_length].*, wire[0..5], iv, key);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 'b', 'y', 'e', 0x17 }, &r0_plain);

    // Record 1: close_notify (0x01, 0x00) + inner content type alert (0x15) at seq 1.
    const r1 = wire[5 + r0_len ..];
    const r1_len = mem.readInt(u16, r1[3..5], .big);
    try std.testing.expectEqual(@as(u16, 3 + AEAD.tag_length), r1_len);
    const nonce1 = nonce: {
        const V = @Vector(AEAD.nonce_length, u8);
        const pad: [AEAD.nonce_length - 8]u8 = @splat(0);
        const operand: V = pad ++ mem.toBytes(big(@as(u64, 1)));
        break :nonce @as(V, iv) ^ operand;
    };
    var r1_plain: [3]u8 = undefined;
    try AEAD.decrypt(&r1_plain, r1[5..8], r1[8 .. 8 + AEAD.tag_length].*, r1[0..5], nonce1, key);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x01, 0x00, 0x15 }, &r1_plain);
    try std.testing.expectEqual(@as(usize, 5 + r0_len + 5 + r1_len), wire.len);
}

test "Client.flush preserves all buffered plaintext larger than one TLS record" {
    const P = tls.ApplicationCipherT(crypto.aead.chacha_poly.ChaCha20Poly1305, crypto.hash.sha2.Sha256, 0);
    const AEAD = P.AEAD;
    const key: [AEAD.key_length]u8 = @splat(0x77);
    const iv: [AEAD.nonce_length]u8 = @splat(0x88);

    const Sink = struct {
        storage: [Client.min_buffer_len * 3]u8 = undefined,
        written: usize = 0,
        out_buf: [Client.min_buffer_len]u8 = undefined,
        interface: Writer = undefined,

        fn init(self: *@This()) void {
            self.interface = .{
                .vtable = &.{ .drain = sinkDrain },
                .buffer = &self.out_buf,
            };
        }

        fn sinkDrain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
            const self: *@This() = @alignCast(@fieldParentPtr("interface", w));
            const buffered = w.buffered();
            @memcpy(self.storage[self.written..][0..buffered.len], buffered);
            self.written += buffered.len;
            var consumed: usize = 0;
            for (data[0 .. data.len - 1]) |chunk| {
                @memcpy(self.storage[self.written..][0..chunk.len], chunk);
                self.written += chunk.len;
                consumed += chunk.len;
            }
            const last = data[data.len - 1];
            for (0..splat) |_| {
                @memcpy(self.storage[self.written..][0..last.len], last);
                self.written += last.len;
                consumed += last.len;
            }
            w.end = 0;
            return consumed;
        }
    };

    var sink: Sink = .{};
    sink.init();

    var input_r: Reader = .fixed(&.{});
    var read_buf: [Client.min_buffer_len]u8 = undefined;
    var write_buf: [Client.min_buffer_len]u8 = undefined;

    var c: Client = .{
        .input = &input_r,
        .reader = .{
            .buffer = &read_buf,
            .vtable = &.{ .stream = Client.stream, .readVec = Client.readVec },
            .seek = 0,
            .end = 0,
        },
        .output = &sink.interface,
        .writer = .{
            .buffer = &write_buf,
            .vtable = &.{ .drain = Client.drain, .flush = Client.flush },
        },
        .tls_version = .tls_1_3,
        .read_seq = 0,
        .write_seq = 0,
        .received_close_notify = false,
        .allow_truncation_attacks = false,
        .application_cipher = .{ .CHACHA20_POLY1305_SHA256 = .{ .tls_1_3 = .{
            .client_secret = @splat(0),
            .server_secret = @splat(0),
            .client_key = key,
            .server_key = @splat(0),
            .client_iv = iv,
            .server_iv = @splat(0),
        } } },
    };

    // 16640 bytes fits in write_buf (16645) without draining, but exceeds
    // a single TLS record (16384) + remaining space in a min_buffer_len output!
    var payload: [16640]u8 = undefined;
    for (&payload, 0..) |*b, idx| b.* = @truncate(idx);
    try c.writer.writeAll(&payload);
    try c.writer.flush();
    try std.testing.expectEqual(@as(usize, 0), c.writer.end);

    // Decrypt all emitted TLS 1.3 records and verify every single byte arrived.
    var recovered: [16640]u8 = undefined;
    var rec_off: usize = 0;
    var wire_off: usize = 0;
    var seq: u64 = 0;
    const wire = sink.storage[0..sink.written];
    while (wire_off < wire.len) : (seq += 1) {
        const hdr = wire[wire_off..][0..5];
        const rlen = mem.readInt(u16, hdr[3..5], .big);
        const ct_len = rlen - AEAD.tag_length;
        const ct = wire[wire_off + 5 ..][0..ct_len];
        const tag = wire[wire_off + 5 + ct_len ..][0..AEAD.tag_length].*;
        const nonce = nonce: {
            const V = @Vector(AEAD.nonce_length, u8);
            const pad: [AEAD.nonce_length - 8]u8 = @splat(0);
            const operand: V = pad ++ mem.toBytes(big(seq));
            break :nonce @as(V, iv) ^ operand;
        };
        var plain_buf: [tls.max_ciphertext_inner_record_len + 1]u8 = undefined;
        try AEAD.decrypt(plain_buf[0..ct_len], ct, tag, hdr, nonce, key);
        try std.testing.expectEqual(@as(u8, 0x17), plain_buf[ct_len - 1]);
        const app_len = ct_len - 1;
        @memcpy(recovered[rec_off..][0..app_len], plain_buf[0..app_len]);
        rec_off += app_len;
        wire_off += 5 + rlen;
    }
    try std.testing.expectEqual(payload.len, rec_off);
    try std.testing.expectEqualSlices(u8, &payload, &recovered);
}

test "TLS 1.2 post-handshake handshake record is rejected" {
    const P = tls.ApplicationCipherT(crypto.aead.chacha_poly.ChaCha20Poly1305, crypto.hash.sha2.Sha256, 0);
    const AEAD = P.AEAD;
    const cipher: P.Tls_1_2 = mem.zeroes(P.Tls_1_2);
    const plaintext = [_]u8{ 0x00, 0x00, 0x00, 0x00 }; // HelloRequest
    const header = [_]u8{ 0x16, 0x03, 0x03 } ++ mem.toBytes(big(@as(u16, plaintext.len + AEAD.tag_length)));
    const ad = mem.toBytes(big(@as(u64, 0))) ++ header[0..3] ++ mem.toBytes(big(@as(u16, plaintext.len)));
    var ct: [plaintext.len]u8 = undefined;
    var tag: [AEAD.tag_length]u8 = undefined;
    AEAD.encrypt(&ct, &tag, &plaintext, ad, cipher.server_write_IV, cipher.server_write_key);

    try std.testing.expectEqual(error.TlsUnexpectedMessage, testReadError(
        &(header ++ ct ++ tag),
        .tls_1_2,
        .{ .CHACHA20_POLY1305_SHA256 = .{ .tls_1_2 = cipher } },
    ));
}
