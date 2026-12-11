#!/usr/bin/env python3
"""Open the pinned BWK5-HYB envelopes.

This is an independent reader for the BWK5-HYB envelope, written from
docs/bwk5.org alone: the sections "The BWK5 envelope", "Body encoding",
"BWK5-HYB body", "Key schedule" and "Layered garbling".  It shares no code
with (bewaking bwk5) and exists to disagree with it if the design leaves
something ambiguous.

Crypto comes from the platform, never from this file:

  ML-KEM-768         openssl pkeyutl -decap, with the 2400-byte FIPS 203
                     decapsulation key wrapped in a PKCS#8 PrivateKeyInfo
  AES-256-GCM        libcrypto through ctypes, EVP_aes_256_gcm
  AES-256-CBC        libcrypto through ctypes, EVP_aes_256_cbc
  X25519, HKDF, HMAC  Python, self-tested against RFC 7748 and RFC 5869
  SHA-256, HMAC       hashlib / hmac

Usage:  python3 resources/interop/bwk5_open.py [--quiet] [vectors.json]

Exit status is 0 only when every envelope opens to its recorded plaintext.

One place where the vectors and the design disagree: docs/bwk5.org writes the
innermost payload as g1(Base64(write(datum))), but the pinned envelopes carry
g1 over the characters of the plaintext itself, with no Base64 in between.
This file follows the bytes, and resources/interop/README.org records the
discrepancy.
"""

import base64
import ctypes
import ctypes.util
import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, os.pardir, "vectors")

# docs/bwk5.org, "Key schedule": ASCII labels, no trailing NUL.
SALT_LABEL = b"bewaking/BWK5/HYB/v1/salt"
KEYS_LABEL = b"bewaking/BWK5/HYB/v1/keys"
COMMIT_LABEL = b"bewaking/BWK5/HYB/v1/commit"

SUITE_SYM = 0x01
SUITE_HYB = 0x02

# BWK5-SYM, docs/wire.org "The BWK5-SYM body": the same derivation identifiers
# BWK3 recorded, with the salt and nonce in the body prefix.
KDF_PBKDF2 = 1
KDF_ARGON2ID = 2
PBKDF2_ITERATIONS = 10000
SYM_SALT_LEN = 16
ARGON2_PARAM_LEN = 12
# The cost a reader will pay before the tag can be checked, as the Guile
# library bounds it. A tampered Argon2id parameter is refused here rather than
# handed to OpenSSL.
MAX_MEMORY_KIB = 262144
MAX_ITERATIONS = 16

MLKEM_EK_LEN = 1184
MLKEM_DK_LEN = 2400
MLKEM_CT_LEN = 1088
X25519_LEN = 32
FINGERPRINT_LEN = 16
COMMITMENT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
INNER_MAGIC = b"BWK5i"
INNER_VERSION = 1
INNER_IV_LEN = 16

# OID 2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768
MLKEM768_OID = bytes.fromhex("0609608648016503040402")

# /usr/include/openssl/evp.h
EVP_CTRL_AEAD_SET_IVLEN = 0x9
EVP_CTRL_AEAD_SET_TAG = 0x11


class Refused(Exception):
    """The envelope cannot be opened.  The reason is for the operator."""


# --------------------------------------------------------------------------
# Base64url, canonical (docs/bwk5.org, "Canonical form")
# --------------------------------------------------------------------------

B64URL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def b64url_decode(text):
    """Strict unpadded Base64url: no padding, no alien symbol, no stray bits."""
    bad = sorted(set(text) - B64URL)
    if bad:
        raise Refused("base64url: alien character %r" % bad[0])
    if len(text) % 4 == 1:
        raise Refused("base64url: length %d is 1 mod 4" % len(text))
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    # One byte string, one spelling: this rejects non-zero trailing bits.
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != text:
        raise Refused("base64url: not the canonical spelling")
    return raw


# --------------------------------------------------------------------------
# Layered garbling (docs/bwk5.org, "Layered garbling")
#
# These take a str or a bytes-like equally: the vector set shows the payload
# garble running over characters of the text, so g1 is called with a str
# there and with the ASCII inner-seal text for g2 and g3.
# --------------------------------------------------------------------------

def _slices(n, parts):
    """Split n into parts, first ones floor, last one takes the remainder."""
    out, left = [], n
    for p in parts[:-1]:
        size = left // p
        out.append(size)
        left -= size
    out.append(left)
    return out


def g1(s):
    mid = len(s) // 2
    return s[mid:][::-1] + s[:mid][::-1]


u1 = g1  # g1 is an involution


def g2(s):
    n1, n2, n3 = _slices(len(s), [3, 2, 1])
    p1, p2, p3 = s[:n1], s[n1:n1 + n2], s[n1 + n2:]
    return p3[::-1] + p1[::-1] + p2[::-1]


def u2(t):
    n1, n2, n3 = _slices(len(t), [3, 2, 1])
    q1, q2, q3 = t[:n3], t[n3:n3 + n1], t[n3 + n1:]
    return q2[::-1] + q3[::-1] + q1[::-1]


def g3(s):
    n1, n2, n3, n4 = _slices(len(s), [4, 3, 2, 1])
    p1 = s[:n1]
    p2 = s[n1:n1 + n2]
    p3 = s[n1 + n2:n1 + n2 + n3]
    p4 = s[n1 + n2 + n3:]
    return p4[::-1] + p2[::-1] + p1[::-1] + p3[::-1]


def u3(t):
    n1, n2, n3, n4 = _slices(len(t), [4, 3, 2, 1])
    q1 = t[:n4]
    q2 = t[n4:n4 + n2]
    q3 = t[n4 + n2:n4 + n2 + n1]
    q4 = t[n4 + n2 + n1:]
    return q3[::-1] + q2[::-1] + q4[::-1] + q1[::-1]


# --------------------------------------------------------------------------
# HKDF (RFC 5869) and X25519 (RFC 7748)
# --------------------------------------------------------------------------

def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, length):
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


_P25519 = 2 ** 255 - 19


def x25519(secret, peer_public):
    if len(secret) != X25519_LEN or len(peer_public) != X25519_LEN:
        raise Refused("x25519: need two 32-byte strings")
    k = bytearray(secret)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    scalar = int.from_bytes(k, "little")
    x1 = int.from_bytes(peer_public, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for bit in range(254, -1, -1):
        kt = (scalar >> bit) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a = (x2 + z2) % _P25519
        aa = a * a % _P25519
        b = (x2 - z2) % _P25519
        bb = b * b % _P25519
        e = (aa - bb) % _P25519
        c = (x3 + z3) % _P25519
        d = (x3 - z3) % _P25519
        da = d * a % _P25519
        cb = c * b % _P25519
        x3 = (da + cb) ** 2 % _P25519
        z3 = x1 * (da - cb) ** 2 % _P25519
        x2 = aa * bb % _P25519
        z2 = e * (aa + 121665 * e) % _P25519
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, _P25519 - 2, _P25519) % _P25519).to_bytes(32, "little")


# --------------------------------------------------------------------------
# AES through libcrypto
# --------------------------------------------------------------------------

_libcrypto = None


def libcrypto():
    global _libcrypto
    if _libcrypto is None:
        try:
            lib = ctypes.CDLL(ctypes.util.find_library("crypto") or "libcrypto.so")
        except OSError as exc:
            raise Refused("libcrypto is unreachable: %s" % exc)
        vp, ci = ctypes.c_void_p, ctypes.c_int
        lib.EVP_CIPHER_CTX_new.restype = vp
        lib.EVP_CIPHER_CTX_new.argtypes = []
        lib.EVP_CIPHER_CTX_free.restype = None
        lib.EVP_CIPHER_CTX_free.argtypes = [vp]
        for name in ("aes_256_gcm", "aes_256_cbc"):
            f = getattr(lib, "EVP_" + name)
            f.restype = vp
            f.argtypes = []
        lib.EVP_DecryptInit_ex.restype = ci
        lib.EVP_DecryptInit_ex.argtypes = [vp, vp, vp, ctypes.c_char_p, ctypes.c_char_p]
        lib.EVP_DecryptUpdate.restype = ci
        lib.EVP_DecryptUpdate.argtypes = [vp, vp, ctypes.POINTER(ci), ctypes.c_char_p, ci]
        lib.EVP_DecryptFinal_ex.restype = ci
        lib.EVP_DecryptFinal_ex.argtypes = [vp, vp, ctypes.POINTER(ci)]
        lib.EVP_CIPHER_CTX_ctrl.restype = ci
        lib.EVP_CIPHER_CTX_ctrl.argtypes = [vp, ci, ci, vp]
        lib.EVP_CIPHER_CTX_set_padding.restype = ci
        lib.EVP_CIPHER_CTX_set_padding.argtypes = [vp, ci]
        _libcrypto = lib
    return _libcrypto


def aes_gcm_open(key, nonce, aad, ciphertext, tag):
    """AES-256-GCM decrypt; raises Refused when the tag does not verify."""
    lib = libcrypto()
    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise Refused("aes-gcm: no cipher context")
    out = ctypes.create_string_buffer(len(ciphertext) + 16)
    outl = ctypes.c_int(0)
    try:
        if lib.EVP_DecryptInit_ex(ctx, lib.EVP_aes_256_gcm(), None, None, None) != 1:
            raise Refused("aes-gcm: init failed")
        if lib.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, len(nonce), None) != 1:
            raise Refused("aes-gcm: nonce length refused")
        if lib.EVP_DecryptInit_ex(ctx, None, None, key, nonce) != 1:
            raise Refused("aes-gcm: key refused")
        if lib.EVP_DecryptUpdate(ctx, None, ctypes.byref(outl), aad, len(aad)) != 1:
            raise Refused("aes-gcm: associated data refused")
        if lib.EVP_DecryptUpdate(ctx, out, ctypes.byref(outl), ciphertext, len(ciphertext)) != 1:
            raise Refused("aes-gcm: decrypt failed")
        total = outl.value
        if lib.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, len(tag), tag) != 1:
            raise Refused("aes-gcm: tag length refused")
        if lib.EVP_DecryptFinal_ex(ctx, ctypes.byref(out, total), ctypes.byref(outl)) != 1:
            raise Refused("aes-gcm: tag does not verify")
        return out.raw[:total + outl.value]
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def aes_cbc_decrypt(key, iv, ciphertext):
    """AES-256-CBC decrypt without padding removal; PKCS#7 is checked by us."""
    if len(ciphertext) % 16:
        raise Refused("aes-cbc: ciphertext is not a whole number of blocks")
    lib = libcrypto()
    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise Refused("aes-cbc: no cipher context")
    out = ctypes.create_string_buffer(len(ciphertext) + 16)
    outl = ctypes.c_int(0)
    try:
        if lib.EVP_DecryptInit_ex(ctx, lib.EVP_aes_256_cbc(), None, key, iv) != 1:
            raise Refused("aes-cbc: init failed")
        if lib.EVP_CIPHER_CTX_set_padding(ctx, 0) != 1:
            raise Refused("aes-cbc: could not disable padding")
        if lib.EVP_DecryptUpdate(ctx, out, ctypes.byref(outl), ciphertext, len(ciphertext)) != 1:
            raise Refused("aes-cbc: decrypt failed")
        total = outl.value
        if lib.EVP_DecryptFinal_ex(ctx, ctypes.byref(out, total), ctypes.byref(outl)) != 1:
            raise Refused("aes-cbc: decrypt failed")
        return out.raw[:total + outl.value]
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def pkcs7_unpad(data, block=16):
    if not data or len(data) % block:
        raise Refused("pkcs7: bad length")
    pad = data[-1]
    if pad < 1 or pad > block or data[-pad:] != bytes([pad]) * pad:
        raise Refused("pkcs7: bad padding")
    return data[:-pad]


# --------------------------------------------------------------------------
# ML-KEM-768 through the openssl CLI
# --------------------------------------------------------------------------

def _der(tag, payload):
    n = len(payload)
    if n < 0x80:
        return bytes([tag, n]) + payload
    length = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length)]) + length + payload


def pkcs8_from_raw_dk(dk):
    """Wrap a bare 2400-byte FIPS 203 dk in a PrivateKeyInfo.

    OpenSSL 3.5 also accepts SEQUENCE { seed, dk } and a 64-byte seed alone,
    but this vector set records only the expanded key, so the privateKey
    OCTET STRING holds the dk unwrapped.  openssl pkey -text accepts it and
    decapsulates to the same secret as the seed form.
    """
    if len(dk) != MLKEM_DK_LEN:
        raise Refused("ml-kem: decapsulation key is %d bytes, not %d" % (len(dk), MLKEM_DK_LEN))
    algorithm = _der(0x30, MLKEM768_OID)
    return _der(0x30, b"\x02\x01\x00" + algorithm + _der(0x04, dk))


def mlkem768_decap(dk, ciphertext):
    if len(ciphertext) != MLKEM_CT_LEN:
        raise Refused("ml-kem: ciphertext is %d bytes, not %d" % (len(ciphertext), MLKEM_CT_LEN))
    path = None
    try:
        handle, path = tempfile.mkstemp(prefix="bwk5-dk-", suffix=".der")
        with os.fdopen(handle, "wb") as fh:
            fh.write(pkcs8_from_raw_dk(dk))
        proc = subprocess.run(
            ["openssl", "pkeyutl", "-decap", "-keyform", "DER", "-inkey", path],
            input=ciphertext, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except FileNotFoundError:
        raise Refused("ml-kem: the openssl command is not on PATH")
    finally:
        if path is not None:
            try:
                os.unlink(path)
            except OSError:
                pass
    if proc.returncode != 0:
        raise Refused("ml-kem: openssl pkeyutl -decap failed: %s"
                      % proc.stderr.decode("utf-8", "replace").strip())
    if len(proc.stdout) != 32:
        raise Refused("ml-kem: shared secret is %d bytes, not 32" % len(proc.stdout))
    return proc.stdout


# --------------------------------------------------------------------------
# The envelope (docs/bwk5.org, "The BWK5 envelope" and "BWK5-HYB body")
# --------------------------------------------------------------------------

def split_envelope(envelope):
    fields = envelope.split(".")
    if len(fields) != 5:
        raise Refused("envelope: %d dot-separated fields, not 5" % len(fields))
    version, key_id, created_at, expires_at, body = fields
    if version != "BWK5":
        raise Refused("envelope: version %r, not BWK5" % version)
    if not key_id or len(key_id.encode("utf-8")) > 128:
        raise Refused("envelope: bad key id length")
    if any(c.isspace() for c in key_id):
        raise Refused("envelope: whitespace in the key id")
    if not created_at.isdigit() or not (expires_at.isdigit() or expires_at == "-"):
        raise Refused("envelope: bad stamps")
    return version, key_id, created_at, expires_at, body


def parse_hyb_body(raw, header):
    """Split the raw body; the transcript is the header plus the prefix."""
    if len(raw) < 2:
        raise Refused("body: %d bytes cannot hold a suite and flags" % len(raw))
    suite, flags = raw[0], raw[1]
    if suite != SUITE_HYB:
        raise Refused("body: suite 0x%02x, not 0x02 (BWK5-HYB)" % suite)
    if flags != 0:
        raise Refused("body: flags 0x%02x, must be zero" % flags)
    head = 2 + FINGERPRINT_LEN + MLKEM_CT_LEN + X25519_LEN + COMMITMENT_LEN + NONCE_LEN
    if len(raw) < head + TAG_LEN:
        raise Refused("body: %d bytes, a HYB body needs at least %d" % (len(raw), head + TAG_LEN))
    at = 2
    fingerprint = raw[at:at + FINGERPRINT_LEN]
    at += FINGERPRINT_LEN
    mlkem_ct = raw[at:at + MLKEM_CT_LEN]
    at += MLKEM_CT_LEN
    ephemeral = raw[at:at + X25519_LEN]
    at += X25519_LEN
    prefix_end = at
    commitment = raw[at:at + COMMITMENT_LEN]
    at += COMMITMENT_LEN
    nonce = raw[at:at + NONCE_LEN]
    at += NONCE_LEN
    return {
        "suite": suite,
        "flags": flags,
        "fingerprint": fingerprint,
        "mlkem_ct": mlkem_ct,
        "ephemeral": ephemeral,
        "commitment": commitment,
        "nonce": nonce,
        "ciphertext": raw[at:-TAG_LEN],
        "tag": raw[-TAG_LEN:],
        "transcript": header + raw[:prefix_end],
    }


def open_envelope(envelope, public_key_hex, secret_key_hex):
    """Return the plaintext, or raise Refused."""
    version, key_id, created_at, expires_at, body = split_envelope(envelope)
    header = ".".join([version, key_id, created_at, expires_at]).encode("ascii")
    raw = b64url_decode(u3(body))
    fields = parse_hyb_body(raw, header)

    public_key = bytes.fromhex(public_key_hex)
    secret_key = bytes.fromhex(secret_key_hex)
    if len(public_key) != MLKEM_EK_LEN + X25519_LEN:
        raise Refused("key: public key is %d bytes, not %d" % (len(public_key), MLKEM_EK_LEN + X25519_LEN))
    if len(secret_key) != MLKEM_DK_LEN + X25519_LEN:
        raise Refused("key: secret key is %d bytes, not %d" % (len(secret_key), MLKEM_DK_LEN + X25519_LEN))

    if fields["fingerprint"] != hashlib.sha256(public_key).digest()[:FINGERPRINT_LEN]:
        raise Refused("fingerprint does not match the recorded public key")

    mlkem_dk = secret_key[:MLKEM_DK_LEN]
    x25519_sk = secret_key[MLKEM_DK_LEN:]
    ss_mlkem = mlkem768_decap(mlkem_dk, fields["mlkem_ct"])
    ss_x25519 = x25519(x25519_sk, fields["ephemeral"])
    if ss_x25519 == bytes(X25519_LEN):
        raise Refused("x25519: all-zero shared secret")
    shared_secret = ss_mlkem + ss_x25519

    transcript = fields["transcript"]
    salt = hashlib.sha256(SALT_LABEL + fields["mlkem_ct"] + fields["ephemeral"]).digest()
    prk = hkdf_extract(salt, shared_secret)
    okm = hkdf_expand(prk, KEYS_LABEL + transcript, 80)
    k_inner, iv_inner, k_outer = okm[:32], okm[32:48], okm[48:80]
    k_commit = hkdf_expand(prk, COMMIT_LABEL + transcript, 32)
    commitment = hmac.new(k_commit, transcript, hashlib.sha256).digest()[:COMMITMENT_LEN]
    if not hmac.compare_digest(commitment, fields["commitment"]):
        raise Refused("commitment does not match the transcript")

    associated = transcript + commitment + fields["nonce"]
    inner_text = aes_gcm_open(k_outer, fields["nonce"], associated,
                              fields["ciphertext"], fields["tag"])

    try:
        inner = base64.b64decode(u2(inner_text.decode("ascii")), validate=True)
    except Exception:
        raise Refused("inner seal: not standard Base64 after un-garbling")
    if inner[:len(INNER_MAGIC)] != INNER_MAGIC:
        raise Refused("inner seal: no BWK5i magic")
    if inner[len(INNER_MAGIC)] != INNER_VERSION:
        raise Refused("inner seal: version %d, not 1" % inner[len(INNER_MAGIC)])
    iv = inner[len(INNER_MAGIC) + 1:len(INNER_MAGIC) + 1 + INNER_IV_LEN]
    if iv != iv_inner:
        # "The IV is derived from the KEM secret and also stored."
        raise Refused("inner seal: stored IV is not the derived iv_inner")
    payload = pkcs7_unpad(aes_cbc_decrypt(k_inner, iv, inner[len(INNER_MAGIC) + 1 + INNER_IV_LEN:]))
    # docs/bwk5.org writes the payload as g1(Base64(write(datum))), but these
    # vectors carry g1 over the characters of the plaintext itself: the bytes
    # after unpad are the text with its halves reversed, never Base64.  The
    # garble is per character, which the non-ASCII vector is the only one to
    # show.  This file follows the bytes.
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("payload: not UTF-8 after un-garbling")
    return u1(text), key_id, created_at, expires_at, fields


# --------------------------------------------------------------------------
# BWK5-SYM, suite 0x01: docs/wire.org "The BWK5-SYM body"
# --------------------------------------------------------------------------

def pbkdf2_sha256(password, salt, length, iterations=PBKDF2_ITERATIONS):
    return hashlib.pbkdf2_hmac("sha256", password, salt, iterations, length)


def argon2id_derive(password, salt, length, memory_kib, iterations, parallelism):
    """Argon2id through OpenSSL 3.2's KDF, the platform primitive.

    The Guile library uses libgcrypt; both implement RFC 9106, and the suite
    pins that with the RFC's vector. ``-binary`` keeps the result raw bytes.
    """
    argv = [
        "openssl", "kdf", "-binary", "-keylen", str(length),
        "-kdfopt", "hexpass:" + password.hex(),
        "-kdfopt", "hexsalt:" + salt.hex(),
        "-kdfopt", "iter:" + str(iterations),
        "-kdfopt", "lanes:" + str(parallelism),
        "-kdfopt", "memcost:" + str(memory_kib),
        "ARGON2ID",
    ]
    try:
        done = subprocess.run(argv, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, check=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        detail = getattr(exc, "stderr", b"") or b""
        raise Refused("argon2id: openssl refused the parameters (%s)"
                      % detail.decode("utf-8", "replace").strip())
    if len(done.stdout) != length:
        raise Refused("argon2id: %d bytes, not %d" % (len(done.stdout), length))
    return done.stdout


def parse_sym_body(raw):
    """Split the suite 0x01 raw body and its derivation prefix.

    The prefix end is where the ciphertext starts, so ``raw[:prefix_end]`` is
    the body bytes the associated data covers.
    """
    if len(raw) < 2:
        raise Refused("body: %d bytes cannot hold a suite and a KDF id" % len(raw))
    suite, kdf_id = raw[0], raw[1]
    if suite != SUITE_SYM:
        raise Refused("body: suite 0x%02x, not 0x01 (BWK5-SYM)" % suite)

    at = 2
    parameters = None
    if kdf_id == KDF_ARGON2ID:
        if len(raw) < at + ARGON2_PARAM_LEN:
            raise Refused("body: truncated Argon2id parameters")
        memory = int.from_bytes(raw[at:at + 4], "big")
        iterations = int.from_bytes(raw[at + 4:at + 8], "big")
        lanes = int.from_bytes(raw[at + 8:at + 12], "big")
        at += ARGON2_PARAM_LEN
        parameters = (memory, iterations, lanes)
        # A parameter is outside the tag until the derivation is paid for, so
        # the cost is bounded first, exactly as the Guile reader does.
        if memory > MAX_MEMORY_KIB or iterations > MAX_ITERATIONS or lanes < 1:
            raise Refused("body: Argon2id cost %d KiB x %d x %d is above the ceiling"
                          % (memory, iterations, lanes))
    elif kdf_id != KDF_PBKDF2:
        raise Refused("body: KDF id %d is neither PBKDF2 nor Argon2id" % kdf_id)

    if len(raw) < at + SYM_SALT_LEN + NONCE_LEN + TAG_LEN:
        raise Refused("body: truncated before the salt, nonce or tag")
    salt = raw[at:at + SYM_SALT_LEN]
    at += SYM_SALT_LEN
    nonce = raw[at:at + NONCE_LEN]
    at += NONCE_LEN
    return {
        "suite": suite,
        "kdf_id": kdf_id,
        "parameters": parameters,
        "salt": salt,
        "nonce": nonce,
        "prefix_end": at,
        "ciphertext": raw[at:-TAG_LEN],
        "tag": raw[-TAG_LEN:],
    }


def sym_outer_key(fields, signing_key):
    if fields["kdf_id"] == KDF_PBKDF2:
        return pbkdf2_sha256(signing_key.encode("utf-8"), fields["salt"], 32)
    memory, iterations, lanes = fields["parameters"]
    return argon2id_derive(signing_key.encode("utf-8"), fields["salt"], 32,
                           memory, iterations, lanes)


def inner_key_iv(inner, encryption_key):
    """Return the CBC key and IV the inner OpenSSL-compatible seal records."""
    if inner[:8] == b"Salted__":
        salt = inner[8:16]
        body = inner[16:]
        material = pbkdf2_sha256(encryption_key.encode("utf-8"), salt, 48)
    elif inner[:8] == b"Argon2id":
        salt = inner[8:24]
        if len(inner) < 36:
            raise Refused("inner seal: truncated Argon2id parameters")
        memory = int.from_bytes(inner[24:28], "big")
        iterations = int.from_bytes(inner[28:32], "big")
        lanes = int.from_bytes(inner[32:36], "big")
        body = inner[36:]
        material = argon2id_derive(encryption_key.encode("utf-8"), salt, 48,
                                   memory, iterations, lanes)
    else:
        raise Refused("inner seal: no Salted__ or Argon2id header")
    return material[:32], material[32:], body


def open_sym_envelope(envelope, encryption_key, signing_key):
    """Return the plaintext of a BWK5-SYM envelope, or raise Refused."""
    version, key_id, created_at, expires_at, body = split_envelope(envelope)
    header = ".".join([version, key_id, created_at, expires_at]).encode("ascii")
    raw = b64url_decode(u3(body))
    fields = parse_sym_body(raw)

    # The tag covers the header and every body byte before the ciphertext, so
    # the suite, the KDF id, its parameters, the salt and the nonce cannot be
    # edited without the tag failing.
    associated = header + raw[:fields["prefix_end"]]
    k_outer = sym_outer_key(fields, signing_key)
    inner_text = aes_gcm_open(k_outer, fields["nonce"], associated,
                              fields["ciphertext"], fields["tag"]).decode("ascii")

    try:
        inner = base64.b64decode(u2(inner_text), validate=True)
    except Exception:
        raise Refused("inner seal: not standard Base64 after un-garbling")
    k_inner, iv, ciphertext = inner_key_iv(inner, encryption_key)
    payload = pkcs7_unpad(aes_cbc_decrypt(k_inner, iv, ciphertext))
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("payload: not UTF-8 after un-garbling")
    return u1(text), key_id, created_at, expires_at, fields


def negative_sym_checks(data):
    """Every one of these must be refused, or the SYM checks prove nothing."""
    encryption_key, signing_key = data["encryptionKey"], data["signingKey"]
    envelope = data["envelopes"][0]["envelope"]
    parts = envelope.split(".")
    checks = []

    def refused(label, candidate):
        try:
            open_sym_envelope(candidate, encryption_key, signing_key)
        except Refused:
            checks.append(label)
            return
        raise Refused("negative check %s was accepted" % label)

    open_sym_envelope(envelope, encryption_key, signing_key)  # the control

    refused("changed-created-at", ".".join([parts[0], parts[1],
                                            str(int(parts[2]) + 1),
                                            parts[3], parts[4]]))
    refused("changed-key-id", ".".join([parts[0], "other", parts[2], parts[3],
                                        parts[4]]))
    refused("padded-body", ".".join(parts[:4] + [parts[4] + "="]))

    raw = bytearray(b64url_decode(u3(parts[4])))
    raw[0] = SUITE_HYB
    refused("suite-changed-to-0x02", ".".join(parts[:4] + [g3(b64url_encode(raw))]))
    raw[0] = SUITE_SYM
    raw[1] = 3  # an unknown KDF id
    refused("unknown-kdf-id", ".".join(parts[:4] + [g3(b64url_encode(raw))]))
    raw[1] = KDF_PBKDF2
    raw[-1] ^= 0x01  # the GCM tag
    refused("flipped-tag-byte", ".".join(parts[:4] + [g3(b64url_encode(raw))]))
    raw[-1] ^= 0x01

    argon2id = next((e for e in data["envelopes"] if e["kdf"] == "argon2id"), None)
    if argon2id:
        apart = argon2id["envelope"].split(".")
        araw = bytearray(b64url_decode(u3(apart[4])))
        # Bytes 2 to 5 are the memory cost; its top bit pushes the recorded
        # cost past the ceiling and must be refused before OpenSSL is asked to
        # allocate it.
        araw[2] ^= 0x01
        refused("argon2id-memory-above-ceiling",
                ".".join(apart[:4] + [g3(b64url_encode(araw))]))
        araw[2] ^= 0x01
        # Bytes 6 to 9 are the pass count, bounded the same way.
        araw[6] ^= 0x01
        refused("argon2id-iterations-above-ceiling",
                ".".join(apart[:4] + [g3(b64url_encode(araw))]))
    return checks


# --------------------------------------------------------------------------
# Negative checks: a refusal is worth as much as an opening
# --------------------------------------------------------------------------

def b64url_encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def negative_checks(data):
    """Every one of these must be refused, or the checks above prove nothing."""
    key = data["key"]
    public_key, secret_key = key["publicKeyHex"], key["secretKeyHex"]
    envelope = data["envelopes"][0]["envelope"]
    parts = envelope.split(".")
    checks = []

    def refused(label, candidate):
        try:
            open_envelope(candidate, public_key, secret_key)
        except Refused:
            checks.append(label)
            return
        raise Refused("negative check %s was accepted" % label)

    open_envelope(envelope, public_key, secret_key)  # the control

    refused("changed-created-at", ".".join([parts[0], parts[1], str(int(parts[2]) + 1),
                                            parts[3], parts[4]]))
    refused("changed-key-id", ".".join([parts[0], "pq-other", parts[2], parts[3], parts[4]]))
    refused("padded-body", ".".join(parts[:4] + [parts[4] + "="]))

    raw = bytearray(b64url_decode(u3(parts[4])))
    raw[0] = 0x01  # nothing may downgrade to BWK5-SYM
    refused("suite-downgraded-to-0x01", ".".join(parts[:4] + [g3(b64url_encode(raw))]))
    raw[0] = 0x02
    raw[-1] ^= 0x01  # the GCM tag
    refused("flipped-tag-byte", ".".join(parts[:4] + [g3(b64url_encode(raw))]))
    raw[-1] ^= 0x01
    raw[2] ^= 0x01  # a fingerprint byte
    refused("flipped-fingerprint-byte", ".".join(parts[:4] + [g3(b64url_encode(raw))]))

    for bad in ("AB", "A", "AA=", "AA+", "AA/"):
        try:
            b64url_decode(bad)
        except Refused:
            continue
        raise Refused("base64url: %r was accepted" % bad)
    checks.append("base64url-refuses-AB-A-padded-plus-slash")
    if b64url_decode("AA") != b"\x00":
        raise Refused("base64url: 'AA' did not decode to one zero byte")
    return checks


# --------------------------------------------------------------------------
# Self-test: the platform crypto this file leans on, against pinned vectors
# --------------------------------------------------------------------------

def self_check(path):
    with open(path, "r", encoding="utf-8") as fh:
        v = json.load(fh)
    checks = []

    def check(name, got, want):
        if got != want:
            raise Refused("self-check %s: got %s, want %s"
                          % (name, got.hex() if isinstance(got, bytes) else got,
                             want.hex() if isinstance(want, bytes) else want))
        checks.append(name)

    # RFC 7748, section 6.1
    x = v["x25519"]
    check("x25519",
          x25519(bytes.fromhex(x["aliceSecret"]), bytes.fromhex(x["bobPublic"])),
          bytes.fromhex(x["shared"]))

    # RFC 5869, test cases 1 and 3
    for name, case in v["hkdf"].items():
        if not isinstance(case, dict):
            continue
        prk = hkdf_extract(bytes.fromhex(case["salt"]), bytes.fromhex(case["ikm"]))
        check("hkdf-%s-prk" % name, prk, bytes.fromhex(case["prk"]))
        check("hkdf-%s-okm" % name,
              hkdf_expand(prk, bytes.fromhex(case["info"]), case["length"]),
              bytes.fromhex(case["okm"]))

    # NIST ACVP ML-KEM-768, decapsulation tcId 59
    dec = v["mlKem"]["decapsulation"]
    check("ml-kem-768-decap",
          mlkem768_decap(bytes.fromhex(dec["dk"]), bytes.fromhex(dec["c"])),
          bytes.fromhex(dec["k"]))

    # AES-256-GCM, McGrew-Viega test cases 13 and 14
    zero_key, zero_iv = bytes(32), bytes(12)
    check("aes-256-gcm-empty", aes_gcm_open(zero_key, zero_iv, b"", b"",
                                            bytes.fromhex("530f8afbc74536b9a963b4f1c4cb738b")),
          b"")
    check("aes-256-gcm-block", aes_gcm_open(zero_key, zero_iv, b"",
                                            bytes.fromhex("cea7403d4d606b6e074ec5d3baf39d18"),
                                            bytes.fromhex("d0d1c8a799996bf0265b98b5d48ab919")),
          bytes(16))
    # The associated data travels in a tag this file cannot fake: a wrong
    # tag must be refused, and the envelopes below carry a tag from libgcrypt.
    try:
        aes_gcm_open(zero_key, zero_iv, b"aad", bytes(16), bytes(16))
    except Refused:
        checks.append("aes-256-gcm-refuses-a-bad-tag")
    else:
        raise Refused("self-check: aes-256-gcm accepted a bad tag")

    # AES-256-CBC, NIST SP 800-38A F.2.5, the first two blocks, no padding.
    cbc_key = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    cbc_iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    cbc_ct = bytes.fromhex("f58c4c04d6e5f1ba779eabfb5f7bfbd6"
                           "9cfc4e967edb808d679f777bc6702c7d")
    cbc_pt = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"
                           "ae2d8a571e03ac9c9eb76fac45af8e51")
    check("aes-256-cbc", aes_cbc_decrypt(cbc_key, cbc_iv, cbc_ct), cbc_pt)
    for n in range(0, 257):
        s = bytes(range(32))[:n] * 4
        s = s[:n]
        if u2(g2(s)) != s or u3(g3(s)) != s or u1(g1(s)) != s:
            raise Refused("self-check: garble inverse is wrong at length %d" % n)
    checks.append("g1-g2-g3-inverses-0..256")
    return checks


# --------------------------------------------------------------------------

USAGE = "usage: bwk5_open.py [--quiet] [vectors.json]"


def open_hyb_vectors(data, quiet):
    key = data["key"]
    if bytes.fromhex(key["fingerprintHex"]) != \
            hashlib.sha256(bytes.fromhex(key["publicKeyHex"])).digest()[:FINGERPRINT_LEN]:
        print("FAIL  the recorded fingerprint is not SHA-256(public key)[0 .. 16)")
        return 1
    try:
        refused = negative_checks(data)
    except Refused as exc:
        print("FAIL  negative check: %s" % exc)
        return 1
    if not quiet:
        print("refusals ok: %s" % ", ".join(refused))
    failures = 0
    for envelope in data["envelopes"]:
        name = envelope["name"]
        try:
            plaintext, key_id, created_at, expires_at, fields = open_envelope(
                envelope["envelope"], key["publicKeyHex"], key["secretKeyHex"])
        except Refused as exc:
            print("FAIL  %-12s %s" % (name, exc))
            failures += 1
            continue
        except Exception as exc:  # a crash is a failure, not a pass
            print("FAIL  %-12s %s: %s" % (name, type(exc).__name__, exc))
            failures += 1
            continue
        want_expiry = "-" if envelope.get("expiresAt") is None else str(envelope["expiresAt"])
        stamp_ok = (str(created_at) == str(envelope["createdAt"])
                    and expires_at == want_expiry)
        commitment_ok = hmac.compare_digest(fields["commitment"],
                                            bytes.fromhex(envelope["commitmentHex"]))
        if plaintext != envelope["plaintext"]:
            print("FAIL  %-12s plaintext %r, recorded %r" % (name, plaintext, envelope["plaintext"]))
            failures += 1
            continue
        if not stamp_ok:
            print("FAIL  %-12s stamps %s/%s, recorded %s/%s"
                  % (name, created_at, expires_at, envelope["createdAt"], want_expiry))
            failures += 1
            continue
        if not commitment_ok:
            print("FAIL  %-12s commitment %s, recorded %s"
                  % (name, fields["commitment"].hex(), envelope["commitmentHex"]))
            failures += 1
            continue
        print("ok    %-12s %2d chars  key=%s  commitment=%s  plaintext=%r"
              % (name, len(plaintext), key_id, fields["commitment"].hex(),
                 plaintext[:48]))

    if failures:
        print("%d of %d BWK5-HYB envelopes did not open"
              % (failures, len(data["envelopes"])))
        return 1
    print("all %d BWK5-HYB envelopes opened and matched the recorded plaintext"
          % len(data["envelopes"]))
    return 0


def open_sym_vectors(data, quiet):
    try:
        refused = negative_sym_checks(data)
    except Refused as exc:
        print("FAIL  negative check: %s" % exc)
        return 1
    if not quiet:
        print("SYM refusals ok: %s" % ", ".join(refused))
    failures = 0
    for envelope in data["envelopes"]:
        name = envelope["name"]
        try:
            plaintext, key_id, created_at, expires_at, fields = open_sym_envelope(
                envelope["envelope"], data["encryptionKey"], data["signingKey"])
        except Refused as exc:
            print("FAIL  %-12s %s" % (name, exc))
            failures += 1
            continue
        except Exception as exc:  # a crash is a failure, not a pass
            print("FAIL  %-12s %s: %s" % (name, type(exc).__name__, exc))
            failures += 1
            continue
        want_expiry = "-" if envelope.get("expiresAt") is None else str(envelope["expiresAt"])
        if plaintext != envelope["plaintext"]:
            print("FAIL  %-12s plaintext %r, recorded %r"
                  % (name, plaintext, envelope["plaintext"]))
            failures += 1
            continue
        if str(created_at) != str(envelope["createdAt"]) or expires_at != want_expiry:
            print("FAIL  %-12s stamps %s/%s, recorded %s/%s"
                  % (name, created_at, expires_at, envelope["createdAt"], want_expiry))
            failures += 1
            continue
        print("ok    %-12s %2d chars  kdf=0x%02x  key=%s  plaintext=%r"
              % (name, len(plaintext), fields["kdf_id"], key_id, plaintext[:48]))

    if failures:
        print("%d of %d BWK5-SYM envelopes did not open"
              % (failures, len(data["envelopes"])))
        return 1
    print("all %d BWK5-SYM envelopes opened and matched the recorded plaintext"
          % len(data["envelopes"]))
    return 0


def open_token_vectors(data, quiet):
    """Open the token file: both token paths and one sealed file.

    A token's plaintext is =Base64(write(datum))=.  Opening it here checks the
    datum serialization the Guile library wrote, byte for byte, without this
    file ever reading the library: the recorded payloadText is compared with
    the Base64-decoded plaintext.
    """
    failures = 0
    encryption_key, signing_key = data["encryptionKey"], data["signingKey"]
    for token in data["symmetric"]:
        name = token["name"]
        try:
            plaintext, key_id, created_at, expires_at, fields = open_sym_envelope(
                token["token"], encryption_key, signing_key)
        except Refused as exc:
            print("FAIL  %-14s %s" % (name, exc))
            failures += 1
            continue
        try:
            payload = base64.b64decode(plaintext, validate=True).decode("utf-8")
        except Exception:
            print("FAIL  %-14s the plaintext is not Base64(datum)" % name)
            failures += 1
            continue
        if plaintext != token["plaintextBase64"]:
            print("FAIL  %-14s plaintext %r, recorded %r"
                  % (name, plaintext[:40], token["plaintextBase64"][:40]))
            failures += 1
            continue
        if payload != token["payloadText"]:
            print("FAIL  %-14s datum %r, recorded %r"
                  % (name, payload[:60], token["payloadText"][:60]))
            failures += 1
            continue
        if ".".join(["BWK5", key_id, str(created_at), expires_at]) != token["header"]:
            print("FAIL  %-14s header %s, recorded %s"
                  % (name, ".".join([key_id, str(created_at), expires_at]),
                     token["header"]))
            failures += 1
            continue
        print("ok    %-14s %3d chars  kdf=0x%02x  key=%s  datum=%r"
              % (name, len(token["token"]), fields["kdf_id"], key_id,
                 payload[:48]))

    hybrid = data["hybrid"]
    key = hybrid["key"]
    for token in hybrid["tokens"]:
        name = token["name"]
        try:
            plaintext, key_id, created_at, expires_at, fields = open_envelope(
                token["token"], key["publicKeyHex"], key["secretKeyHex"])
        except Refused as exc:
            print("FAIL  %-14s %s" % (name, exc))
            failures += 1
            continue
        try:
            payload = base64.b64decode(plaintext, validate=True).decode("utf-8")
        except Exception:
            print("FAIL  %-14s the plaintext is not Base64(datum)" % name)
            failures += 1
            continue
        if payload != token["payloadText"]:
            print("FAIL  %-14s datum %r, recorded %r"
                  % (name, payload[:60], token["payloadText"][:60]))
            failures += 1
            continue
        if key_id != key["keyId"]:
            print("FAIL  %-14s key id %s, recorded %s"
                  % (name, key_id, key["keyId"]))
            failures += 1
            continue
        print("ok    %-14s %3d chars  key=%s  datum=%r"
              % (name, len(token["token"]), key_id, payload[:48]))

    for sealed_file in data["sealedFiles"]:
        name = sealed_file["name"]
        lines = sealed_file["text"].rstrip().split("\n")
        if len(lines) != 2 or lines[0] != "bewaking-sealed 1":
            print("FAIL  %-14s the file is not a header and one body" % name)
            failures += 1
            continue
        try:
            plaintext, key_id, created_at, expires_at, fields = open_sym_envelope(
                lines[1], encryption_key, signing_key)
        except Refused as exc:
            print("FAIL  %-14s %s" % (name, exc))
            failures += 1
            continue
        if lines[1] != sealed_file["envelope"]:
            print("FAIL  %-14s the body line is not the recorded envelope" % name)
            failures += 1
            continue
        if plaintext != data["symmetric"][0]["plaintextBase64"]:
            print("FAIL  %-14s opens to a different plaintext" % name)
            failures += 1
            continue
        print("ok    %-14s header and one body line  key=%s" % (name, key_id))

    if failures:
        print("%d token or sealed-file vectors did not open" % failures)
        return 1
    count = len(data["symmetric"]) + len(hybrid["tokens"]) + len(data["sealedFiles"])
    print("all %d token and sealed-file vectors opened and matched the record"
          % count)
    return 0


def open_vectors(path, quiet):
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if data.get("suite") == "BWK5-SYM":
        return open_sym_vectors(data, quiet)
    if "symmetric" in data:
        return open_token_vectors(data, quiet)
    return open_hyb_vectors(data, quiet)


def main(argv):
    args, quiet = [], False
    for arg in argv[1:]:
        if arg == "--quiet":
            quiet = True
        elif arg in ("-h", "--help"):
            print(USAGE)
            print(__doc__)
            return 0
        elif arg.startswith("-"):
            print(USAGE)
            return 2
        else:
            args.append(arg)
    files = args if args else [
        os.path.join(VECTORS, "bwk5-hyb-vectors.json"),
        os.path.join(VECTORS, "bwk5-sym-vectors.json"),
        os.path.join(VECTORS, "bwk5-tokens.json"),
    ]

    try:
        checks = self_check(os.path.join(VECTORS, "bwk5-primitives.json"))
    except (OSError, KeyError, Refused) as exc:
        print("FAIL  self-check: %s" % exc)
        return 2
    if not quiet:
        print("self-check ok: %s" % ", ".join(checks))

    failures = 0
    for path in files:
        if len(files) > 1:
            print("== %s ==" % os.path.basename(path))
        try:
            failures += open_vectors(path, quiet)
        except (OSError, KeyError, json.JSONDecodeError) as exc:
            print("FAIL  %s: %s" % (path, exc))
            failures += 1
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except OSError as exc:
        print("FAIL  %s" % exc)
        sys.exit(2)
