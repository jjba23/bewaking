//! An independent BWK5 reader, written from the specification.
//!
//! This is the third implementation of BWK5 and the second one written from
//! the document alone. The Guile library in `src/` is the canonical
//! implementation: it is what produces the vectors and what the CLI runs.
//! This program reads those vectors with none of that code, so the document is
//! tested without the Scheme. It shares no code with `src/bewaking/` and no
//! code with the Python reader in the directory above. It was written by the
//! same project, so it is an independent reading of the document, not an
//! independent party.
//!
//! Sources, all normative:
//!
//! - `docs/wire.org`, "The BWK5 envelope", "The BWK5-HYB body",
//!   "The BWK5-HYB key schedule", "The BWK5 associated data",
//!   "The BWK5-SYM body" and "Layered garbling";
//! - `docs/wire.org`, "The BWK5 token payload" and "The sealed file";
//! - `resources/vectors/*.json`, the pinned bytes themselves.
//!
//! Crypto comes from widely used crates, never from this file: `ml-kem` for
//! ML-KEM-768, `x25519-dalek` for X25519, `aes-gcm` for AES-256-GCM,
//! `aes` + `cbc` for AES-256-CBC, `argon2` for Argon2id, and `sha2` + `hmac`
//! for SHA-256, HMAC and the two KDFs built on them.
//!
//! Usage: `cargo run --release -- [VECTORS_DIR]`
//!
//! Exit status is 0 only when every envelope opens to its recorded plaintext.

use std::fmt;
use std::process::ExitCode;

use aes::Aes256;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockDecryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use ml_kem::kem::Decapsulate;
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

type HmacSha256 = Hmac<Sha256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;

// docs/wire.org, "The BWK5-HYB key schedule": ASCII labels, no trailing NUL.
const SALT_LABEL: &[u8] = b"bewaking/BWK5/HYB/v1/salt";
const KEYS_LABEL: &[u8] = b"bewaking/BWK5/HYB/v1/keys";
const COMMIT_LABEL: &[u8] = b"bewaking/BWK5/HYB/v1/commit";

// docs/wire.org, "The suite byte".
const SUITE_SYM: u8 = 0x01;
const SUITE_HYB: u8 = 0x02;

// docs/wire.org, "The BWK5-SYM body".
const KDF_PBKDF2: u8 = 1;
const KDF_ARGON2ID: u8 = 2;
const PBKDF2_ITERATIONS: u32 = 10_000;
const SYM_SALT_LEN: usize = 16;
const ARGON2_PARAM_LEN: usize = 12;
const MAX_MEMORY_KIB: u32 = 262_144;
const MAX_ITERATIONS: u32 = 16;

// Field sizes, from the layout in docs/wire.org.
const MLKEM_EK_LEN: usize = 1184;
const MLKEM_DK_LEN: usize = 2400;
const MLKEM_CT_LEN: usize = 1088;
const X25519_LEN: usize = 32;
const FINGERPRINT_LEN: usize = 16;
const COMMITMENT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const INNER_MAGIC: &[u8] = b"BWK5i";
const INNER_VERSION: u8 = 1;
const INNER_IV_LEN: usize = 16;

const DEFAULT_VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors");

/// The envelope cannot be opened. The reason is for the operator; a service
/// must not hand it to a caller (docs/security.org, "One refusal").
#[derive(Debug)]
struct Refused(String);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

fn refuse<T>(message: impl Into<String>) -> Result<T, Refused> {
    Err(Refused(message.into()))
}

type R<T> = Result<T, Refused>;

// =========================================================================
// Base64 and Base64url (docs/wire.org, "Canonical form")
// =========================================================================

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn decode_with(alphabet: &[u8; 64], text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &b in bytes {
        let value = alphabet.iter().position(|&a| a == b)? as u32;
        acc = (acc << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // One byte string has one spelling: the trailing bits must be zero.
    if acc != 0 {
        return None;
    }
    Some(out)
}

fn encode_with(alphabet: &[u8; 64], data: &[u8], pad: bool) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(alphabet[((n >> (18 - 6 * i)) & 0x3f) as usize] as char);
            } else if pad {
                out.push('=');
            }
        }
    }
    out
}

/// Unpadded Base64url, canonical only: no padding, no alien symbol, no stray
/// bits.
fn b64url_decode(text: &str) -> R<Vec<u8>> {
    if text.len() % 4 == 1 {
        return refuse(format!("base64url: length {} is 1 mod 4", text.len()));
    }
    let raw = decode_with(B64URL, text)
        .ok_or_else(|| Refused("base64url: not the canonical spelling".into()))?;
    if encode_with(B64URL, &raw, false) != text {
        return refuse("base64url: not the canonical spelling");
    }
    Ok(raw)
}

fn b64url_encode(data: &[u8]) -> String {
    encode_with(B64URL, data, false)
}

/// Standard Base64 with its padding, as the inner seal records it.
fn b64_std_decode(text: &str) -> R<Vec<u8>> {
    let trimmed = text.trim_end_matches('=');
    let padding = text.len() - trimmed.len();
    if padding > 2 || text.len() % 4 != 0 {
        return refuse("inner seal: bad Base64 padding");
    }
    let raw = decode_with(B64, trimmed)
        .ok_or_else(|| Refused("inner seal: not standard Base64".into()))?;
    if encode_with(B64, &raw, true) != text {
        return refuse("inner seal: not the canonical Base64 spelling");
    }
    Ok(raw)
}

// =========================================================================
// Layered garbling (docs/wire.org, "Layered garbling")
//
// The unit is the character, not the byte: the non-ASCII vector is what shows
// it (resources/interop/README.org, "What the design leaves open").
// =========================================================================

fn slices(n: usize, parts: &[usize]) -> Vec<usize> {
    let mut out = Vec::with_capacity(parts.len());
    let mut left = n;
    for &p in &parts[..parts.len() - 1] {
        let size = left / p;
        out.push(size);
        left -= size;
    }
    out.push(left);
    out
}

fn reversed(chars: &[char]) -> Vec<char> {
    chars.iter().rev().copied().collect()
}

fn g1(s: &[char]) -> Vec<char> {
    let mid = s.len() / 2;
    let mut out = reversed(&s[mid..]);
    out.extend(reversed(&s[..mid]));
    out
}

fn g2(s: &[char]) -> Vec<char> {
    let n = slices(s.len(), &[3, 2, 1]);
    let (p1, rest) = s.split_at(n[0]);
    let (p2, p3) = rest.split_at(n[1]);
    let mut out = reversed(p3);
    out.extend(reversed(p1));
    out.extend(reversed(p2));
    out
}

fn u2(t: &[char]) -> Vec<char> {
    let n = slices(t.len(), &[3, 2, 1]);
    let (q1, rest) = t.split_at(n[2]);
    let (q2, q3) = rest.split_at(n[0]);
    let mut out = reversed(q2);
    out.extend(reversed(q3));
    out.extend(reversed(q1));
    out
}

fn g3(s: &[char]) -> Vec<char> {
    let n = slices(s.len(), &[4, 3, 2, 1]);
    let (p1, rest) = s.split_at(n[0]);
    let (p2, rest) = rest.split_at(n[1]);
    let (p3, p4) = rest.split_at(n[2]);
    let mut out = reversed(p4);
    out.extend(reversed(p2));
    out.extend(reversed(p1));
    out.extend(reversed(p3));
    out
}

fn u3(t: &[char]) -> Vec<char> {
    let n = slices(t.len(), &[4, 3, 2, 1]);
    let (q1, rest) = t.split_at(n[3]);
    let (q2, rest) = rest.split_at(n[1]);
    let (q3, q4) = rest.split_at(n[0]);
    let mut out = reversed(q3);
    out.extend(reversed(q2));
    out.extend(reversed(q4));
    out.extend(reversed(q1));
    out
}

// =========================================================================
// SHA-256, HMAC, HKDF (RFC 5869), PBKDF2 and Argon2id (RFC 9106)
// =========================================================================

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    hmac_sha256(salt, ikm)
}

fn hkdf_expand(prk: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length);
    let mut block: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < length {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(prk).expect("HMAC takes any key length");
        mac.update(&block);
        mac.update(info);
        mac.update(&[counter]);
        block = mac.finalize().into_bytes().to_vec();
        out.extend_from_slice(&block);
        counter = counter.wrapping_add(1);
    }
    out.truncate(length);
    out
}

fn pbkdf2_sha256(password: &[u8], salt: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length);
    let mut index: u32 = 1;
    while out.len() < length {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC takes any key length");
        mac.update(salt);
        mac.update(&index.to_be_bytes());
        let mut u: [u8; 32] = mac.finalize().into_bytes().into();
        let mut t = u;
        for _ in 1..PBKDF2_ITERATIONS {
            u = hmac_sha256(password, &u);
            for (a, b) in t.iter_mut().zip(u.iter()) {
                *a ^= b;
            }
        }
        out.extend_from_slice(&t);
        index += 1;
    }
    out.truncate(length);
    out
}

fn argon2id_derive(
    password: &[u8],
    salt: &[u8],
    length: usize,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> R<Vec<u8>> {
    let params = Params::new(memory_kib, iterations, parallelism, Some(length))
        .map_err(|e| Refused(format!("argon2id: parameters refused ({e})")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = vec![0u8; length];
    argon
        .hash_password_into(password, salt, &mut out)
        .map_err(|e| Refused(format!("argon2id: derivation failed ({e})")))?;
    Ok(out)
}

// =========================================================================
// AES-256-GCM and AES-256-CBC (docs/wire.org, the cipher fields)
// =========================================================================

fn aes_gcm_open(key: &[u8], nonce: &[u8], aad: &[u8], ciphertext: &[u8], tag: &[u8]) -> R<Vec<u8>> {
    if key.len() != 32 || nonce.len() != NONCE_LEN || tag.len() != TAG_LEN {
        return refuse("aes-gcm: wrong key, nonce or tag length");
    }
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| Refused("aes-gcm: key refused".into()))?;
    let mut msg = Vec::with_capacity(ciphertext.len() + TAG_LEN);
    msg.extend_from_slice(ciphertext);
    msg.extend_from_slice(tag);
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: &msg, aad })
        .map_err(|_| Refused("aes-gcm: tag does not verify".into()))
}

fn aes_cbc_decrypt(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> R<Vec<u8>> {
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return refuse("aes-cbc: ciphertext is not a whole number of blocks");
    }
    let mut buffer = ciphertext.to_vec();
    let plain = Aes256CbcDec::new_from_slices(key, iv)
        .map_err(|_| Refused("aes-cbc: wrong key or IV length".into()))?
        .decrypt_padded_mut::<NoPadding>(&mut buffer)
        .map_err(|_| Refused("aes-cbc: decrypt failed".into()))?;
    Ok(plain.to_vec())
}

fn pkcs7_unpad(data: &[u8], block: usize) -> R<Vec<u8>> {
    let pad = match data.last() {
        Some(&p) => p as usize,
        None => return refuse("pkcs7: empty"),
    };
    if data.len() % block != 0 || pad < 1 || pad > block || data.len() < pad {
        return refuse("pkcs7: bad padding");
    }
    if data[data.len() - pad..].iter().any(|&b| b as usize != pad) {
        return refuse("pkcs7: bad padding");
    }
    Ok(data[..data.len() - pad].to_vec())
}

// =========================================================================
// X25519 and ML-KEM-768 (docs/bwk5.org, "The two halves")
// =========================================================================

fn x25519(secret: &[u8], peer: &[u8]) -> R<[u8; 32]> {
    if secret.len() != X25519_LEN || peer.len() != X25519_LEN {
        return refuse("x25519: need two 32-byte strings");
    }
    let secret: [u8; 32] = secret.try_into().expect("checked length");
    let peer: [u8; 32] = peer.try_into().expect("checked length");
    let shared = StaticSecret::from(secret).diffie_hellman(&PublicKey::from(peer));
    if shared.as_bytes() == &[0u8; 32] {
        return refuse("x25519: all-zero shared secret");
    }
    Ok(*shared.as_bytes())
}

fn mlkem768_decap(dk: &[u8], ciphertext: &[u8]) -> R<Vec<u8>> {
    if dk.len() != MLKEM_DK_LEN {
        return refuse(format!(
            "ml-kem: decapsulation key is {} bytes, not {}",
            dk.len(),
            MLKEM_DK_LEN
        ));
    }
    if ciphertext.len() != MLKEM_CT_LEN {
        return refuse(format!(
            "ml-kem: ciphertext is {} bytes, not {}",
            ciphertext.len(),
            MLKEM_CT_LEN
        ));
    }
    let encoded: [u8; MLKEM_DK_LEN] = dk.try_into().expect("checked length");
    let key = <<MlKem768 as KemCore>::DecapsulationKey as EncodedSizeUser>::from_bytes(
        &encoded.into(),
    );
    let ct = ml_kem::Ciphertext::<MlKem768>::try_from(ciphertext)
        .map_err(|_| Refused("ml-kem: ciphertext refused".into()))?;
    let shared = key
        .decapsulate(&ct)
        .map_err(|_| Refused("ml-kem: decapsulation failed".into()))?;
    Ok(shared.as_slice().to_vec())
}

// =========================================================================
// The envelope (docs/wire.org, "The BWK5 envelope")
// =========================================================================

struct Envelope {
    header: String,
    body: String,
}

fn split_envelope(envelope: &str) -> R<Envelope> {
    let fields: Vec<&str> = envelope.split('.').collect();
    if fields.len() != 5 {
        return refuse(format!(
            "envelope: {} dot-separated fields, not 5",
            fields.len()
        ));
    }
    let (version, key_id, created_at, expires_at, body) =
        (fields[0], fields[1], fields[2], fields[3], fields[4]);
    if version != "BWK5" {
        return refuse(format!("envelope: version {version:?}, not BWK5"));
    }
    if key_id.is_empty() || key_id.len() > 128 || key_id.chars().any(char::is_whitespace) {
        return refuse("envelope: bad key id");
    }
    if !created_at.bytes().all(|b| b.is_ascii_digit())
        || !(expires_at == "-" || expires_at.bytes().all(|b| b.is_ascii_digit()))
    {
        return refuse("envelope: bad stamps");
    }
    // Canonical stamps: no leading zero, except the value zero itself. The
    // Guile opener refuses the other spellings, so this reader does too.
    for stamp in [created_at, expires_at] {
        if stamp.len() > 1 && stamp.starts_with('0') {
            return refuse("envelope: non-canonical stamp");
        }
    }
    Ok(Envelope {
        header: format!("{version}.{key_id}.{created_at}.{expires_at}"),
        body: body.to_string(),
    })
}

fn raw_body(body: &str) -> R<Vec<u8>> {
    let chars: Vec<char> = body.chars().collect();
    let ungarbled: String = u3(&chars).into_iter().collect();
    b64url_decode(&ungarbled)
}

// =========================================================================
// BWK5-HYB (docs/wire.org, "The BWK5-HYB body")
// =========================================================================

struct HybBody {
    fingerprint: [u8; FINGERPRINT_LEN],
    mlkem_ct: Vec<u8>,
    ephemeral: Vec<u8>,
    commitment: [u8; COMMITMENT_LEN],
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
    tag: Vec<u8>,
    /// header || suite || flags || fingerprint || KEM material
    transcript: Vec<u8>,
}

fn parse_hyb_body(raw: &[u8], header: &str) -> R<HybBody> {
    if raw.len() < 2 {
        return refuse("body: too short for a suite and flags");
    }
    let suite = raw[0];
    let flags = raw[1];
    if suite != SUITE_HYB {
        return refuse(format!("body: suite 0x{suite:02x}, not 0x02 (BWK5-HYB)"));
    }
    if flags != 0 {
        return refuse(format!("body: flags 0x{flags:02x}, must be zero"));
    }
    let prefix_end =
        2 + FINGERPRINT_LEN + MLKEM_CT_LEN + X25519_LEN + COMMITMENT_LEN + NONCE_LEN;
    if raw.len() < prefix_end + TAG_LEN {
        return refuse("body: too short for a BWK5-HYB body");
    }
    let mut at = 2;
    let mut fingerprint = [0u8; FINGERPRINT_LEN];
    fingerprint.copy_from_slice(&raw[at..at + FINGERPRINT_LEN]);
    at += FINGERPRINT_LEN;
    let mlkem_ct = raw[at..at + MLKEM_CT_LEN].to_vec();
    at += MLKEM_CT_LEN;
    let ephemeral = raw[at..at + X25519_LEN].to_vec();
    at += X25519_LEN;
    let mut transcript = header.as_bytes().to_vec();
    transcript.extend_from_slice(&raw[..at]);
    let mut commitment = [0u8; COMMITMENT_LEN];
    commitment.copy_from_slice(&raw[at..at + COMMITMENT_LEN]);
    at += COMMITMENT_LEN;
    let nonce = raw[at..at + NONCE_LEN].to_vec();
    at += NONCE_LEN;
    Ok(HybBody {
        fingerprint,
        mlkem_ct,
        ephemeral,
        commitment,
        nonce,
        ciphertext: raw[at..raw.len() - TAG_LEN].to_vec(),
        tag: raw[raw.len() - TAG_LEN..].to_vec(),
        transcript,
    })
}

fn open_hyb(
    envelope: &str,
    public_key_hex: &str,
    secret_key_hex: &str,
) -> R<(String, Envelope, [u8; COMMITMENT_LEN])> {
    let parsed = split_envelope(envelope)?;
    let raw = raw_body(&parsed.body)?;
    let body = parse_hyb_body(&raw, &parsed.header)?;

    let public_key = hex::decode(public_key_hex)
        .map_err(|e| Refused(format!("key: public key is not hex ({e})")))?;
    let secret_key = hex::decode(secret_key_hex)
        .map_err(|e| Refused(format!("key: secret key is not hex ({e})")))?;
    if public_key.len() != MLKEM_EK_LEN + X25519_LEN {
        return refuse("key: wrong public key length");
    }
    if secret_key.len() != MLKEM_DK_LEN + X25519_LEN {
        return refuse("key: wrong secret key length");
    }

    // The fingerprint binds the key pair to the body. The Guile opener checks
    // it after decapsulation so a mismatched key costs the same work as a
    // wrong one; a reader may check it first, because the body field is what
    // it compares and neither order leaks anything here.
    if sha256(&public_key)[..FINGERPRINT_LEN] != body.fingerprint {
        return refuse("fingerprint does not match the recorded public key");
    }

    let ss_mlkem = mlkem768_decap(&secret_key[..MLKEM_DK_LEN], &body.mlkem_ct)?;
    let ss_x25519 = x25519(&secret_key[MLKEM_DK_LEN..], &body.ephemeral)?;
    let mut shared_secret = ss_mlkem;
    shared_secret.extend_from_slice(&ss_x25519);

    let mut salt_input = SALT_LABEL.to_vec();
    salt_input.extend_from_slice(&body.mlkem_ct);
    salt_input.extend_from_slice(&body.ephemeral);
    let salt = sha256(&salt_input);
    let prk = hkdf_extract(&salt, &shared_secret);
    let mut keys_info = KEYS_LABEL.to_vec();
    keys_info.extend_from_slice(&body.transcript);
    let okm = hkdf_expand(&prk, &keys_info, 80);
    let k_inner = &okm[0..32];
    let iv_inner = &okm[32..48];
    let k_outer = &okm[48..80];
    let mut commit_info = COMMIT_LABEL.to_vec();
    commit_info.extend_from_slice(&body.transcript);
    let k_commit = hkdf_expand(&prk, &commit_info, 32);
    let expected = hmac_sha256(&k_commit, &body.transcript);
    if expected[..COMMITMENT_LEN] != body.commitment {
        return refuse("commitment does not match the transcript");
    }

    let mut associated = body.transcript.clone();
    associated.extend_from_slice(&body.commitment);
    associated.extend_from_slice(&body.nonce);
    let inner_text = aes_gcm_open(
        k_outer,
        &body.nonce,
        &associated,
        &body.ciphertext,
        &body.tag,
    )?;
    let inner_string = String::from_utf8(inner_text)
        .map_err(|_| Refused("inner seal: not ASCII".into()))?;
    let inner_chars: Vec<char> = inner_string.chars().collect();
    let inner_b64: String = u2(&inner_chars).into_iter().collect();
    let inner = b64_std_decode(&inner_b64)?;
    if inner.len() < INNER_MAGIC.len() + 1 + INNER_IV_LEN {
        return refuse("inner seal: too short");
    }
    if &inner[..INNER_MAGIC.len()] != INNER_MAGIC {
        return refuse("inner seal: no BWK5i magic");
    }
    if inner[INNER_MAGIC.len()] != INNER_VERSION {
        return refuse("inner seal: unknown inner version");
    }
    let iv = &inner[INNER_MAGIC.len() + 1..INNER_MAGIC.len() + 1 + INNER_IV_LEN];
    if iv != iv_inner {
        return refuse("inner seal: stored IV is not the derived iv_inner");
    }
    let sealed = &inner[INNER_MAGIC.len() + 1 + INNER_IV_LEN..];
    let padded = aes_cbc_decrypt(k_inner, iv, sealed)?;
    let payload = pkcs7_unpad(&padded, 16)?;
    let text = String::from_utf8(payload)
        .map_err(|_| Refused("payload: not UTF-8 after un-garbling".into()))?;
    let chars: Vec<char> = text.chars().collect();
    let plaintext: String = g1(&chars).into_iter().collect();
    Ok((plaintext, parsed, body.commitment))
}

// =========================================================================
// BWK5-SYM (docs/wire.org, "The BWK5-SYM body")
// =========================================================================

struct SymBody {
    kdf_id: u8,
    parameters: Option<(u32, u32, u32)>,
    salt: Vec<u8>,
    nonce: Vec<u8>,
    prefix_end: usize,
    ciphertext: Vec<u8>,
    tag: Vec<u8>,
}

fn parse_sym_body(raw: &[u8]) -> R<SymBody> {
    if raw.len() < 2 {
        return refuse("body: too short for a suite and a KDF id");
    }
    let suite = raw[0];
    let kdf_id = raw[1];
    if suite != SUITE_SYM {
        return refuse(format!("body: suite 0x{suite:02x}, not 0x01 (BWK5-SYM)"));
    }
    let mut at = 2;
    let mut parameters = None;
    match kdf_id {
        KDF_PBKDF2 => {}
        KDF_ARGON2ID => {
            if raw.len() < at + ARGON2_PARAM_LEN {
                return refuse("body: truncated Argon2id parameters");
            }
            let memory = u32::from_be_bytes(raw[at..at + 4].try_into().unwrap());
            let iterations = u32::from_be_bytes(raw[at + 4..at + 8].try_into().unwrap());
            let lanes = u32::from_be_bytes(raw[at + 8..at + 12].try_into().unwrap());
            at += ARGON2_PARAM_LEN;
            // The parameters sit outside the tag until the derivation is paid
            // for, so bound the cost before asking for it.
            if memory > MAX_MEMORY_KIB || iterations > MAX_ITERATIONS || lanes < 1 {
                return refuse("body: Argon2id cost is above the ceiling");
            }
            parameters = Some((memory, iterations, lanes));
        }
        other => return refuse(format!("body: KDF id {other} is not known")),
    }
    if raw.len() < at + SYM_SALT_LEN + NONCE_LEN + TAG_LEN {
        return refuse("body: truncated before the salt, nonce or tag");
    }
    let salt = raw[at..at + SYM_SALT_LEN].to_vec();
    at += SYM_SALT_LEN;
    let nonce = raw[at..at + NONCE_LEN].to_vec();
    at += NONCE_LEN;
    Ok(SymBody {
        kdf_id,
        parameters,
        salt,
        nonce,
        prefix_end: at,
        ciphertext: raw[at..raw.len() - TAG_LEN].to_vec(),
        tag: raw[raw.len() - TAG_LEN..].to_vec(),
    })
}

fn inner_key_iv(inner: &[u8], encryption_key: &str) -> R<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    if inner.len() >= 16 && &inner[..8] == b"Salted__" {
        let salt = &inner[8..16];
        let material = pbkdf2_sha256(encryption_key.as_bytes(), salt, 48);
        return Ok((
            material[..32].to_vec(),
            material[32..48].to_vec(),
            inner[16..].to_vec(),
        ));
    }
    if inner.len() >= 36 && &inner[..8] == b"Argon2id" {
        if inner.len() < 36 {
            return refuse("inner seal: truncated Argon2id parameters");
        }
        let salt = &inner[8..24];
        let memory = u32::from_be_bytes(inner[24..28].try_into().unwrap());
        let iterations = u32::from_be_bytes(inner[28..32].try_into().unwrap());
        let lanes = u32::from_be_bytes(inner[32..36].try_into().unwrap());
        if memory > MAX_MEMORY_KIB || iterations > MAX_ITERATIONS || lanes < 1 {
            return refuse("inner seal: Argon2id cost is above the ceiling");
        }
        let material = argon2id_derive(
            encryption_key.as_bytes(),
            salt,
            48,
            memory,
            iterations,
            lanes,
        )?;
        return Ok((
            material[..32].to_vec(),
            material[32..48].to_vec(),
            inner[36..].to_vec(),
        ));
    }
    refuse("inner seal: no Salted__ or Argon2id header")
}

fn open_sym(envelope: &str, encryption_key: &str, signing_key: &str) -> R<(String, SymBody)> {
    let parsed = split_envelope(envelope)?;
    let raw = raw_body(&parsed.body)?;
    let body = parse_sym_body(&raw)?;

    let outer_key = match body.kdf_id {
        KDF_ARGON2ID => {
            let (memory, iterations, lanes) = body.parameters.expect("Argon2id records them");
            argon2id_derive(
                signing_key.as_bytes(),
                &body.salt,
                32,
                memory,
                iterations,
                lanes,
            )?
        }
        _ => pbkdf2_sha256(signing_key.as_bytes(), &body.salt, 32),
    };

    let mut associated = parsed.header.as_bytes().to_vec();
    associated.extend_from_slice(&raw[..body.prefix_end]);
    let inner_text = aes_gcm_open(
        &outer_key,
        &body.nonce,
        &associated,
        &body.ciphertext,
        &body.tag,
    )?;
    let inner_string =
        String::from_utf8(inner_text).map_err(|_| Refused("inner seal: not ASCII".into()))?;
    let inner_chars: Vec<char> = inner_string.chars().collect();
    let inner_b64: String = u2(&inner_chars).into_iter().collect();
    let inner = b64_std_decode(&inner_b64)?;
    let (k_inner, iv, sealed) = inner_key_iv(&inner, encryption_key)?;
    let padded = aes_cbc_decrypt(&k_inner, &iv, &sealed)?;
    let payload = pkcs7_unpad(&padded, 16)?;
    let text = String::from_utf8(payload)
        .map_err(|_| Refused("payload: not UTF-8 after un-garbling".into()))?;
    let chars: Vec<char> = text.chars().collect();
    let plaintext: String = g1(&chars).into_iter().collect();
    Ok((plaintext, body))
}

// =========================================================================
// Negative checks: a refusal is worth as much as an opening
// =========================================================================

fn negative_hyb(data: &serde_json::Value) -> R<Vec<&'static str>> {
    let public_key = data["key"]["publicKeyHex"].as_str().unwrap_or_default();
    let secret_key = data["key"]["secretKeyHex"].as_str().unwrap_or_default();
    let envelope = data["envelopes"][0]["envelope"].as_str().unwrap_or_default();
    let parts: Vec<&str> = envelope.split('.').collect();
    let mut checks = Vec::new();

    let refused = |label: &'static str, candidate: String, checks: &mut Vec<&'static str>| -> R<()> {
        match open_hyb(&candidate, public_key, secret_key) {
            Err(_) => {
                checks.push(label);
                Ok(())
            }
            Ok(_) => refuse(format!("negative check {label} was accepted")),
        }
    };

    open_hyb(envelope, public_key, secret_key)?; // the control

    let created: u64 = parts[2].parse().unwrap_or(0);
    refused(
        "changed-created-at",
        format!(
            "{}.{}.{}.{}.{}",
            parts[0],
            parts[1],
            created + 1,
            parts[3],
            parts[4]
        ),
        &mut checks,
    )?;
    refused(
        "changed-key-id",
        format!("{}.pq-other.{}.{}.{}", parts[0], parts[2], parts[3], parts[4]),
        &mut checks,
    )?;
    refused(
        "padded-body",
        format!("{}.{}.{}.{}.{}=", parts[0], parts[1], parts[2], parts[3], parts[4]),
        &mut checks,
    )?;

    let raw = b64url_decode(&{
        let chars: Vec<char> = parts[4].chars().collect();
        u3(&chars).into_iter().collect::<String>()
    })?;

    let rewrite = |raw: &[u8]| -> String {
        let chars: Vec<char> = b64url_encode(raw).chars().collect();
        let body: String = g3(&chars).into_iter().collect();
        format!("{}.{}.{}.{}.{}", parts[0], parts[1], parts[2], parts[3], body)
    };

    let mut suite = raw.clone();
    suite[0] = SUITE_SYM;
    refused("suite-downgraded-to-0x01", rewrite(&suite), &mut checks)?;

    let mut tag = raw.clone();
    let last = tag.len() - 1;
    tag[last] ^= 1;
    refused("flipped-tag-byte", rewrite(&tag), &mut checks)?;

    let mut fingerprint = raw.clone();
    fingerprint[2] ^= 1;
    refused("flipped-fingerprint-byte", rewrite(&fingerprint), &mut checks)?;

    for bad in ["AB", "A", "AA=", "AA+", "AA/"] {
        if b64url_decode(bad).is_ok() {
            return refuse(format!("base64url: {bad:?} was accepted"));
        }
    }
    if b64url_decode("AA")? != b"\0".to_vec() {
        return refuse("base64url: 'AA' did not decode to one zero byte");
    }
    checks.push("base64url-refuses-non-canonical-spellings");
    Ok(checks)
}

fn negative_sym(data: &serde_json::Value) -> R<Vec<&'static str>> {
    let encryption_key = data["encryptionKey"].as_str().unwrap_or_default();
    let signing_key = data["signingKey"].as_str().unwrap_or_default();
    let envelope = data["envelopes"][0]["envelope"].as_str().unwrap_or_default();
    let parts: Vec<&str> = envelope.split('.').collect();
    let mut checks = Vec::new();

    let refused = |label: &'static str, candidate: String, checks: &mut Vec<&'static str>| -> R<()> {
        match open_sym(&candidate, encryption_key, signing_key) {
            Err(_) => {
                checks.push(label);
                Ok(())
            }
            Ok(_) => refuse(format!("negative check {label} was accepted")),
        }
    };

    open_sym(envelope, encryption_key, signing_key)?; // the control

    let created: u64 = parts[2].parse().unwrap_or(0);
    refused(
        "changed-created-at",
        format!(
            "{}.{}.{}.{}.{}",
            parts[0],
            parts[1],
            created + 1,
            parts[3],
            parts[4]
        ),
        &mut checks,
    )?;
    refused(
        "changed-key-id",
        format!("{}.other.{}.{}.{}", parts[0], parts[2], parts[3], parts[4]),
        &mut checks,
    )?;
    refused(
        "padded-body",
        format!("{}.{}.{}.{}.{}=", parts[0], parts[1], parts[2], parts[3], parts[4]),
        &mut checks,
    )?;

    let raw = b64url_decode(&{
        let chars: Vec<char> = parts[4].chars().collect();
        u3(&chars).into_iter().collect::<String>()
    })?;
    let rewrite = |raw: &[u8]| -> String {
        let chars: Vec<char> = b64url_encode(raw).chars().collect();
        let body: String = g3(&chars).into_iter().collect();
        format!("{}.{}.{}.{}.{}", parts[0], parts[1], parts[2], parts[3], body)
    };

    let mut suite = raw.clone();
    suite[0] = SUITE_HYB;
    refused("suite-changed-to-0x02", rewrite(&suite), &mut checks)?;

    let mut kdf = raw.clone();
    kdf[1] = 3;
    refused("unknown-kdf-id", rewrite(&kdf), &mut checks)?;

    let mut tag = raw.clone();
    let last = tag.len() - 1;
    tag[last] ^= 1;
    refused("flipped-tag-byte", rewrite(&tag), &mut checks)?;

    // The Argon2id envelope: bytes 2..6 are the memory cost and 6..10 the
    // pass count. Both are outside the tag until the derivation is paid for.
    if let Some(argon) = data["envelopes"]
        .as_array()
        .and_then(|list| list.iter().find(|e| e["kdf"] == "argon2id"))
    {
        let part = argon["envelope"].as_str().unwrap_or_default();
        let apart: Vec<&str> = part.split('.').collect();
        let araw = b64url_decode(&{
            let chars: Vec<char> = apart[4].chars().collect();
            u3(&chars).into_iter().collect::<String>()
        })?;
        let arewrite = |raw: &[u8]| -> String {
            let chars: Vec<char> = b64url_encode(raw).chars().collect();
            let body: String = g3(&chars).into_iter().collect();
            format!(
                "{}.{}.{}.{}.{}",
                apart[0], apart[1], apart[2], apart[3], body
            )
        };
        let mut memory = araw.clone();
        memory[2] ^= 1;
        refused("argon2id-memory-above-ceiling", arewrite(&memory), &mut checks)?;
        let mut passes = araw.clone();
        passes[6] ^= 1;
        refused(
            "argon2id-iterations-above-ceiling",
            arewrite(&passes),
            &mut checks,
        )?;
    }
    Ok(checks)
}

// =========================================================================
// Self-check: the platform crypto this file leans on
// =========================================================================

fn hex_field(data: &serde_json::Value, path: &[&str]) -> R<Vec<u8>> {
    let mut node = data;
    for key in path {
        node = &node[*key];
    }
    let text = node
        .as_str()
        .ok_or_else(|| Refused(format!("vector: missing {}", path.join("."))))?;
    hex::decode(text).map_err(|e| Refused(format!("vector: bad hex ({e})")))
}

fn self_check(primitives: &serde_json::Value) -> R<Vec<&'static str>> {
    let mut checks = Vec::new();

    // RFC 7748, section 6.1.
    let alice = hex_field(primitives, &["x25519", "aliceSecret"])?;
    let bob = hex_field(primitives, &["x25519", "bobPublic"])?;
    let shared = x25519(&alice, &bob)?;
    if shared.to_vec() != hex_field(primitives, &["x25519", "shared"])? {
        return refuse("self-check: x25519 disagrees with RFC 7748");
    }
    checks.push("x25519");

    // RFC 5869, test cases 1 and 3.
    for case in ["case1", "case3"] {
        let salt = hex_field(primitives, &["hkdf", case, "salt"])?;
        let ikm = hex_field(primitives, &["hkdf", case, "ikm"])?;
        let info = hex_field(primitives, &["hkdf", case, "info"])?;
        let length = primitives["hkdf"][case]["length"].as_u64().unwrap_or(0) as usize;
        let prk = hkdf_extract(&salt, &ikm);
        if prk.to_vec() != hex_field(primitives, &["hkdf", case, "prk"])? {
            return refuse(format!("self-check: hkdf {case} prk disagrees with RFC 5869"));
        }
        if hkdf_expand(&prk, &info, length) != hex_field(primitives, &["hkdf", case, "okm"])? {
            return refuse(format!("self-check: hkdf {case} okm disagrees with RFC 5869"));
        }
        checks.push(if case == "case1" {
            "hkdf-case1"
        } else {
            "hkdf-case3"
        });
    }

    // NIST ACVP ML-KEM-768 decapsulation.
    let dk = hex_field(primitives, &["mlKem", "decapsulation", "dk"])?;
    let ct = hex_field(primitives, &["mlKem", "decapsulation", "c"])?;
    let want = hex_field(primitives, &["mlKem", "decapsulation", "k"])?;
    if mlkem768_decap(&dk, &ct)? != want {
        return refuse("self-check: ml-kem-768 disagrees with the ACVP answer");
    }
    checks.push("ml-kem-768-decap");

    // AES-256-GCM, McGrew-Viega: the empty message and one block.
    let zero_key = [0u8; 32];
    let zero_nonce = [0u8; NONCE_LEN];
    if !aes_gcm_open(
        &zero_key,
        &zero_nonce,
        b"",
        b"",
        &hex::decode("530f8afbc74536b9a963b4f1c4cb738b").unwrap(),
    )?
    .is_empty()
    {
        return refuse("self-check: aes-256-gcm empty message");
    }
    let block = aes_gcm_open(
        &zero_key,
        &zero_nonce,
        b"",
        &hex::decode("cea7403d4d606b6e074ec5d3baf39d18").unwrap(),
        &hex::decode("d0d1c8a799996bf0265b98b5d48ab919").unwrap(),
    )?;
    if block != [0u8; 16] {
        return refuse("self-check: aes-256-gcm block");
    }
    if aes_gcm_open(&zero_key, &zero_nonce, b"aad", &[0u8; 16], &[0u8; 16]).is_ok() {
        return refuse("self-check: aes-256-gcm accepted a bad tag");
    }
    checks.push("aes-256-gcm");

    // AES-256-CBC, NIST SP 800-38A F.2.5, two blocks, no padding.
    let cbc_key = hex::decode(
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
    )
    .unwrap();
    let cbc_iv = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
    let cbc_ct = hex::decode(
        "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d",
    )
    .unwrap();
    let cbc_pt = hex::decode(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51",
    )
    .unwrap();
    if aes_cbc_decrypt(&cbc_key, &cbc_iv, &cbc_ct)? != cbc_pt {
        return refuse("self-check: aes-256-cbc disagrees with SP 800-38A");
    }
    checks.push("aes-256-cbc");

    // The three garbles and their inverses, at every length that matters.
    for n in 0..=256usize {
        let sample: Vec<char> = (0..n).map(|i| char::from(b'a' + (i % 26) as u8)).collect();
        if u2(&g2(&sample)) != sample || u3(&g3(&sample)) != sample || g1(&g1(&sample)) != sample
        {
            return refuse(format!("self-check: garble inverse is wrong at length {n}"));
        }
    }
    checks.push("g1-g2-g3-inverses-0..256");
    Ok(checks)
}

// =========================================================================
// The vector files
// =========================================================================

fn parse_json(path: &std::path::Path) -> R<serde_json::Value> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| Refused(format!("{}: {e}", path.display())))?;
    serde_json::from_str(&text).map_err(|e| Refused(format!("{}: {e}", path.display())))
}

fn open_hyb_file(data: &serde_json::Value, quiet: bool) -> R<usize> {
    let checks = negative_hyb(data)?;
    if !quiet {
        println!("refusals ok: {}", checks.join(", "));
    }
    let public_key = data["key"]["publicKeyHex"].as_str().unwrap_or_default();
    let secret_key = data["key"]["secretKeyHex"].as_str().unwrap_or_default();
    let envelopes = data["envelopes"].as_array().cloned().unwrap_or_default();
    let mut failures = 0;
    for envelope in &envelopes {
        let name = envelope["name"].as_str().unwrap_or("?");
        let sealed = envelope["envelope"].as_str().unwrap_or_default();
        match open_hyb(sealed, public_key, secret_key) {
            Err(e) => {
                println!("FAIL  {name:<12} {e}");
                failures += 1;
            }
            Ok((plaintext, parsed, commitment)) => {
                let want = envelope["plaintext"].as_str().unwrap_or_default();
                if plaintext != want {
                    println!("FAIL  {name:<12} plaintext {plaintext:?}, recorded {want:?}");
                    failures += 1;
                    continue;
                }
                if let Some(recorded) = envelope["commitmentHex"].as_str() {
                    if hex::encode(commitment) != recorded {
                        println!("FAIL  {name:<12} commitment is not the recorded one");
                        failures += 1;
                        continue;
                    }
                }
                println!(
                    "ok    {:<12} {:>2} chars  key={}  plaintext={:?}",
                    name,
                    plaintext.chars().count(),
                    parsed.header.split('.').nth(1).unwrap_or("?"),
                    plaintext
                );
            }
        }
    }
    if failures > 0 {
        println!("{failures} of {} BWK5-HYB envelopes did not open", envelopes.len());
        return Ok(failures);
    }
    println!(
        "all {} BWK5-HYB envelopes opened and matched the recorded plaintext",
        envelopes.len()
    );
    Ok(0)
}

fn open_sym_file(data: &serde_json::Value, quiet: bool) -> R<usize> {
    let checks = negative_sym(data)?;
    if !quiet {
        println!("SYM refusals ok: {}", checks.join(", "));
    }
    let encryption_key = data["encryptionKey"].as_str().unwrap_or_default();
    let signing_key = data["signingKey"].as_str().unwrap_or_default();
    let envelopes = data["envelopes"].as_array().cloned().unwrap_or_default();
    let mut failures = 0;
    for envelope in &envelopes {
        let name = envelope["name"].as_str().unwrap_or("?");
        let sealed = envelope["envelope"].as_str().unwrap_or_default();
        match open_sym(sealed, encryption_key, signing_key) {
            Err(e) => {
                println!("FAIL  {name:<12} {e}");
                failures += 1;
            }
            Ok((plaintext, body)) => {
                let want = envelope["plaintext"].as_str().unwrap_or_default();
                if plaintext != want {
                    println!("FAIL  {name:<12} plaintext {plaintext:?}, recorded {want:?}");
                    failures += 1;
                    continue;
                }
                println!(
                    "ok    {:<12} {:>2} chars  kdf=0x{:02x}  plaintext={:?}",
                    name,
                    plaintext.chars().count(),
                    body.kdf_id,
                    plaintext
                );
            }
        }
    }
    if failures > 0 {
        println!("{failures} of {} BWK5-SYM envelopes did not open", envelopes.len());
        return Ok(failures);
    }
    println!(
        "all {} BWK5-SYM envelopes opened and matched the recorded plaintext",
        envelopes.len()
    );
    Ok(0)
}

fn open_token_file(data: &serde_json::Value) -> R<usize> {
    let encryption_key = data["encryptionKey"].as_str().unwrap_or_default();
    let signing_key = data["signingKey"].as_str().unwrap_or_default();
    let mut failures = 0;

    for token in data["symmetric"].as_array().cloned().unwrap_or_default() {
        let name = token["name"].as_str().unwrap_or("?");
        let sealed = token["token"].as_str().unwrap_or_default();
        match open_sym(sealed, encryption_key, signing_key) {
            Err(e) => {
                println!("FAIL  {name:<14} {e}");
                failures += 1;
            }
            Ok((plaintext, _)) => {
                let header = match split_envelope(sealed) {
                    Ok(parsed) => parsed.header,
                    Err(e) => {
                        println!("FAIL  {name:<14} {e}");
                        failures += 1;
                        continue;
                    }
                };
                if header != token["header"].as_str().unwrap_or_default() {
                    println!("FAIL  {name:<14} header is not the recorded one");
                    failures += 1;
                    continue;
                }
                // A token's plaintext is Base64(write(datum)): the datum is
                // what docs/wire.org, "The BWK5 token payload", fixes.
                let recorded = token["plaintextBase64"].as_str().unwrap_or_default();
                let payload = std::str::from_utf8(&b64_std_decode(&plaintext).unwrap_or_default())
                    .unwrap_or_default()
                    .to_string();
                if plaintext != recorded {
                    println!("FAIL  {name:<14} plaintext is not the recorded Base64");
                    failures += 1;
                    continue;
                }
                if payload != token["payloadText"].as_str().unwrap_or_default() {
                    println!("FAIL  {name:<14} datum is not the recorded payloadText");
                    failures += 1;
                    continue;
                }
                println!(
                    "ok    {name:<14} {:>3} chars  datum={:?}",
                    sealed.chars().count(),
                    payload.chars().take(48).collect::<String>()
                );
            }
        }
    }

    let hybrid = &data["hybrid"];
    let public_key = hybrid["key"]["publicKeyHex"].as_str().unwrap_or_default();
    let secret_key = hybrid["key"]["secretKeyHex"].as_str().unwrap_or_default();
    for token in hybrid["tokens"].as_array().cloned().unwrap_or_default() {
        let name = token["name"].as_str().unwrap_or("?");
        let sealed = token["token"].as_str().unwrap_or_default();
        match open_hyb(sealed, public_key, secret_key) {
            Err(e) => {
                println!("FAIL  {name:<14} {e}");
                failures += 1;
            }
            Ok((plaintext, parsed, _)) => {
                let recorded = token["plaintextBase64"].as_str().unwrap_or_default();
                let payload = std::str::from_utf8(&b64_std_decode(&plaintext).unwrap_or_default())
                    .unwrap_or_default()
                    .to_string();
                let key_id = parsed.header.split('.').nth(1).unwrap_or_default();
                if key_id != hybrid["key"]["keyId"].as_str().unwrap_or_default() {
                    println!("FAIL  {name:<14} key id is not the recorded one");
                    failures += 1;
                    continue;
                }
                if plaintext != recorded
                    || payload != token["payloadText"].as_str().unwrap_or_default()
                {
                    println!("FAIL  {name:<14} the datum is not the recorded one");
                    failures += 1;
                    continue;
                }
                println!(
                    "ok    {name:<14} {:>3} chars  datum={:?}",
                    sealed.chars().count(),
                    payload.chars().take(48).collect::<String>()
                );
            }
        }
    }

    for sealed_file in data["sealedFiles"].as_array().cloned().unwrap_or_default() {
        let name = sealed_file["name"].as_str().unwrap_or("?");
        let text = sealed_file["text"].as_str().unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        if lines.len() != 2 || lines[0] != "bewaking-sealed 1" {
            println!("FAIL  {name:<14} the file is not a header and one body");
            failures += 1;
            continue;
        }
        if lines[1] != sealed_file["envelope"].as_str().unwrap_or_default() {
            println!("FAIL  {name:<14} the body line is not the recorded envelope");
            failures += 1;
            continue;
        }
        match open_sym(lines[1], encryption_key, signing_key) {
            Err(e) => {
                println!("FAIL  {name:<14} {e}");
                failures += 1;
            }
            Ok((plaintext, _)) => {
                let first = data["symmetric"][0]["plaintextBase64"]
                    .as_str()
                    .unwrap_or_default();
                if plaintext != first {
                    println!("FAIL  {name:<14} opens to a different plaintext");
                    failures += 1;
                    continue;
                }
                println!("ok    {name:<14} header and one body line");
            }
        }
    }

    if failures > 0 {
        println!("{failures} token or sealed-file vectors did not open");
        return Ok(failures);
    }
    let count = data["symmetric"].as_array().map_or(0, Vec::len)
        + hybrid["tokens"].as_array().map_or(0, Vec::len)
        + data["sealedFiles"].as_array().map_or(0, Vec::len);
    println!("all {count} token and sealed-file vectors opened and matched the record");
    Ok(0)
}

fn open_file(path: &std::path::Path, quiet: bool) -> R<usize> {
    let data = parse_json(path)?;
    if data["suite"] == "BWK5-SYM" {
        return open_sym_file(&data, quiet);
    }
    if data.get("symmetric").is_some() {
        return open_token_file(&data);
    }
    open_hyb_file(&data, quiet)
}

fn main() -> ExitCode {
    let mut quiet = false;
    let mut explicit: Vec<String> = Vec::new();
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--quiet" => quiet = true,
            "-h" | "--help" => {
                println!("usage: bwk5-open [--quiet] [VECTORS_DIR]");
                println!("An independent BWK5 reader. Exit status 0 only when every vector opens.");
                return ExitCode::SUCCESS;
            }
            other if other.starts_with('-') => {
                eprintln!("usage: bwk5-open [--quiet] [VECTORS_DIR]");
                return ExitCode::from(2);
            }
            other => explicit.push(other.to_string()),
        }
    }

    if explicit.len() > 1 {
        eprintln!("usage: bwk5-open [--quiet] [VECTORS_DIR]");
        return ExitCode::from(2);
    }
    let dir = explicit
        .first()
        .cloned()
        .unwrap_or_else(|| DEFAULT_VECTORS.to_string());
    let dir = std::path::PathBuf::from(dir);
    let files: Vec<std::path::PathBuf> = vec![
        dir.join("bwk5-hyb-vectors.json"),
        dir.join("bwk5-sym-vectors.json"),
        dir.join("bwk5-tokens.json"),
    ];

    let primitives = match parse_json(&dir.join("bwk5-primitives.json")) {
        Ok(value) => value,
        Err(e) => {
            eprintln!("FAIL  self-check: {e}");
            return ExitCode::from(2);
        }
    };
    match self_check(&primitives) {
        Ok(checks) => {
            if !quiet {
                println!("self-check ok: {}", checks.join(", "));
            }
        }
        Err(e) => {
            eprintln!("FAIL  self-check: {e}");
            return ExitCode::from(2);
        }
    }

    let mut failures = 0usize;
    for path in &files {
        if files.len() > 1 {
            match path.file_name() {
                Some(name) => println!("== {} ==", name.to_string_lossy()),
                None => println!("== {} ==", path.display()),
            }
        }
        match open_file(path, quiet) {
            Ok(count) => failures += count,
            Err(e) => {
                println!("FAIL  {e}");
                failures += 1;
            }
        }
    }
    if failures == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
