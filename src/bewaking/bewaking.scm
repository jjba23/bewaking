;; bewaking
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Tokens, sealed objects and the envelope they travel in.
;;
;; An envelope is sealed twice: the plaintext is encrypted under the caller's
;; encryption key, the Base64 payload that comes out is garbled, and the
;; garbled text is sealed again under a key derived from the signing key.  The
;; outer layer's cipher tag is the integrity check, and it authenticates the
;; header -- the version, the key id and the two timestamps -- as associated
;; data, so a header that was altered is a body that does not open.
;;
;; ```mermaid
;; %%{init: {"theme": "base", "themeVariables": {"fontFamily": "\"DejaVu Sans Mono\", ui-monospace, monospace", "lineColor": "#39ff88", "edgeLabelBackground": "#0a1114", "primaryTextColor": "#d6ffe9"}}}%%
;; flowchart LR
;;   plaintext["plaintext"] --> inner["AES-256-CBC<br/>encryption key"]
;;   inner --> garble["string-garble()"]
;;   header["header<br/>version · key-id · stamps"] --> outer
;;   garble --> outer["AES-256-GCM<br/>signing key"]
;;   outer --> envelope["BWK3 envelope<br/>header.body"]
;;   classDef step fill:#0b1a14,stroke:#39ff88,color:#affcd4,stroke-width:1.6px
;;   classDef head fill:#06171c,stroke:#22d3ee,color:#a8f1ff,stroke-width:1.4px
;;   classDef out fill:#0f1b10,stroke:#39ff88,color:#39ff88,stroke-width:2.2px
;;   class inner,garble,outer step
;;   class header head
;;   class envelope out
;; ```
;;
;; `open-envelope' walks the same path backwards, and refuses a body whose tag
;; does not verify before it looks at the expiry it was told to enforce.
;;
;;; Code:

(define-module (bewaking bewaking)
  #:use-module (uuid generate)
  #:use-module (ice-9 format)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-11)
  #:use-module (rnrs bytevectors)
  #:use-module (bewaking crypto)
  #:use-module (bewaking bwk5)
  ;; Base16 encoding and decoding are implemented in (bewaking crypto) and
  ;; re-exported here so that bewaking's public API is unchanged. The KDF
  ;; defaults and the Argon2 availability check come from there too, so callers
  ;; can pick a key-derivation function without importing a second module.
  #:re-export (base16-encode base16-decode
                string-garble string-ungarble
                string-garble-2 string-ungarble-2
                string-garble-3 string-ungarble-3
                default-kdf argon2id-available?)
  #:export (generate-token decrypt-token
                           unsafe-generate-token
                           unsafe-decrypt-token
                           encrypt-payload
                           decrypt-payload
                           encrypt-object
                           decrypt-object
                           unsafe-encrypt-object
                           unsafe-decrypt-object
                           seal-envelope
                           open-envelope
                           bwk5-sym-seal
                           bwk5-sym-open
                           open-legacy-envelope
                           reseal-envelope
                           sealed-envelope?
                           envelope-metadata
                           envelope-expired?
                           sealed-file-format-version
                           sealed-file-text
                           sealed-file-envelope
                           seal-format-version
                           legacy-seal-format-version
                           readable-seal-format-versions
                           readable-legacy-seal-format-versions
                           default-key-id
                           is-token-expired?
                           token-remaining-seconds
                           token-valid?
                           has-needed-permissions?
                           token-payload-valid?))

(define (token-payload-valid? payload)
  "Verify the validity of a token payload, by doing checks
on every field, and returning either #t or #f representing validity status."
  (and (not (equal? #f
                    (assoc-ref payload
                               'token-type)))
       (not (equal? #f
                    (assoc-ref payload
                               'token-id)))
       (not (equal? #f
                    (assoc-ref payload
                               'token-created-at)))
       (not (equal? #f
                    (assoc-ref payload
                               'token-expires-at)))
       (not (equal? #f
                    (assoc-ref payload
                               'owner-id)))
       (not (equal? #f
                    (assoc-ref payload
                               'owner-name)))
       (not (equal? #f
                    (assoc-ref payload
                               'owner-permissions)))))

(define (serialize-payload payload)
  "Serialize any Scheme datum into a portable, human-readable string using `write`.
   The result is guaranteed to be readable back with `read`, and keeps the exact
   structure of the original datum (lists, alists, vectors, numbers, strings...)."
  (with-output-to-string (lambda () (write payload))))

(define (deserialize-payload payload-string)
  "Safely read a Scheme datum back from a string produced by `serialize-payload`.
   Reading data (as opposed to evaluating it) is intentional: unlike `eval-string`,
   `read` cannot execute arbitrary code. Guile disables the `#.` read-eval syntax
   by default, so untrusted decrypted content is treated strictly as data."
  (with-input-from-string payload-string read))

(define* (encrypt-payload payload k #:key (kdf default-kdf) salt)
  "Encrypt @var{payload} with AES-256-CBC under the passphrase @var{k}, deriving
   the AES key and IV with @var{kdf} (see @code{kdf-spec} in
   @code{(bewaking crypto)}). The result records which derivation was used, so
   it can always be opened again without being told.

   The output uses exactly the layout of
   @code{openssl enc -aes256 -pbkdf2 -a -A -k KEY}, so data produced by either
   implementation can be read by the other:

   - an 8-byte random salt, stored in an OpenSSL @code{Salted__} header;
   - a 32-byte key and a 16-byte IV derived from the passphrase and that salt
     with PBKDF2-HMAC-SHA256 over 10000 iterations;
   - AES-256-CBC with PKCS#7 padding, Base64-encoded on a single line.

   The work happens inside this process; nothing is passed to a shell.

   #:args
     payload: The string to encrypt.
     k: The encryption key (a string) to use.

   #:returns
     A Base64 string such as \"U2FsdGVkX1+...\".

   #:key kdf: the key-derivation specification; @code{'pbkdf2} (the default)
              keeps the OpenSSL-compatible layout, @code{'argon2id} selects
              Argon2id with its default parameters.
   #:key salt: the salt bytes to use (8 for PBKDF2, 16 for Argon2id); the
              default is fresh random bytes. Supplying one is how a caller
              reproduces a sealed blob exactly, for a stored test vector or a
              cross-implementation check.

   #:example
     (encrypt-payload \"mysecretdata\" \"mysecretkey\")
     (encrypt-payload \"mysecretdata\" \"mysecretkey\" #:kdf 'argon2id)"
  (kdf-encrypt payload k #:kdf kdf #:salt salt))

(define* (decrypt-payload payload k #:key
                          (max-memory-kib default-open-max-memory-kib)
                          (max-iterations default-open-max-iterations))
  "Decrypt a payload previously produced by `encrypt-payload`, by
   @code{openssl enc -aes256 -pbkdf2 -a -A}, or by any other implementation of
   that format. Which key derivation to use is read from the payload itself, so
   no options are needed to open data sealed with either KDF. Raises an error
   when the input is not a sealed payload or when its padding is invalid, which
   is how a wrong key is reported.

   The payload records its own Argon2id cost, and that cost is paid before the
   padding can be checked. @var{max-memory-kib} and @var{max-iterations} bound
   what an untrusted payload may make this process spend; the defaults are the
   same ceilings the authenticated envelope applies to its outer layer.

   #:args
     payload: The Base64-encoded, AES256-encrypted string to decrypt.
     k: The decryption key (a string) that was used to encrypt the payload.

   #:returns
     The original, decrypted data as a string.

   #:example
     (decrypt-payload \"U2FsdGVkX1+...\" \"mysecretkey\")"
  (kdf-decrypt payload k
               #:max-memory-kib max-memory-kib
               #:max-iterations max-iterations))

(define* (open-authenticated-body body encryption-key signing-key
                                  #:key associated-data
                                  (max-memory-kib default-open-max-memory-kib)
                                  (max-iterations default-open-max-iterations))
  "Reverse `seal-authenticated-body`, returning the original plaintext string.

   @var{associated-data} must be the envelope header the body was sealed with.
   The GCM tag is checked before anything is decrypted, so a wrong key, an
   altered body or an altered header all raise here without returning a
   plaintext.

   The cost the body records for its own derivation is bounded by
   @var{max-memory-kib} and @var{max-iterations} before it is spent; see
   `gcm-decrypt'."
  (let* ((garbled (utf8->string (gcm-decrypt body signing-key
                                             #:associated-data
                                             associated-data
                                             #:max-memory-kib max-memory-kib
                                             #:max-iterations max-iterations)))
         (inner (string-ungarble garbled)))
    (decrypt-payload inner encryption-key
                     #:max-memory-kib max-memory-kib
                     #:max-iterations max-iterations)))

;; ====== Versioned, authenticated envelope ======
;;
;; Sealed tokens and objects use a self-describing envelope whose header carries
;; rotation metadata:
;;
;;     BWK5.<key-id>.<created-at>.<expires-at>.<body>
;;
;; where
;;   - <key-id>     identifies which key sealed the data (key rotation),
;;   - <created-at> is the Unix timestamp (seconds) at sealing time,
;;   - <expires-at> is the Unix timestamp after which the data must not be
;;                  opened, or "-" when it never expires,
;;   - <body>       is a suite-tagged, authenticated sealed payload, garbled
;;                  and written as unpadded Base64url.
;;
;; The integrity of the envelope comes from the cipher itself: the body is
;; sealed with AES-256-GCM under a key derived from the signing key, and the
;; four header fields above are handed to the cipher as associated data. One tag
;; therefore covers the ciphertext *and* the metadata, so there is no separate
;; MAC and no second MAC key; the header cannot be read as authentic before the
;; cipher has accepted it, and a refused tag means no plaintext is ever
;; returned. The metadata can still be listed without any key, for auditing
;; (`envelope-metadata`, `envelope-expired?`).
;;
;; Version 2.0 writes BWK5 and reads BWK5. There is exactly one reader per
;; format: `open-envelope' reads BWK5 and refuses BWK3, and `open-legacy-envelope'
;; reads BWK3 and refuses everything else. There is no auto-detection and no
;; "try BWK5, then BWK3" path, and there is no reader for the earlier
;; MAC-authenticated formats or a bare pre-versioning Base16 token. Data sealed
;; by a 1.x release is read through `open-legacy-envelope' and can be re-sealed
;; with `reseal-envelope' or a fresh `generate-token'.

(define seal-format-version
  "BWK5")

(define legacy-seal-format-version
  "BWK3")

;; The versions `open-envelope' accepts. Only the current one: the list exists
;; so an operator or a caller can ask the library what it supports instead of
;; assuming, and so a future version can extend it deliberately.
(define readable-seal-format-versions
  (list seal-format-version))

;; The versions `open-legacy-envelope' accepts, kept separate so that one
;; entry point never reads two formats.
(define readable-legacy-seal-format-versions
  (list legacy-seal-format-version))

(define no-expiry-marker
  "-")

(define default-key-id
  "default")

(define (valid-key-id? key-id)
  "Return #t when @var{key-id} is a non-empty label without dots, whitespace or
   control characters, so that it can be embedded in the dot-separated envelope
   header and written to a log without escaping."
  (and (string? key-id)
       (> (string-length key-id) 0)
       (not (string-contains key-id "."))
       (not (string-any (lambda (c)
                          (or (char-set-contains? char-set:whitespace c)
                              (char-set-contains? char-set:iso-control c)))
                        key-id))))

(define (sealed-envelope? sealed)
  "Return #t when @var{sealed} is a bewaking envelope of any format version this
   build can read: a BWK5 one, which `open-envelope' reads, or a BWK3 one, which
   only `open-legacy-envelope' reads.

   This is a recognition check, not a decision to open: which reader accepts
   which version is fixed by the entry point, never by what this returns."
  (and (string? sealed)
       (or (bwk5-envelope? sealed)
           (any (lambda (version)
                  (string-prefix? (string-append version ".") sealed))
                (append readable-seal-format-versions
                        readable-legacy-seal-format-versions)))
       #t))

(define (parse-legacy-expires-at raw)
  "Return the expiry timestamp recorded in a BWK3 envelope field @var{raw}, or #f
   for the no-expiry marker. Raises an error when the field is neither."
  (if (string=? raw no-expiry-marker)
      #f
      (let ((expires (string->number raw)))
        (unless (integer? expires)
          (error
           (format #f "bewaking: malformed ~a envelope (expires-at)"
                   legacy-seal-format-version)))
        expires)))

(define (parse-legacy-envelope sealed)
  "Parse a BWK3 envelope into an alist with @code{version}, @code{key-id},
   @code{created-at}, @code{expires-at} and @code{body}.

   Raises an error when the value is not a BWK3 envelope, or when its structure
   is malformed. This is the only parser for the legacy format, and it refuses
   every other version; `open-envelope' has its own BWK5 reader."
  (unless (and (string? sealed)
               (string-prefix? (string-append legacy-seal-format-version ".")
                               sealed))
    (error
     (format #f "bewaking: not a bewaking envelope (expected ~a)."
             legacy-seal-format-version)))
  (let ((parts (string-split sealed #\.)))
    (unless (= (length parts) 5)
      (error (format #f "bewaking: malformed ~a envelope"
                     legacy-seal-format-version)))
    (unless (valid-key-id? (list-ref parts 1))
      (error
       (format #f "bewaking: malformed ~a envelope (key-id)"
               legacy-seal-format-version)))
    (let ((created-at (string->number (list-ref parts 2))))
      (unless (integer? created-at)
        (error
         (format #f "bewaking: malformed ~a envelope (created-at)"
                 legacy-seal-format-version)))
      (list (cons 'version legacy-seal-format-version)
            (cons 'key-id (list-ref parts 1))
            (cons 'created-at created-at)
            (cons 'expires-at (parse-legacy-expires-at (list-ref parts 3)))
            (cons 'body (list-ref parts 4))))))

(define (legacy-envelope-header info)
  "Build the part of a BWK3 envelope that precedes its body, from a parsed
   envelope alist as returned by `parse-legacy-envelope`.

   This exact string is the associated data covered by the BWK3 cipher tag, so
   rebuilding it from parsed values and feeding it back to the cipher is what
   binds the metadata to the payload."
  (let ((key-id (assoc-ref info 'key-id))
        (created-at (assoc-ref info 'created-at))
        (expires-at (assoc-ref info 'expires-at)))
    (format #f "~a.~a.~a.~a" legacy-seal-format-version key-id created-at
            (or expires-at no-expiry-marker))))

(define (bwk5-text-header sealed)
  "Return the text header of a well-formed BWK5 envelope: its first four
   dot-separated fields, as they appear in the envelope.

   The bytes are needed as associated data, so this returns what the envelope
   carries rather than a re-rendering: `bwk5-envelope?' has already refused a
   non-canonical spelling."
  (string-join (take (string-split sealed #\.) 4) "."))

(define* (envelope-metadata #:key sealed)
  "Return an alist of envelope metadata without needing any key:
   @code{version}, @code{key-id}, @code{created-at} and @code{expires-at}.

   @code{expires-at} is #f when the data never expires. Returns #f when
   @var{sealed} is not a well-formed envelope of a version this build recognises.

   Reading this needs no key, which is what makes it useful for auditing; the
   metadata is authenticated by the envelope's cipher tag, so `open-envelope`
   will not act on it before that protection has been accepted. Treat this
   function's result as a *claim* to log, never as a decision: only
   `open-envelope` or `open-legacy-envelope` can say whether the envelope is
   genuine."
  (unless sealed
    (error "envelope-metadata: The 'sealed' was not found."))
  (if (sealed-envelope? sealed)
      ;; A malformed envelope is not metadata, and an audit helper must not turn
      ;; an unparseable input into an exception. #f means "nothing readable
      ;; here", which is also the wrong thing to log and the right reason to
      ;; refuse the value everywhere else.
      (call-with-error-handler
       (lambda ()
         (if (bwk5-envelope? sealed)
             (bwk5-metadata #:sealed sealed)
             (let ((info (parse-legacy-envelope sealed)))
               (list (cons 'version (assoc-ref info 'version))
                     (cons 'key-id (assoc-ref info 'key-id))
                     (cons 'created-at (assoc-ref info 'created-at))
                     (cons 'expires-at (assoc-ref info 'expires-at))))))
       (lambda (key args) #f))
      #f))

(define* (envelope-expired? #:key sealed (now (current-time)))
  "Return #t when @var{sealed} is an envelope carrying an @code{expires-at} in the
   past relative to @var{now}, and #f otherwise — including envelopes with no
   expiry and non-envelope values.

   This is an unauthenticated audit helper that reads the header only. Use
   `open-envelope`, which verifies the cipher tag, to enforce expiry during
   decryption."
  (let ((metadata (envelope-metadata #:sealed sealed)))
    (if metadata
        (let ((expires-at (assoc-ref metadata 'expires-at)))
          (and expires-at (> now expires-at)))
        #f)))

(define (check-envelope-freshness info enforce-expiry? now max-age-seconds)
  "Raise an error when the envelope described by @var{info} has expired, or is
   older than @var{max-age-seconds}.

   Only call this once the envelope's integrity has been verified: it acts on
   the metadata, which is only trustworthy once the cipher tag has been
   accepted."
  (let ((expires-at (assoc-ref info 'expires-at))
        (created-at (assoc-ref info 'created-at))
        (key-id (assoc-ref info 'key-id)))
    (when (and enforce-expiry? expires-at (> now expires-at))
      (error
       (format #f "open-envelope: the sealed data expired at ~a (key '~a')."
               expires-at key-id)))
    (when (and max-age-seconds created-at
               (> (- now created-at) max-age-seconds))
      (error
       (format #f
               "open-envelope: the sealed data was created at ~a, older than the allowed maximum age of ~a seconds."
               created-at max-age-seconds)))))

;; ====== The key rules the format states ======
;;
;; docs/wire.org says the encryption key and the signing key MUST each be at
;; least 32 random bytes, MUST differ, and that a human-chosen passphrase is
;; only for Argon2id. Randomness cannot be measured here, but the two rules that
;; can be checked are, at the one place the mistake is made: sealing. Opening
;; stays permissive, so data sealed before the rule still opens.

(define minimum-symmetric-key-bytes
  32)

(define (key-byte-length key)
  "Return the UTF-8 byte length of @var{key}, or #f when it is not a string."
  (and (string? key) (bytevector-length (string->utf8 key))))

(define (check-symmetric-key-pair what encryption-key signing-key kdf)
  "Raise unless @var{encryption-key} and @var{signing-key} can carry what the
   format claims when sealing under @var{kdf}.

   Both must be non-empty strings and must differ: two layers under one secret
   are one secret to steal. Under PBKDF2 each must be at least
   @code{minimum-symmetric-key-bytes} bytes, because that derivation is
   deliberately cheap and is only safe for a full-entropy key. Argon2id is the
   passphrase path, and a shorter key is accepted there by design."
  (define (check-one name key)
    (unless (and (string? key) (> (string-length key) 0))
      (error (format #f "~a: the ~a must be a non-empty string." what name)))
    (when (and (not (eq? (kdf-name kdf) 'argon2id))
               (< (key-byte-length key) minimum-symmetric-key-bytes))
      (error
       (format #f
               "~a: the ~a is ~a bytes; under PBKDF2 it must be at least ~a random bytes. Use #:kdf 'argon2id for a passphrase."
               what name (key-byte-length key)
               minimum-symmetric-key-bytes))))
  (check-one "encryption-key" encryption-key)
  (check-one "signing-key" signing-key)
  (when (string=? encryption-key signing-key)
    (error
     (format #f
             "~a: the encryption-key and the signing-key must be different; one secret for both layers is one secret to steal."
             what))))

;; ====== BWK5-SYM: suite 0x01 ======
;;
;; Suite 0x01 is the existing symmetric pipeline with a suite byte in front and
;; the associated data widened to cover the whole body prefix:
;;
;;     suite(1)=0x01 kdf-id(1) [m(4) t(4) p(4)] salt(16) nonce(12)
;;     ciphertext(n) tag(16)
;;
;; The envelope carries =g3(Base64url(raw body))=. The inner seal is the same
;; OpenSSL-compatible payload BWK3 used; g1 moves to the payload, g2 to the
;; inner Base64 and g3 to the final body. The tag covers the KDF identifier and
;; its parameters, which BWK3 left outside it, so a flipped Argon2id cost is
;; refused before it is spent.

(define bwk5-sym-suite-id
  1)

(define* (bwk5-sym-seal #:key plaintext encryption-key signing-key
                        (key-id default-key-id)
                        (created-at (current-time)) expires-at ttl-seconds
                        (kdf default-kdf) (random-source random-bytes))
  "Seal @var{plaintext} into a BWK5-SYM envelope.

   The envelope is @code{BWK5.<key-id>.<created-at>.<expires-at>.<body>}, with
   the body the suite 0x01 payload of docs/wire.org: the KDF identifier, an
   optional Argon2id parameter block, a salt, a nonce, the AES-256-GCM
   ciphertext and its tag, garbled with =g3= and written as unpadded Base64url.

   The two keys keep their BWK3 jobs: @var{encryption-key} derives the inner
   AES-256-CBC key and @var{signing-key} the outer AES-256-GCM key. The inner
   seal is the OpenSSL-compatible payload, so a raw OpenSSL decrypt returns
   =g1(Base64(payload))=, which the caller must ungarble and decode.

   #:key key-id: the label recorded in the header (default \"default\").
   #:key created-at: the Unix timestamp to record (default: now).
   #:key expires-at: the timestamp after which opening is refused.
   #:key ttl-seconds: convenience; @var{created-at} plus this many seconds.
   #:key kdf: the derivation for both layers, as accepted by `kdf-spec'.
   #:key random-source: supplies the inner salt, the GCM salt and the nonce, in
                that order. Override it only to reproduce an envelope exactly:
                a constant source reuses nonces, which is unsafe for real data."
  (unless (string? plaintext)
    (error "bwk5-sym-seal: The 'plaintext' must be a string."))
  (unless encryption-key
    (error "bwk5-sym-seal: The 'encryption-key' was not found."))
  (unless signing-key
    (error "bwk5-sym-seal: The 'signing-key' was not found."))
  (check-symmetric-key-pair "bwk5-sym-seal" encryption-key signing-key kdf)
  (unless (valid-key-id? key-id)
    (error
     "bwk5-sym-seal: The 'key-id' must be a non-empty label without dots or whitespace."))
  (when (and expires-at ttl-seconds)
    (error
     "bwk5-sym-seal: give either 'expires-at' or 'ttl-seconds', not both."))
  (unless (integer? created-at)
    (error "bwk5-sym-seal: The 'created-at' must be an integer timestamp."))
  (when (and expires-at (not (integer? expires-at)))
    (error "bwk5-sym-seal: The 'expires-at' must be an integer timestamp."))
  (when (and ttl-seconds (not (integer? ttl-seconds)))
    (error
     "bwk5-sym-seal: The 'ttl-seconds' must be an integer number of seconds."))
  (let* ((effective-expires (cond (expires-at expires-at)
                                  (ttl-seconds (+ created-at ttl-seconds))
                                  (else #f)))
         ;; The header is built first because its bytes open the associated
         ;; data the tag covers.
         (header (format #f "~a.~a.~a.~a" seal-format-version key-id created-at
                         (or effective-expires no-expiry-marker)))
         (inner-salt (random-source (kdf-salt-length kdf)))
         (outer-salt (random-source gcm-salt-length))
         (nonce (random-source gcm-nonce-length))
         (inner (encrypt-payload (string-garble plaintext) encryption-key
                                 #:kdf kdf #:salt inner-salt))
         (inner-text (string->utf8 (string-garble-2 inner)))
         ;; The suite byte is part of the authenticated prefix, so the body
         ;; cannot be relabelled as the other suite.
         (associated-data (bytes-concatenate
                           (string->utf8 header)
                           (make-bytevector 1 bwk5-sym-suite-id)))
         (raw-body (bytes-concatenate
                    (make-bytevector 1 bwk5-sym-suite-id)
                    (gcm-seal-raw inner-text signing-key
                                  #:kdf kdf #:salt outer-salt #:nonce nonce
                                  #:associated-data associated-data
                                  #:authenticate-prefix? #t))))
    (format #f "~a.~a" header
            (string-garble-3 (bytes->base64url raw-body)))))

(define* (bwk5-sym-open #:key sealed encryption-key signing-key
                        (enforce-expiry? #t) (now (current-time))
                        max-age-seconds
                        (max-kdf-memory-kib default-open-max-memory-kib)
                        (max-kdf-iterations default-open-max-iterations))
  "Open the BWK5-SYM envelope @var{sealed} and return its plaintext string.

   Every cryptographic failure -- a wrong key, an altered header, an altered
   KDF identifier or parameter, an altered salt, nonce, ciphertext or tag --
   raises the one refusal shared by the symmetric envelope, and no plaintext
   exists before the outer tag has verified. Expiry is the one distinguishable
   answer, because it is only reached after the tag has verified.

   The recorded Argon2id cost is bounded by @var{max-kdf-memory-kib} and
   @var{max-kdf-iterations} before it is spent; see `gcm-open-raw'."
  (unless (string? sealed)
    (error "bwk5-sym-open: The 'sealed' must be a string."))
  (unless encryption-key
    (error "bwk5-sym-open: The 'encryption-key' was not found."))
  (unless signing-key
    (error "bwk5-sym-open: The 'signing-key' was not found."))
  (unless (bwk5-envelope? sealed)
    (error
     (format #f "bwk5-sym-open: not a ~a envelope." seal-format-version)))
  (let* ((info (bwk5-metadata #:sealed sealed))
         (header (bwk5-text-header sealed))
         (raw-body (base64url->bytes
                    (string-ungarble-3
                     (list-ref (string-split sealed #\.) 4)))))
    (unless (>= (bytevector-length raw-body)
                (+ 1 1 gcm-salt-length gcm-nonce-length gcm-tag-length))
      (error
       (format #f "bewaking: malformed ~a envelope (body too short)"
               seal-format-version)))
    (let ((suite (bytevector-u8-ref raw-body 0)))
      (unless (= suite bwk5-sym-suite-id)
        (error
         (format #f "bewaking: ~a suite ~a is not BWK5-SYM."
                 seal-format-version suite))))
    (let ((plaintext
           (call-with-error-handler
            (lambda ()
              (let* ((associated-data
                      (bytes-concatenate
                       (string->utf8 header)
                       (make-bytevector 1 bwk5-sym-suite-id)))
                     (inner-text
                      (utf8->string
                       (gcm-open-raw raw-body signing-key
                                     #:offset 1
                                     #:associated-data associated-data
                                     #:authenticate-prefix? #t
                                     #:max-memory-kib max-kdf-memory-kib
                                     #:max-iterations
                                     max-kdf-iterations))))
                (string-ungarble
                 (decrypt-payload (string-ungarble-2 inner-text)
                                  encryption-key
                                  #:max-memory-kib max-kdf-memory-kib
                                  #:max-iterations
                                  max-kdf-iterations))))
            (lambda (key args) (refuse-unreadable-envelope)))))
      (check-envelope-freshness info enforce-expiry? now max-age-seconds)
      plaintext)))

(define* (key-material #:key keyring key-id encryption-key signing-key
                       (now (current-time)))
  "Resolve the encryption and signing keys to use.

   When @var{keyring} is supplied it takes precedence: it must be an alist
   mapping a key id to an entry alist with `encryption-key`, `signing-key`, and
   optional `not-before` / `not-after` timestamps describing the window during
   which the key may be used. Using a key outside its window raises an error,
   which is how rotation policies are enforced. Otherwise the explicit keys are
   used. Returns two values: the encryption key and the signing key."
  (if keyring
      (let ((entry (assoc key-id keyring)))
        (unless entry
          (error
           (format #f "bewaking: no keyring entry for key id '~a'" key-id)))
        (let* ((entry-alist (cdr entry))
               (not-before (assoc-ref entry-alist 'not-before))
               (not-after (assoc-ref entry-alist 'not-after)))
          (when (and not-before (> not-before now))
            (error
             (format #f "bewaking: the key '~a' is not valid yet." key-id)))
          (when (and not-after (> now not-after))
            (error
             (format #f "bewaking: the key '~a' has been retired." key-id)))
          (values (assoc-ref entry-alist 'encryption-key)
                  (assoc-ref entry-alist 'signing-key))))
      (values encryption-key signing-key)))

(define* (recipient-key-material #:key keyring key-id recipient-public-key
                                recipient-secret-key now)
  "Return the recipient key pair to attempt a BWK5-HYB envelope with: the
   keyring's pair when @var{key-id} resolves to a usable recipient entry, the
   explicit pair when no keyring is given, and a freshly drawn placeholder
   otherwise.

   A keyring entry is one shape: an entry carrying @code{public-key} and
   @code{secret-key} is a recipient entry, and an entry carrying
   @code{encryption-key} and @code{signing-key} is not. A wrong-shape, missing,
   retired or not-yet-active entry gets the placeholder, so it fails at the one
   refusal exactly as a wrong key does."
  (if keyring
      (let ((entry (assoc key-id keyring)))
        (if entry
            (let* ((entry-alist (cdr entry))
                   (public (assoc-ref entry-alist 'public-key))
                   (secret (assoc-ref entry-alist 'secret-key))
                   (not-before (assoc-ref entry-alist 'not-before))
                   (not-after (assoc-ref entry-alist 'not-after))
                   (usable?
                    (and (bytevector? public)
                         (bytevector? secret)
                         (= (bytevector-length public)
                            bwk5-hybrid-public-key-length)
                         (= (bytevector-length secret)
                            bwk5-hybrid-secret-key-length)
                         (or (not not-before) (<= not-before now))
                         (or (not not-after) (<= now not-after)))))
              (if usable?
                  (values public secret)
                  (values (random-bytes bwk5-hybrid-public-key-length)
                          (random-bytes bwk5-hybrid-secret-key-length))))
            (values (random-bytes bwk5-hybrid-public-key-length)
                    (random-bytes bwk5-hybrid-secret-key-length))))
      (values recipient-public-key recipient-secret-key)))

(define* (seal-envelope #:key plaintext encryption-key signing-key keyring
                        recipient-public-key
                        (key-id default-key-id)
                        (created-at (current-time)) expires-at ttl-seconds
                        (kdf default-kdf) (random-source random-bytes))
  "Seal a plaintext string into a BWK5 envelope.

   Without @var{recipient-public-key} the output is a BWK5-SYM envelope, the
   default for tokens and objects: the existing symmetric pipeline behind suite
   byte =0x01=. With a recipient public key it is a BWK5-HYB envelope, sealed to
   that key with X25519 + ML-KEM-768, and the symmetric keys and @var{kdf} must
   not be supplied.

   The output is
   @code{BWK5.<key-id>.<created-at>.<expires-at>.<body>}. The body is
   authenticated by AES-256-GCM under a key derived from the signing key (SYM)
   or from the hybrid secret (HYB), and the header bytes are associated data,
   so editing the metadata breaks the tag.

   #:key keyring:     resolves the symmetric keys by @var{key-id} when no
                      explicit keys are given; a recipient entry is not a
                      symmetric key and is refused.
   #:key created-at:  Unix timestamp to record (default: now).
   #:key expires-at:  Unix timestamp after which the data must not be opened.
   #:key ttl-seconds: convenience; sets expires-at to created-at + ttl-seconds.
                      Give at most one of expires-at / ttl-seconds.
   #:key kdf:         how the AES keys are derived from the two keys for
                      BWK5-SYM, as accepted by @code{kdf-spec}.
   #:key random-source: a procedure taking a byte count and returning that many
                      bytes; defaults to `random-bytes', libgcrypt's CSPRNG.
                      Override it only to reproduce an envelope exactly.

   #:example
     (seal-envelope #:plaintext some-plaintext #:encryption-key k1
                    #:signing-key k2 #:ttl-seconds (* 24 3600))
     (seal-envelope #:plaintext some-plaintext
                    #:recipient-public-key public-key)"
  (unless (string? plaintext)
    (error "seal-envelope: The 'plaintext' must be a string."))
  (unless (valid-key-id? key-id)
    (error
     "seal-envelope: The 'key-id' must be a non-empty label without dots or whitespace."))
  (when (and expires-at ttl-seconds)
    (error
     "seal-envelope: give either 'expires-at' or 'ttl-seconds', not both."))
  (unless (integer? created-at)
    (error "seal-envelope: The 'created-at' must be an integer timestamp."))
  (when (and expires-at (not (integer? expires-at)))
    (error "seal-envelope: The 'expires-at' must be an integer timestamp."))
  (when (and ttl-seconds (not (integer? ttl-seconds)))
    (error "seal-envelope: The 'ttl-seconds' must be an integer number of seconds."))
  (if recipient-public-key
      (begin
        (refuse-mixed-seal-arguments "seal-envelope" recipient-public-key
                                     encryption-key signing-key keyring kdf)
        (bwk5-hyb-seal #:plaintext plaintext
                       #:recipient-public-key recipient-public-key
                       #:key-id (recipient-key-id key-id)
                       #:created-at created-at
                       #:ttl-seconds ttl-seconds #:expires-at expires-at
                       #:random-source random-source))
      (let-values (((effective-encryption-key effective-signing-key)
                    (key-material #:keyring keyring #:key-id key-id
                                  #:encryption-key encryption-key
                                  #:signing-key signing-key)))
        (unless effective-encryption-key
          (error "seal-envelope: The 'encryption-key' was not found."))
        (unless effective-signing-key
          (error "seal-envelope: The 'signing-key' was not found."))
        (bwk5-sym-seal #:plaintext plaintext
                       #:encryption-key effective-encryption-key
                       #:signing-key effective-signing-key
                       #:key-id key-id
                       #:created-at created-at
                       #:ttl-seconds ttl-seconds #:expires-at expires-at
                       #:kdf kdf
                       #:random-source random-source))))

;; ====== The one refusal an unopenable envelope gets ======
;;
;; Every "we could not open this" answer is the same message. The key id
;; travels in the clear, so anybody can put any label in a token and watch how
;; the attempt is refused; if an unknown label failed differently from a bad
;; tag, the refusal itself would enumerate which key ids a deployment
;; configures — the reconnaissance that key rotation is meant to be invisible
;; to. So an unknown key id, a retired one, one that is not active yet, a wrong
;; key and altered data are one answer, on every surface: the library's error,
;; what `decrypt-token' prints, the CLI's message and its exit code.
(define envelope-refusal-message
  "bewaking: the sealed data could not be opened: unknown, retired or wrong key, or the data was altered.")

(define (refuse-unreadable-envelope)
  "Raise the one refusal shared by every failure to open an envelope."
  (error envelope-refusal-message))

(define (unresolved-key-placeholder)
  "Return a key that is guaranteed not to be a usable one.

   When an envelope names a key id the keyring cannot resolve, opening does not
   stop early: it continues with this key and fails at the cipher tag, exactly
   as a wrong key does. That keeps two things true at once. A retired key still
   opens nothing. And an attacker probing with key ids cannot use *how much work*
   the attempt cost, or which error came back, to learn which ids exist. The
   value is drawn fresh each time, so it can never coincide with a real key."
  (bytes->base16 (random-bytes 32)))

(define* (usable-key-material #:key keyring key-id encryption-key signing-key
                              now)
  "Return the encryption and signing keys to attempt an envelope with: the
   keyring's pair when @var{key-id} resolves to an entry usable at @var{now},
   and a freshly drawn placeholder otherwise.

   Failing to resolve is not an error here, deliberately. Opening with a key
   that cannot be right fails at the cipher tag, which is what a wrong key does,
   so an unknown, retired or not-yet-active key id is indistinguishable from a
   bad key — in the message returned and in the work spent producing it."
  (let ((resolved
         (call-with-error-handler
          (lambda ()
            (call-with-values
                (lambda ()
                  (key-material #:keyring keyring #:key-id key-id
                                #:encryption-key encryption-key
                                #:signing-key signing-key #:now now))
              (lambda (encryption signing)
                ;; An entry that is missing a key is as unusable as no entry.
                (and encryption signing (cons encryption signing)))))
          (lambda (key args) #f))))
    (if resolved
        (values (car resolved) (cdr resolved))
        (values (unresolved-key-placeholder)
                (unresolved-key-placeholder)))))

(define* (open-envelope #:key sealed encryption-key signing-key keyring
                        recipient-public-key recipient-secret-key
                        (enforce-expiry? #t) (now (current-time))
                        max-age-seconds
                        (max-kdf-memory-kib default-open-max-memory-kib)
                        (max-kdf-iterations default-open-max-iterations))
  "Open a BWK5 envelope and return its plaintext string.

   This is the one reader for BWK5. It reads the suite byte from the body and
   requires the keys that suite uses: suite =0x01= (BWK5-SYM) needs the two
   symmetric keys or a symmetric keyring entry, and suite =0x02= (BWK5-HYB)
   needs both halves of a recipient key pair or a recipient keyring entry. A
   missing or wrong-shape key is refused; there is no fallback to the other
   suite.

   BWK3 is not read here. Use `open-legacy-envelope', which is the only entry
   point for the old format and refuses everything else.

   The envelope is opened with AES-256-GCM, whose tag also covers the rotation
   metadata (key id, created-at, expires-at): no plaintext is returned unless
   the tag verifies, so the metadata cannot be read as authentic before the
   cipher has accepted it, and tampering is refused rather than decrypted and
   then distrusted.

   A refusal is deliberately unspecific. An unknown key id, a retired key, a
   key that is not active yet, a wrong key, a wrong-shape keyring entry and
   altered data all raise the same error, and the attempt is made with a
   placeholder key rather than abandoned early, so the work done is comparable
   too. See `envelope-refusal-message'. Expiry is the one distinguishable case,
   because it is only reached once the tag has proved the envelope genuine, and
   an operator needs to know that live data merely went stale.

   #:key enforce-expiry?: when #t (the default) an envelope whose
                         @code{expires-at} is in the past is rejected.
   #:key now:             current Unix timestamp, for deterministic checks.
   #:key max-age-seconds: optional; reject envelopes created longer ago than this.
   #:key keyring:         optional alist of key id to key entry; the entry's
                         shape must match the suite and its
                         @code{not-before} / @code{not-after} window is enforced.
   #:key max-kdf-memory-kib: the largest Argon2id memory cost a BWK5-SYM body
                         may record and still be opened (default
                         `default-open-max-memory-kib', 256 MiB). The derivation
                         runs before the tag can be checked, so the cost is
                         bounded first: this is what an untrusted token is
                         allowed to make this process pay.
   #:key max-kdf-iterations: the largest recorded Argon2id pass count (default
                         `default-open-max-iterations', 16).

   Anything that is not a well-formed BWK5 envelope — a BWK3 envelope, an
   envelope of an earlier format version, a pre-versioning bare Base16 token,
   or arbitrary text — is refused."
  (unless sealed
    (error "open-envelope: The 'sealed' was not found."))
  (unless (sealed-envelope? sealed)
    (error
     (format #f "open-envelope: not a bewaking envelope (expected ~a)."
             (string-join readable-seal-format-versions ", "))))
  (unless (bwk5-envelope? sealed)
    (error
     (format #f
             "open-envelope: not a ~a envelope; read BWK3 data with open-legacy-envelope."
             seal-format-version)))
  (let* ((raw-body (base64url->bytes
                    (string-ungarble-3
                     (list-ref (string-split sealed #\.) 4))))
         (suite (and (> (bytevector-length raw-body) 0)
                     (bytevector-u8-ref raw-body 0))))
    (case suite
      ((1)
       (when (or recipient-public-key recipient-secret-key)
         (error
          "open-envelope: this is a BWK5-SYM envelope; give the symmetric keys, not a recipient key."))
       (unless (or encryption-key keyring)
         (error
          "open-envelope: The 'encryption-key' or a keyring was not found."))
       (unless (or signing-key keyring)
         (error
          "open-envelope: The 'signing-key' or a keyring was not found."))
       (let-values (((encryption signing)
                     (usable-key-material
                      #:keyring keyring
                      #:key-id (assoc-ref (bwk5-metadata #:sealed sealed)
                                          'key-id)
                      #:encryption-key encryption-key
                      #:signing-key signing-key #:now now)))
         (bwk5-sym-open #:sealed sealed
                        #:encryption-key encryption
                        #:signing-key signing
                        #:enforce-expiry? enforce-expiry? #:now now
                        #:max-age-seconds max-age-seconds
                        #:max-kdf-memory-kib max-kdf-memory-kib
                        #:max-kdf-iterations max-kdf-iterations)))
      ((2)
       (when (or encryption-key signing-key)
         (error
          "open-envelope: this is a BWK5-HYB envelope; give the recipient key pair, not the symmetric keys."))
       (let-values (((public secret)
                     (recipient-key-material
                      #:keyring keyring
                      #:key-id (assoc-ref (bwk5-metadata #:sealed sealed)
                                          'key-id)
                      #:recipient-public-key recipient-public-key
                      #:recipient-secret-key recipient-secret-key
                      #:now now)))
         (unless (and public secret)
           (error
            "open-envelope: opening a BWK5-HYB envelope needs both #:recipient-public-key and #:recipient-secret-key, or a recipient keyring entry."))
         (bwk5-hyb-open #:sealed sealed
                        #:recipient-public-key public
                        #:recipient-secret-key secret
                        #:enforce-expiry? enforce-expiry? #:now now
                        #:max-age-seconds max-age-seconds)))
      (else
       (error
        (format #f "open-envelope: unsupported ~a suite ~a."
                seal-format-version suite))))))

(define* (open-legacy-envelope #:key sealed encryption-key signing-key keyring
                               (enforce-expiry? #t) (now (current-time))
                               max-age-seconds
                               (max-kdf-memory-kib
                                default-open-max-memory-kib)
                               (max-kdf-iterations
                                default-open-max-iterations))
  "Open a BWK3 envelope and return its plaintext string.

   This is the only entry point for the legacy format, and it reads BWK3 only:
   a BWK5 envelope or arbitrary text is refused by the version check before
   anything else is parsed. There is no auto-detection and nothing here retries
   with the current reader.

   The key arguments, the refusal and the freshness rule are the ones
   `open-envelope' documents; the body is the BWK3 Base16 payload, authenticated
   by AES-256-GCM over the BWK3 header."
  (unless sealed
    (error "open-legacy-envelope: The 'sealed' was not found."))
  (let* ((info (parse-legacy-envelope sealed))
         (key-id (assoc-ref info 'key-id))
         (body (assoc-ref info 'body))
         (plaintext
          (call-with-error-handler
           (lambda ()
             (let-values (((encryption signing)
                           (usable-key-material
                            #:keyring keyring #:key-id key-id
                            #:encryption-key encryption-key
                            #:signing-key signing-key #:now now)))
               (open-authenticated-body
                body encryption signing
                #:associated-data
                (string->utf8 (legacy-envelope-header info))
                #:max-memory-kib max-kdf-memory-kib
                #:max-iterations max-kdf-iterations)))
           (lambda (key args) (refuse-unreadable-envelope)))))
    (check-envelope-freshness info enforce-expiry? now max-age-seconds)
    plaintext))

(define* (reseal-envelope #:key sealed encryption-key signing-key keyring
                          recipient-public-key key-id created-at
                          expires-at ttl-seconds (kdf default-kdf)
                          (random-source random-bytes) (now (current-time)))
  "Re-seal a BWK3 envelope as a BWK5 one.

   The plaintext is read through `open-legacy-envelope' with the old keys and
   sealed again with `seal-envelope': BWK5-SYM by default, or BWK5-HYB when
   @var{recipient-public-key} is given. The old key id, creation time and
   expiry are carried over unless @var{key-id}, @var{created-at},
   @var{expires-at} or @var{ttl-seconds} say otherwise, so a migration cannot
   silently make expired data live again.

   The old data is opened even when it has expired, because the default is to
   carry the old expiry into the new envelope; that envelope is then refused
   exactly as the old one was. Give a new @var{expires-at} or @var{ttl-seconds}
   to extend it."
  (let ((metadata (envelope-metadata #:sealed sealed)))
    (unless metadata
      (error "reseal-envelope: not a BWK3 envelope."))
    (let* ((plaintext (open-legacy-envelope #:sealed sealed
                                            #:encryption-key encryption-key
                                            #:signing-key signing-key
                                            #:keyring keyring
                                            #:enforce-expiry? #f
                                            #:now now))
           (new-key-id (or key-id (assoc-ref metadata 'key-id)
                           default-key-id))
           ;; A requested TTL counts from the migration, not from an old
           ;; creation time it may already have outlived; without one, the old
           ;; creation time is kept so the data keeps its age.
           (new-created-at (or created-at
                               (and (not ttl-seconds)
                                    (assoc-ref metadata 'created-at))
                               now))
           (new-expires (cond (expires-at expires-at)
                              (ttl-seconds #f)
                              (else (assoc-ref metadata 'expires-at)))))
      (if recipient-public-key
          (seal-envelope #:plaintext plaintext
                         #:recipient-public-key recipient-public-key
                         #:key-id new-key-id
                         #:created-at new-created-at
                         #:expires-at new-expires
                         #:ttl-seconds ttl-seconds
                         #:random-source random-source)
          (seal-envelope #:plaintext plaintext
                         #:encryption-key encryption-key
                         #:signing-key signing-key
                         #:keyring keyring
                         #:key-id new-key-id
                         #:created-at new-created-at
                         #:expires-at new-expires
                         #:ttl-seconds ttl-seconds
                         #:kdf kdf
                         #:random-source random-source)))))

;; ====== Recipient-key mode ======
;;
;; A token or an object is sealed either with the two symmetric keys, which is
;; BWK3, or to a BWK5-HYB recipient public key. The mode is chosen by which
;; arguments the caller gives, and mixing them is an error rather than a
;; preference: a caller who passes a recipient key and a passphrase holds one
;; belief about what protects the data, and silently honouring the other would
;; make them wrong without telling them.
;;
;; Opening needs both halves of the recipient key, because the fingerprint in
;; the body is what proves the key pair is the one the envelope names.

(define (refuse-mixed-seal-arguments what recipient-public-key encryption-key
                                    signing-key keyring kdf)
  "Raise unless @var{recipient-public-key} is the only sealing mode given."
  (when (or encryption-key signing-key keyring)
    (error
     (format #f "~a: give either #:recipient-public-key or the symmetric keys, not both."
             what)))
  (unless (equal? kdf default-kdf)
    (error
     (format #f "~a: there is no passphrase to derive from when sealing to a recipient key, so #:kdf does not apply."
             what))))

(define (recipient-key-id key-id)
  "Return the key id to record in a BWK5 envelope: @var{key-id} unless the
   caller left the BWK3 default, in which case #f lets the envelope derive the
   readable id from the recipient key's fingerprint."
  (and key-id (not (equal? key-id default-key-id)) key-id))

(define* (unsafe-generate-token #:key encryption-key signing-key keyring
                                (key-id default-key-id)
                                get-owner-details
                                (token-validity-seconds (* 7 24 3600))
                                ttl-seconds expires-at (kdf default-kdf)
                                (now (current-time)) token-id
                                (random-source random-bytes)
                                recipient-public-key)
  "Generates a secure, versioned, authenticated token.

  #:key encryption-key:   The secret key (string) used for AES-256 encryption.
  #:key signing-key:      The signing key (string) used to derive the key of
                          the AES-256-GCM layer that authenticates the token.
  #:key keyring:          Optional alist of key-id -> key entry used to select
                          keys instead of the explicit keys above.
  #:key key-id:           Key identifier embedded in the envelope (default
                          \"default\"). Enables key rotation.
  #:key get-owner-details: A thunk that returns an the owner's details.
  #:key token-validity-seconds: The token's payload lifetime in seconds.
  #:key ttl-seconds:      Optional envelope lifetime in seconds. When given, the
                          sealed envelope records an expiry and `decrypt-token`
                          refuses to open it afterwards (default: no expiry).
  #:key expires-at:       Optional Unix timestamp for the envelope expiry;
                          mutually exclusive with ttl-seconds.
  #:key kdf:              How the AES keys are derived from the two keys. Use
                          @code{'argon2id} for a memory-hard derivation; the
                          default is PBKDF2, which is what older tokens use.
  #:key now:              Unix timestamp to record as the creation time and
                          to compute the expiry from (default: the wall clock).
                          Supplying it makes a token reproducible.
  #:key token-id:         The UUID to record as the token id (default: a fresh
                          random one). Supplying it makes a token reproducible.
  #:key random-source:    A procedure taking a byte count and returning that
                          many bytes; defaults to the CSPRNG. Override it only
                          together with 'now' and 'token-id', and only to
                          reproduce a token exactly: a constant source reuses
                          nonces, which is unsafe for real data.
  #:key recipient-public-key: a 1216-byte BWK5-HYB recipient public key. When
                          given, the token is a BWK5 envelope sealed to it and
                          the symmetric keys and #:kdf must not be supplied.
  #:returns: A versioned, authenticated token string."

  (let* ((owner-details (get-owner-details))
         (owner-id (assoc-ref owner-details
                              'id))
         (current-timestamp now)
         (expiration-timestamp (+ current-timestamp token-validity-seconds))

         (payload `((token-type . bewaking-token) (token-id unquote
                                                            (or token-id
                                                                (generate-string-uuid)))
                    (token-created-at unquote current-timestamp)
                    (token-expires-at unquote expiration-timestamp)
                    (owner-id unquote owner-id)
                    (owner-email unquote
                                 (assoc-ref owner-details
                                            'email))
                    (owner-name unquote
                                (assoc-ref owner-details
                                           'name))
                    (owner-permissions unquote
                                       (assoc-ref owner-details
                                                  'permissions))))
         (_ (unless (token-payload-valid? payload)
              (error "Could not generate token from given payload!")))
         (_ (unless owner-id
              (error
               "generate-token: Owner details from #:get-owner-details must contain an 'id'.")))

         ;; Serialize the payload and Base64-encode it for safe transport.
         (base64-payload (base64-encode (serialize-payload payload))))

    (if recipient-public-key
        ;; BWK5-HYB: the token is sealed to the recipient's public key, and the
        ;; envelope's own header is the associated data.
        (begin
          (refuse-mixed-seal-arguments "generate-token" recipient-public-key
                                       encryption-key signing-key keyring kdf)
          (bwk5-hyb-seal #:plaintext base64-payload
                         #:recipient-public-key recipient-public-key
                         #:key-id (recipient-key-id key-id)
                         #:created-at current-timestamp
                         #:ttl-seconds ttl-seconds #:expires-at expires-at
                         #:random-source random-source))
        ;; BWK5-SYM: the default writer since 2.0. `seal-envelope' resolves
        ;; explicit keys or a keyring entry and seals the payload.
        (seal-envelope #:plaintext base64-payload
                       #:encryption-key encryption-key
                       #:signing-key signing-key
                       #:keyring keyring
                       #:key-id key-id
                       #:created-at current-timestamp
                       #:ttl-seconds ttl-seconds #:expires-at expires-at
                       #:kdf kdf
                       #:random-source random-source))))

(define* (unsafe-decrypt-token #:key token encryption-key signing-key
                               keyring
                               (enforce-expiry? #t) max-age-seconds
                               (max-kdf-memory-kib default-open-max-memory-kib)
                               (max-kdf-iterations default-open-max-iterations)
                               (now (current-time)) (seal-format 'bwk5)
                               recipient-public-key recipient-secret-key)
  "Decodes and validates a secure token created by `generate-token`.

  Tokens carry a version tag, a key id and an authentication tag inside the
  sealed body. The tag is checked *while* the token is opened, so tampering is
  reported explicitly and no plaintext exists before authenticity is
  established. Anything that is not an envelope of the requested format is
  refused.

  All cryptography is performed in this process (see the module
  `(bewaking crypto)`); no external command-line tools are involved.

  #:key token:          The token string to decrypt.
  #:key encryption-key: The key used for the inner AES-256 encryption.
  #:key signing-key:    The key whose derived AES-256-GCM layer authenticates
                        the envelope.
  #:key keyring:        Optional alist of key-id -> key entry. When supplied,
                        keys are selected using the token's own key id.
  #:key seal-format:    @code{'bwk5} (the default) reads the current format;
                        @code{'bwk3} reads the legacy format and only the legacy
                        format, through `open-legacy-envelope'.
  #:key enforce-expiry?: When #t (the default), an envelope whose expiry has
                        passed is rejected.
  #:key max-age-seconds: Optional rotation policy; reject envelopes sealed
                        longer ago than this.
  #:key max-kdf-memory-kib: The largest Argon2id memory cost an incoming token
                        may record (default `default-open-max-memory-kib').
  #:key max-kdf-iterations: The largest recorded Argon2id pass count (default
                        `default-open-max-iterations').
  #:key now:            Current Unix timestamp, for deterministic checks.
  #:key recipient-public-key: the 1216-byte public half of a BWK5-HYB recipient
                        key. With #:recipient-secret-key it opens a BWK5 token,
                        and the symmetric keys must not be supplied.
  #:key recipient-secret-key: the 2432-byte secret half of that key.

  #:returns: A parsed association list representing the token's payload if
             the token is valid and successfully decoded.
             Otherwise, it raises an error."

  (unless token
    (error "decrypt-token: The 'token' was not found."))
  (unless (memq seal-format '(bwk5 bwk3))
    (error "decrypt-token: 'seal-format' must be 'bwk5 or 'bwk3."))
  (when (and (eq? seal-format 'bwk3)
             (or recipient-public-key recipient-secret-key))
    (error
     "decrypt-token: BWK3 data is opened with the symmetric keys, not a recipient key."))
  (unless (or recipient-public-key recipient-secret-key
              keyring encryption-key)
    (error "decrypt-token: The 'encryption-key' was not found."))
  (unless (or recipient-public-key recipient-secret-key
              keyring signing-key)
    (error "decrypt-token: The 'signing-key' was not found."))

  (let* ((decrypted-payload
          (if (eq? seal-format 'bwk3)
              (open-legacy-envelope #:sealed token
                                    #:encryption-key encryption-key
                                    #:signing-key signing-key
                                    #:keyring keyring
                                    #:enforce-expiry? enforce-expiry?
                                    #:max-age-seconds max-age-seconds
                                    #:max-kdf-memory-kib
                                    max-kdf-memory-kib
                                    #:max-kdf-iterations
                                    max-kdf-iterations
                                    #:now now)
              (open-envelope #:sealed token
                             #:encryption-key encryption-key
                             #:signing-key signing-key
                             #:keyring keyring
                             #:recipient-public-key recipient-public-key
                             #:recipient-secret-key recipient-secret-key
                             #:enforce-expiry? enforce-expiry?
                             #:max-age-seconds max-age-seconds
                             #:max-kdf-memory-kib
                             max-kdf-memory-kib
                             #:max-kdf-iterations
                             max-kdf-iterations
                             #:now now)))
         ;; Check if decryption produced any output. An empty string often
         ;; indicates a decryption failure (e.g., wrong key).
         (_ (if (string-null? decrypted-payload)
                (error
                 "decrypt-token: Decryption failed. Is the key or token correct?")))
         ;; Base64-decode the decrypted payload and read it back as data.
         (payload-string (base64-decode decrypted-payload))
         (_ (if (string-null? payload-string)
                (error
                 "decrypt-token: Decryption failed. Is the key or token correct?")))
         (payload (deserialize-payload payload-string)))
    payload))

(define* (decrypt-token #:key token encryption-key signing-key keyring
                        (enforce-expiry? #t) max-age-seconds
                        (max-kdf-memory-kib default-open-max-memory-kib)
                        (max-kdf-iterations default-open-max-iterations)
                        (now (current-time)) (seal-format 'bwk5)
                        recipient-public-key recipient-secret-key)
  "Safely attempts to decrypt a given token.
   This function acts as a wrapper around `unsafe-decrypt-token`,
   catching any errors that occur during the decryption process.

   Args:
     token: The token string to be decrypted.
     encryption-key: The key used for encryption.
     signing-key: The key whose derived AES-256-GCM layer authenticates the
                  envelope.
     keyring: (Optional) alist of key-id -> key entry for key rotation.
     seal-format: (Optional) 'bwk5 (the default) reads the current format;
                  'bwk3 reads the legacy format only.
     enforce-expiry?: (Optional) when #t (the default) expired envelopes are rejected.
     max-age-seconds: (Optional) reject envelopes sealed longer ago than this.
     max-kdf-memory-kib: (Optional) the largest Argon2id memory cost an incoming
                  token may record; the derivation runs before the tag can be
                  checked, so this bounds what a crafted token can cost.
     max-kdf-iterations: (Optional) the largest recorded Argon2id pass count.
     recipient-public-key, recipient-secret-key: (Optional) both halves of a
                 BWK5-HYB recipient key, to open a post-quantum token.

   Returns:
     The decrypted token payload if successful, otherwise `#f`
     (false) and prints an error message to the console."
  (call-with-error-handler
   (lambda ()
     (unsafe-decrypt-token #:token token
                           #:encryption-key encryption-key
                           #:signing-key signing-key
                           #:keyring keyring
                           #:seal-format seal-format
                           #:recipient-public-key recipient-public-key
                           #:recipient-secret-key recipient-secret-key
                           #:enforce-expiry? enforce-expiry?
                           #:max-age-seconds max-age-seconds
                           #:max-kdf-memory-kib max-kdf-memory-kib
                           #:max-kdf-iterations max-kdf-iterations
                           #:now now))
   (lambda (key args)
     (format (current-error-port) "error decrypting token: ~a~%"
             (condition-message key args))
     #f)))

(define* (generate-token #:key encryption-key signing-key keyring (key-id default-key-id)
                         get-owner-details
                         (token-validity-seconds (* 7 24 3600))
                         ttl-seconds expires-at (kdf default-kdf)
                         (now (current-time)) token-id
                         (random-source random-bytes) recipient-public-key)
  "Safely attempts to generate a new token.
   This function wraps `unsafe-generate-token` to gracefully handle
   any potential errors during token creation.

   Args:
     encryption-key: The key to be used for encrypting the token's payload.
     signing-key: The key to be used for signing the token.
     keyring: (Optional) alist of key-id -> key entry for key rotation.
     key-id: (Optional) label embedded in the envelope (default \"default\").
     get-owner-details: A thunk that returns a list of details about the token's owner.
     token-validity-seconds: (Optional) The payload validity duration in seconds.
     ttl-seconds: (Optional) Envelope lifetime in seconds; seals an expiry into the token.
     expires-at: (Optional) Explicit Unix timestamp for the envelope expiry.
     kdf: (Optional) Key-derivation specification; 'pbkdf2 (the default) or
          'argon2id, or an alist of parameters. Recorded in the token itself.
     recipient-public-key: (Optional) a 1216-byte BWK5-HYB public key. Seals a
          post-quantum token to it instead, and refuses the symmetric keys.

   Returns:
     A newly generated token string if successful, otherwise `#f`
     (false) and prints an error message to the console."
  (call-with-error-handler
   (lambda ()
     (unsafe-generate-token #:encryption-key encryption-key
                            #:signing-key signing-key
                            #:keyring keyring
                            #:key-id key-id
                            #:get-owner-details get-owner-details
                            #:token-validity-seconds
                            token-validity-seconds
                            #:ttl-seconds ttl-seconds
                            #:expires-at expires-at
                            #:kdf kdf
                            #:now now
                            #:token-id token-id
                            #:random-source random-source
                            #:recipient-public-key recipient-public-key))
   (lambda (key args)
     (format (current-error-port) "Couldn't generate token: ~a~%"
             (condition-message key args))
     #f)))

(define* (unsafe-encrypt-object #:key payload encryption-key signing-key
                                keyring (key-id default-key-id)
                                ttl-seconds expires-at (kdf default-kdf)
                                created-at (random-source random-bytes)
                                recipient-public-key)
  "Seal an arbitrary Scheme datum (not just a token payload) into a portable,
   versioned, authenticated string. Any value that `write` can serialize is
   supported: alists, lists, vectors, numbers, strings, booleans, etc.

   #:key payload: The Scheme datum to protect.
   #:key encryption-key: The inner AES-256 key (string). Required unless a
                         keyring is supplied.
   #:key signing-key: The key (string) whose derived AES-256-GCM layer
                 authenticates the envelope.
   #:key keyring: Optional alist of key-id -> key entry for key rotation.
   #:key key-id: Key identifier embedded in the envelope (default \"default\").
   #:key ttl-seconds: Optional envelope lifetime in seconds. The envelope then
                 records an expiry and refuses to reopen afterwards.
   #:key expires-at: Optional Unix timestamp for the envelope expiry; mutually
                 exclusive with ttl-seconds.
   #:key kdf: How the AES keys are derived from the two keys: 'pbkdf2 (the
                 default) or 'argon2id, or an alist of parameters as accepted
                 by `kdf-spec`. The choice travels inside the sealed body.
   #:key recipient-public-key: a 1216-byte BWK5-HYB recipient public key. When
                 given, the object is sealed to it and the symmetric keys and
                 #:kdf must not be supplied.
   #:returns: A versioned, authenticated envelope string.

   #:example
     (unsafe-encrypt-object #:payload '((user . \"joe\") (role . admin))
                            #:encryption-key \"...\" #:signing-key \"...\")"
  (unless payload
    (error "encrypt-object: The 'payload' was not found."))
  (unless (or recipient-public-key keyring encryption-key)
    (error "encrypt-object: The 'encryption-key' was not found."))
  (unless (or recipient-public-key keyring signing-key)
    (error "encrypt-object: The 'signing-key' was not found."))
  (if recipient-public-key
      (begin
        (refuse-mixed-seal-arguments "encrypt-object" recipient-public-key
                                     encryption-key signing-key keyring kdf)
        (bwk5-hyb-seal #:plaintext (base64-encode (serialize-payload payload))
                       #:recipient-public-key recipient-public-key
                       #:key-id (recipient-key-id key-id)
                       #:created-at (or created-at (current-time))
                       #:ttl-seconds ttl-seconds #:expires-at expires-at
                       #:random-source random-source))
      ;; BWK5-SYM: the default writer since 2.0.
      (seal-envelope #:plaintext (base64-encode (serialize-payload payload))
                     #:encryption-key encryption-key
                     #:signing-key signing-key
                     #:keyring keyring
                     #:key-id key-id
                     #:created-at (or created-at (current-time))
                     #:ttl-seconds ttl-seconds #:expires-at expires-at
                     #:kdf kdf
                     #:random-source random-source)))

(define* (encrypt-object #:key payload encryption-key signing-key
                         keyring (key-id default-key-id)
                         ttl-seconds expires-at (kdf default-kdf)
                         created-at (random-source random-bytes)
                         recipient-public-key)
  "Safely seal an arbitrary Scheme datum. Wraps `unsafe-encrypt-object`,
   catching errors and returning #f instead of raising.

   See `unsafe-encrypt-object` for the keyword arguments."
  (call-with-error-handler
   (lambda ()
     (unsafe-encrypt-object #:payload payload
                            #:encryption-key encryption-key
                            #:signing-key signing-key
                            #:keyring keyring
                            #:recipient-public-key recipient-public-key
                            #:key-id key-id
                            #:ttl-seconds ttl-seconds
                            #:expires-at expires-at
                            #:kdf kdf
                            #:created-at created-at
                            #:random-source random-source))
   (lambda (key args)
     (format (current-error-port) "Couldn't encrypt object: ~a~%"
             (condition-message key args))
     #f)))

(define* (unsafe-decrypt-object #:key object encryption-key signing-key
                                keyring
                                (enforce-expiry? #t) max-age-seconds
                                (max-kdf-memory-kib default-open-max-memory-kib)
                                (max-kdf-iterations default-open-max-iterations)
                                (now (current-time)) (seal-format 'bwk5)
                                recipient-public-key recipient-secret-key)
  "Reopen a string produced by `unsafe-encrypt-object`, returning the original
   Scheme datum. The envelope's authentication tag is checked as it is opened,
   so tampering is reported explicitly and no plaintext exists before that
   check. Raises an error if the object cannot be decrypted.

   #:key object: The sealed string to decrypt.
   #:key encryption-key: The inner AES-256 key (string).
   #:key signing-key: The key whose derived AES-256-GCM layer authenticates the
                 envelope.
   #:key keyring: Optional alist of key-id -> key entry. When supplied, keys
                 are selected using the sealed data's own key id.
   #:key seal-format: 'bwk5 (the default) reads the current format; 'bwk3 reads
                 the legacy format and only the legacy format.
   #:key enforce-expiry?: When #t (the default), an object whose envelope expiry
                 has passed is rejected.
   #:key max-age-seconds: Optional rotation policy; reject objects sealed longer
                 ago than this.
   #:key max-kdf-memory-kib: The largest Argon2id memory cost the sealed data
                 may record and still be opened (default
                 `default-open-max-memory-kib').
   #:key max-kdf-iterations: The largest recorded Argon2id pass count (default
                 `default-open-max-iterations').
   #:key now: Current Unix timestamp, for deterministic checks.
   #:key recipient-public-key, recipient-secret-key: both halves of a BWK5-HYB
                 recipient key, to open an object sealed to it.
   #:returns: The original Scheme datum."
  (unless object
    (error "decrypt-object: The 'object' was not found."))
  (unless (memq seal-format '(bwk5 bwk3))
    (error "decrypt-object: 'seal-format' must be 'bwk5 or 'bwk3."))
  (when (and (eq? seal-format 'bwk3)
             (or recipient-public-key recipient-secret-key))
    (error
     "decrypt-object: BWK3 data is opened with the symmetric keys, not a recipient key."))
  (unless (or recipient-public-key recipient-secret-key
              keyring encryption-key)
    (error "decrypt-object: The 'encryption-key' was not found."))
  (unless (or recipient-public-key recipient-secret-key
              keyring signing-key)
    (error "decrypt-object: The 'signing-key' was not found."))
  (let* ((decrypted-payload
          (if (eq? seal-format 'bwk3)
              (open-legacy-envelope #:sealed object
                                    #:encryption-key encryption-key
                                    #:signing-key signing-key
                                    #:keyring keyring
                                    #:enforce-expiry? enforce-expiry?
                                    #:max-age-seconds max-age-seconds
                                    #:max-kdf-memory-kib
                                    max-kdf-memory-kib
                                    #:max-kdf-iterations
                                    max-kdf-iterations
                                    #:now now)
              (open-envelope #:sealed object
                             #:encryption-key encryption-key
                             #:signing-key signing-key
                             #:keyring keyring
                             #:recipient-public-key recipient-public-key
                             #:recipient-secret-key recipient-secret-key
                             #:enforce-expiry? enforce-expiry?
                             #:max-age-seconds max-age-seconds
                             #:max-kdf-memory-kib
                             max-kdf-memory-kib
                             #:max-kdf-iterations
                             max-kdf-iterations
                             #:now now)))
         (_ (if (string-null? decrypted-payload)
                (error
                 "decrypt-object: Decryption failed. Is the key or object correct?")))
         (payload-string (base64-decode decrypted-payload))
         (_ (if (string-null? payload-string)
                (error
                 "decrypt-object: Decryption failed. Is the key or object correct?")))
         (payload (deserialize-payload payload-string)))
    (if (eof-object? payload)
        (error "decrypt-object: Decrypted content was not a readable Scheme datum.")
        payload)))

(define* (decrypt-object #:key object encryption-key signing-key
                         keyring
                         (enforce-expiry? #t) max-age-seconds
                         (max-kdf-memory-kib default-open-max-memory-kib)
                         (max-kdf-iterations default-open-max-iterations)
                         (now (current-time)) (seal-format 'bwk5)
                         recipient-public-key recipient-secret-key)
  "Safely reopen a string produced by `encrypt-object`. Wraps
   `unsafe-decrypt-object`, catching errors and returning #f instead of raising.

   See `unsafe-decrypt-object` for the keyword arguments."
  (call-with-error-handler
   (lambda ()
     (unsafe-decrypt-object #:object object
                            #:encryption-key encryption-key
                            #:signing-key signing-key
                            #:keyring keyring
                            #:seal-format seal-format
                            #:recipient-public-key recipient-public-key
                            #:recipient-secret-key recipient-secret-key
                            #:enforce-expiry? enforce-expiry?
                            #:max-age-seconds max-age-seconds
                            #:max-kdf-memory-kib max-kdf-memory-kib
                            #:max-kdf-iterations max-kdf-iterations
                            #:now now))
   (lambda (key args)
     (format (current-error-port) "error decrypting object: ~a~%"
             (condition-message key args))
     #f)))

;; ====== Sealed files ======
;;
;; The on-disk form is a header line naming the file, then one line holding the
;; envelope:
;;
;;   bewaking-sealed 1
;;   BWK3.<key-id>.<created-at>.<expires-at>.<body>
;;
;; The envelope is Base16, so it cannot contain whitespace: one line is enough,
;; and there is nothing to wrap, indent or continue. The writer ends the file
;; with exactly one newline, and the reader ignores trailing whitespace and a
;; missing final newline, so an editor that adds or drops one has not changed
;; the file. Nothing is guessed at: a file without the header, or with another
;; version, is refused rather than read as an envelope.

(define sealed-file-magic
  "bewaking-sealed")

(define sealed-file-format-version
  "1")

(define (strip-trailing-whitespace value)
  "Return @var{value} without its trailing whitespace."
  (let loop ((end (string-length value)))
    (if (and (> end 0)
             (char-set-contains? char-set:whitespace
                                 (string-ref value (- end 1))))
        (loop (- end 1))
        (substring value 0 end))))

(define (sealed-file-header)
  "Return the header line of a sealed file: the magic word and the version."
  (format #f "~a ~a" sealed-file-magic sealed-file-format-version))

(define* (sealed-file-text #:key sealed)
  "Return the text of the on-disk sealed file that holds @var{sealed}, ready to
   be written to a file as it is.

   The text is the header line, the envelope, and one final newline. Raises an
   error when @var{sealed} is not a bewaking envelope, so a file that claims to
   be sealed always holds one.

   #:example
     (call-with-output-file \"secrets.sealed\"
       (lambda (port)
         (display (sealed-file-text #:sealed sealed) port)))"
  (unless (sealed-envelope? sealed)
    (error "sealed-file-text: the value to write is not a bewaking envelope."))
  (format #f "~a~%~a~%" (sealed-file-header) sealed))

(define* (sealed-file-envelope #:key text)
  "Return the envelope held by @var{text}, the contents of an on-disk sealed
   file as `sealed-file-text' writes them.

   Trailing whitespace and a missing final newline are ignored, and carriage
   returns are accepted, so how an editor left the last line does not matter.
   Anything that is not exactly a header and one body raises an error: a bare
   envelope, a plaintext datum, an unknown file version and trailing junk are
   all refused rather than guessed at.

   #:example
     (call-with-input-file \"secrets.sealed\"
       (lambda (port)
         (open-envelope #:sealed (sealed-file-envelope
                                  #:text (get-string-all port))
                        #:encryption-key encryption-key
                        #:signing-key signing-key)))"
  (unless (string? text)
    (error "sealed-file-envelope: The 'text' was not found."))
  (let ((lines (string-split (strip-trailing-whitespace text) #\newline)))
    (unless (and (= 2 (length lines))
                 (string=? (strip-trailing-whitespace (car lines))
                           (sealed-file-header)))
      (error
       (format #f
               "bewaking: not a sealed file (expected a '~a' header and one body line)."
               (sealed-file-header))))
    (list-ref lines 1)))

(define* (has-needed-permissions? #:key needed present)
  "Check if needed permissions are a subset of the present (existing) permissions."
  (lset<= equal? needed present))

(define* (token-remaining-seconds #:key token)
  "Return the number of seconds left before the token expires.

   The value is positive while the token is still valid, zero at the exact
   expiry instant, and negative once the token has expired. Raises an error
   when @code{token-expires-at} is missing or is not a number.

   #:key token: A decrypted token payload (association list)."
  (let ((expiration-timestamp (assoc-ref token
                                         'token-expires-at)))
    (unless (and expiration-timestamp
                 (number? expiration-timestamp))
      (error
       "token-remaining-seconds: Token is invalid. Missing or malformed 'token-expires-at'"))
    (- expiration-timestamp (current-time))))

(define* (is-token-expired? #:key token)
  "Return #t when the token's @code{token-expires-at} timestamp is in the past,
   and #f while the token is still valid. Raises an error when the payload is
   missing a well-formed @code{token-expires-at} field.

   #:key token: A decrypted token payload (association list).

   #:example
     (is-token-expired? #:token (decrypt-token #:token t
                                               #:encryption-key k1
                                               #:signing-key k2))"
  (let ((expiration-timestamp (assoc-ref token
                                         'token-expires-at)))
    (unless (and expiration-timestamp
                 (number? expiration-timestamp))
      (error
       "is-token-expired?: Token is invalid. Missing or malformed 'token-expires-at'"))

    (> (current-time) expiration-timestamp)))

(define* (token-valid? #:key token)
  "Return #t when the decrypted token payload is structurally valid
   (`token-payload-valid?`) and has not expired yet (`is-token-expired?`).

   #:key token: A decrypted token payload (association list)."
  (and (token-payload-valid? token)
       (not (is-token-expired? #:token token))))
