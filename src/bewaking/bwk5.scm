;; bewaking
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; BWK5-HYB: the hybrid post-quantum envelope designed in docs/bwk5.org, where
;; the layout below is specified byte by byte.
;;
;; A sender needs no shared secret. It encapsulates to the recipient's X25519 +
;; ML-KEM-768 public key, mixes the two shared secrets with HKDF-SHA256 over a
;; transcript that binds the header, the fingerprint and both KEM shares, and
;; derives four values: an inner AES-256-CBC key and IV, an outer AES-256-GCM
;; key, and a key-commitment MAC. The payload travels inside an AES-256-CBC
;; inner seal, three garbling stages and an AES-256-GCM outer seal, and the body
;; is written as unpadded Base64url behind a five-field header:
;;
;;     BWK5.<key-id>.<created-at>.<expires-at>.<body>
;;
;; ```mermaid
;; %%{init: {"theme": "base", "themeVariables": {"fontFamily": "\"DejaVu Sans Mono\", ui-monospace, monospace", "lineColor": "#39ff88", "edgeLabelBackground": "#0a1114", "primaryTextColor": "#d6ffe9"}}}%%
;; flowchart LR
;;   recipient["recipient public key<br/>ML-KEM-768 || X25519"] --> kem["encapsulate<br/>shared secret"]
;;   kem --> hkdf["HKDF-SHA256<br/>transcript + salt"]
;;   hkdf --> inner["AES-256-CBC<br/>k_inner, iv_inner"]
;;   hkdf --> outer["AES-256-GCM<br/>k_outer"]
;;   hkdf --> commit["key commitment<br/>HMAC-SHA256"]
;;   header["header<br/>BWK5 · key-id · stamps"] --> hkdf
;;   payload["plaintext"] --> g1["g1"] --> inner
;;   inner --> g2["g2 · Base64"] --> outer
;;   commit --> outer
;;   outer --> g3["g3 · Base64url"] --> envelope["BWK5 envelope"]
;;   classDef step fill:#0b1a14,stroke:#39ff88,color:#affcd4,stroke-width:1.6px
;;   classDef head fill:#06171c,stroke:#22d3ee,color:#a8f1ff,stroke-width:1.4px
;;   classDef out fill:#0f1b10,stroke:#39ff88,color:#39ff88,stroke-width:2.2px
;;   class inner,outer,g1,g2,g3,hkdf,commit step
;;   class header,recipient head
;;   class envelope out
;; ```
;;
;; What this is not. There is no sender authentication: anybody holding the
;; public key can seal an envelope, so the recipient learns that the envelope is
;; for them and nothing about who made it. There is no forward secrecy against
;; compromise of the recipient's secret key: a thief who takes that key opens
;; every envelope sealed to it, including old ones. Both are properties of a
;; sealed-storage design, not defects, and a deployment that needs something
;; else needs a different suite.
;;
;;; Code:

(define-module (bewaking bwk5)
  #:use-module (ice-9 format)
  #:use-module (rnrs bytevectors)
  #:use-module (bewaking crypto)
  #:export (bwk5-envelope?
            bwk5-fingerprint
            bwk5-metadata
            bwk5-hyb-seal
            bwk5-hyb-open
            bwk5-key-id
            bwk5-key-text
            bwk5-public-key-text
            bwk5-parse-key-text
            bwk5-ml-kem-half-matches?))

;; ====== Layout ======
;;
;; The lengths below are derived from the primitives wherever a primitive knows
;; them, so a change in one cannot leave a stale constant behind. The raw body
;; is, in order:
;;
;;     suite(1) flags(1) fingerprint(16) mlkem_ciphertext(1088)
;;     x25519_public(32) commitment(16) nonce(12) ciphertext(n) tag(16)

(define bwk5-version
  "BWK5")

(define bwk5-hyb-suite
  2)

(define bwk5-flags
  0)

(define bwk5-fingerprint-length
  16)

(define bwk5-commitment-length
  16)

(define bwk5-key-length
  32)

(define bwk5-no-expiry
  "-")

(define bwk5-inner-magic
  "BWK5i")

(define bwk5-inner-version
  1)

(define bwk5-hyb-prefix-length
  (+ 1 1
     bwk5-fingerprint-length
     ml-kem-768-ciphertext-length
     x25519-public-key-length
     bwk5-commitment-length
     gcm-nonce-length))

(define bwk5-hyb-minimum-body-length
  (+ bwk5-hyb-prefix-length gcm-tag-length))

;; The one answer every cryptographic failure gives. The fingerprint and the
;; header travel in the clear, so anybody can put any key id in an envelope and
;; watch how the attempt is refused. If a wrong key, a mismatched fingerprint, a
;; bad commitment and altered data each answered differently, the refusal itself
;; would tell an attacker which of those they got right. Structural damage -- an
;; unknown suite, a non-zero flags byte, a body that cannot be the right length
;; -- is refused separately, before any key is used, because those answers say
;; nothing about a key.
(define bwk5-refusal-message
  "bewaking: the BWK5 envelope could not be opened: unknown or wrong key, or the data was altered.")

(define (refuse)
  "Raise the one refusal every cryptographic failure gets."
  (error bwk5-refusal-message))

(define (with-bwk5-refusal thunk)
  "Call @var{thunk}, turning any ordinary failure into `bwk5-refusal-message'.

   This is what keeps the refusal uniform: a decapsulation failure, a bad
   commitment, a wrong tag, a padding error and an inner-seal mismatch all leave
   through here, so they cannot be told apart by their message, and no plaintext
   exists before the tag has verified. A programming error inside @var{thunk}
   leaves through here too, indistinguishable from an attack; the round-trip
   tests are what catch those, which is the price of not being able to tell an
   attacker's malformed input from a mistake of ours."
  (call-with-error-handler thunk (lambda (key args) (refuse))))

;; ====== Header ======

(define bwk5-key-id-maximum-length
  ;; The header is authenticated as bytes, so an unbounded label would let a
  ;; token grow for free; 128 bytes is what the design allows.
  128)

(define (valid-key-id? key-id)
  "Return #t when @var{key-id} is a non-empty label of at most 128 bytes without
   dots, whitespace or control characters, so that it can be embedded in the
   dot-separated envelope header, rebuilt from the parsed fields byte for byte,
   and written to a log without escaping."
  (and (string? key-id)
       (> (string-length key-id) 0)
       (<= (string-length key-id) bwk5-key-id-maximum-length)
       (not (string-contains key-id "."))
       (not (string-any (lambda (c)
                          (or (char-set-contains? char-set:whitespace c)
                              (char-set-contains? char-set:iso-control c)))
                        key-id))))

(define (parse-envelope sealed)
  "Parse the BWK5 envelope @var{sealed} into an alist with @code{version},
   @code{key-id}, @code{created-at}, @code{expires-at} and @code{body}.

   Raises an error when the value is not a BWK5 envelope or its structure is
   malformed. The body is not decoded here: that is the opener's job, and doing
   it later keeps this parser usable for metadata that needs no key."
  (unless (and (string? sealed)
               (string-prefix? (string-append bwk5-version ".") sealed))
    (error (format #f "bewaking: not a ~a envelope." bwk5-version)))
  (let ((parts (string-split sealed #\.)))
    (unless (= (length parts) 5)
      (error (format #f "bewaking: malformed ~a envelope" bwk5-version)))
    (unless (valid-key-id? (list-ref parts 1))
      (error (format #f "bewaking: malformed ~a envelope (key-id)" bwk5-version)))
    (let* ((raw-created-at (list-ref parts 2))
           (created-at (string->number raw-created-at))
           (raw-expires-at (list-ref parts 3)))
      ;; The stamp must be spelled the one way this library writes it. The
      ;; header bytes are authenticated as they appear, and the opener rebuilds
      ;; them from these numbers, so `+1000', `01000' and `1000' would otherwise
      ;; be three spellings of one envelope that all open - and a deny-list or a
      ;; single-use table keyed on the envelope string would miss two of them.
      (unless (and (exact-integer? created-at)
                   (string=? raw-created-at (number->string created-at)))
        (error
         (format #f "bewaking: malformed ~a envelope (created-at)" bwk5-version)))
      (unless (or (string=? raw-expires-at bwk5-no-expiry)
                  (and (exact-integer? (string->number raw-expires-at))
                       (string=? raw-expires-at
                                 (number->string
                                  (string->number raw-expires-at)))))
        (error
         (format #f "bewaking: malformed ~a envelope (expires-at)" bwk5-version)))
      (list (cons 'version bwk5-version)
            (cons 'key-id (list-ref parts 1))
            (cons 'created-at created-at)
            (cons 'expires-at (if (string=? raw-expires-at bwk5-no-expiry)
                                  #f
                                  (string->number raw-expires-at)))
            (cons 'body (list-ref parts 4))))))

(define (envelope-header info)
  "Build the part of an envelope that precedes its body, from a parsed envelope
   alist. Its bytes are the first half of the associated data the outer tag
   covers, so rebuilding it from the parsed values is what binds the metadata to
   the body."
  (format #f "~a.~a.~a.~a"
          bwk5-version
          (assoc-ref info 'key-id)
          (assoc-ref info 'created-at)
          (or (assoc-ref info 'expires-at) bwk5-no-expiry)))

(define (bwk5-envelope? sealed)
  "Return #t when @var{sealed} is a well-formed BWK5 envelope."
  (and (string? sealed)
       (string-prefix? (string-append bwk5-version ".") sealed)
       (call-with-error-handler
        (lambda () (parse-envelope sealed) #t)
        (lambda (key args) #f))
       #t))

(define* (bwk5-metadata #:key sealed)
  "Return an alist of the envelope metadata that needs no key:
   @code{version}, @code{key-id}, @code{created-at} and @code{expires-at}
   (#f when the envelope never expires), or #f when @var{sealed} is not a
   well-formed BWK5 envelope.

   This is an audit helper, and its result is a *claim*: the metadata is only
   trustworthy once `bwk5-hyb-open' has accepted the tag. Log it; do not decide
   with it."
  (and sealed
       (bwk5-envelope? sealed)
       (call-with-error-handler
        (lambda ()
          (let ((info (parse-envelope sealed)))
            (list (cons 'version (assoc-ref info 'version))
                  (cons 'key-id (assoc-ref info 'key-id))
                  (cons 'created-at (assoc-ref info 'created-at))
                  (cons 'expires-at (assoc-ref info 'expires-at)))))
        (lambda (key args) #f))))

;; ====== Fingerprint and key id ======

(define (bwk5-fingerprint recipient-public-key)
  "Return the 16-byte fingerprint of @var{recipient-public-key}: the first 128
   bits of its SHA-256.

   The body carries it and the opener re-computes it from the key it was given,
   so a key pair that does not match the envelope is refused before its
   decapsulation result could be used. 128 bits is the accidental- and
   targeted-collision bound; it is not a secret."
  (unless (bytevector? recipient-public-key)
    (error "bewaking: bwk5-fingerprint expects a bytevector public key."))
  (bytevector-slice (sha256-bytes recipient-public-key) 0 bwk5-fingerprint-length))

(define (bwk5-key-id fingerprint)
  "Return a readable key id derived from @var{fingerprint}: =pq-= followed by
   its first eight bytes in hex, for example =pq-9f2c1a7b4e0d3c58=.

   The id is a label, not a security boundary; the fingerprint inside the
   authenticated body is what binds the key."
  (string-append "pq-" (substring (bytes->base16 fingerprint) 0 16)))

;; ====== Key schedule ======

(define key-schedule-salt-label
  (string->utf8 "bewaking/BWK5/HYB/v1/salt"))

(define key-schedule-keys-label
  (string->utf8 "bewaking/BWK5/HYB/v1/keys"))

(define key-schedule-commit-label
  (string->utf8 "bewaking/BWK5/HYB/v1/commit"))

(define (hyb-key-material shared-secret transcript kem-material)
  "Return four values: the inner AES-256-CBC key, the inner IV, the outer
   AES-256-GCM key and the 16-byte key commitment, for the 64-byte hybrid
   @var{shared-secret}, the @var{transcript} and the KEM material
   (ML-KEM ciphertext followed by the X25519 ephemeral public key).

   The salt mixes both KEM shares and the transcript binds the header, the
   fingerprint and that material, so a body moved under another header, another
   key id or another recipient derives different keys and fails at the tag. The
   two expansions use the same pseudorandom key under different labels, which is
   domain separation: knowing one output does not reveal the other."
  (let* ((mlkem-ciphertext (bytevector-slice kem-material 0
                                             ml-kem-768-ciphertext-length))
         (x25519-public (bytevector-slice kem-material
                                          ml-kem-768-ciphertext-length
                                          bwk5-hybrid-ciphertext-length))
         (salt (sha256-bytes (bytes-concatenate key-schedule-salt-label
                                                mlkem-ciphertext
                                                x25519-public)))
         (prk (hkdf-sha256-extract salt shared-secret))
         (okm (hkdf-sha256-expand
               prk
               (bytes-concatenate key-schedule-keys-label transcript)
               (+ bwk5-key-length iv-length bwk5-key-length)))
         (commit-key (hkdf-sha256-expand
                      prk
                      (bytes-concatenate key-schedule-commit-label transcript)
                      bwk5-key-length))
         (commitment (bytevector-slice (hmac-sha256-bytes commit-key transcript)
                                       0 bwk5-commitment-length)))
    (values (bytevector-slice okm 0 bwk5-key-length)
            (bytevector-slice okm bwk5-key-length
                              (+ bwk5-key-length iv-length))
            (bytevector-slice okm (+ bwk5-key-length iv-length)
                              (+ bwk5-key-length iv-length bwk5-key-length))
            commitment)))

;; ====== Inner seal ======

(define (inner-seal plaintext k-inner iv-inner)
  "Return the raw inner seal for @var{plaintext}: the magic, the inner version,
   the IV, then the g1-garbled payload under AES-256-CBC with PKCS#7 padding.

   The IV is derived from the KEM secret and stored as well, so a future inner
   version can change the derivation without guessing what an old envelope
   used. The magic and the version are a format check, not a security boundary:
   the outer tag already authenticates them."
  (bytes-concatenate (string->utf8 bwk5-inner-magic)
                     (make-bytevector 1 bwk5-inner-version)
                     iv-inner
                     (aes-256-cbc-encrypt
                      k-inner iv-inner
                      (pkcs7-pad (string->utf8 (string-garble plaintext))))))

(define (inner-open inner k-inner iv-inner)
  "Reverse `inner-seal', returning the payload string.

   @var{iv-inner} is the IV the key schedule derived. The inner seal stores its
   own copy, and the format says the two MUST be equal: storing it keeps the
   inner format self-describing, but a reader that used a different stored IV
   would be opening a shape the sealer never wrote. The outer tag already
   authenticates the stored value, so this check is a conformance check rather
   than a security boundary."
  (let* ((magic-length (string-length bwk5-inner-magic))
         (iv-start (+ magic-length 1))
         (iv-end (+ iv-start iv-length)))
    (unless (>= (bytevector-length inner) iv-end)
      (error "bewaking: malformed BWK5 envelope (inner seal)"))
    (unless (string=? (utf8->string (bytevector-slice inner 0 magic-length))
                      bwk5-inner-magic)
      (error "bewaking: malformed BWK5 envelope (inner magic)"))
    (unless (= (bytevector-u8-ref inner magic-length) bwk5-inner-version)
      (error "bewaking: malformed BWK5 envelope (inner version)"))
    (let ((iv (bytevector-slice inner iv-start iv-end)))
      (unless (constant-time-equal? iv iv-inner)
        (error "bewaking: malformed BWK5 envelope (inner iv)"))
      (let ((padded (aes-256-cbc-decrypt
                     k-inner iv
                     (bytevector-slice inner iv-end
                                       (bytevector-length inner)))))
        (string-ungarble (utf8->string (pkcs7-unpad padded)))))))

;; ====== Seal and open ======

(define* (bwk5-hyb-seal #:key plaintext recipient-public-key key-id
                        (created-at (current-time)) expires-at ttl-seconds
                        (random-source random-bytes))
  "Seal @var{plaintext} into a BWK5-HYB envelope addressed to
   @var{recipient-public-key}.

   #:args
     plaintext: the string to seal. It is garbled, sealed with AES-256-CBC and
                then with AES-256-GCM; it never appears in the envelope.
     recipient-public-key: the 1216-byte BWK5-HYB public key, ML-KEM-768
                encapsulation key followed by the X25519 public key.

   #:returns
     The envelope, @code{BWK5.<key-id>.<created-at>.<expires-at>.<body>}, with
     the body as unpadded Base64url.

   #:key key-id: the label to record; defaults to =pq-= plus the first eight
              bytes of the key's fingerprint in hex.
   #:key created-at: the Unix timestamp to record (default: now).
   #:key expires-at: the Unix timestamp after which opening is refused.
   #:key ttl-seconds: convenience; @var{created-at} plus this many seconds.
              Give at most one of @var{expires-at} and @var{ttl-seconds}.
   #:key random-source: a procedure taking a byte count and returning that many
              bytes, supplying the GCM nonce. Override it only to reproduce an
              envelope exactly: a constant source reuses nonces, which is unsafe
              for real data. The KEM draws its own randomness, so a sealed
              envelope is never reproducible from this hook alone.

   #:example
     (bwk5-hyb-seal #:plaintext \"a secret\"
                    #:recipient-public-key public-key
                    #:ttl-seconds (* 24 3600))"
  (unless (string? plaintext)
    (error "bwk5-hyb-seal: The 'plaintext' must be a string."))
  (unless (and (bytevector? recipient-public-key)
               (= (bytevector-length recipient-public-key)
                  bwk5-hybrid-public-key-length))
    (error
     (format #f "bwk5-hyb-seal: The 'recipient-public-key' must be the ~a-byte BWK5-HYB public key."
             bwk5-hybrid-public-key-length)))
  (when (and key-id (not (valid-key-id? key-id)))
    (error
     "bwk5-hyb-seal: The 'key-id' must be a non-empty label without dots or whitespace."))
  (when (and expires-at ttl-seconds)
    (error "bwk5-hyb-seal: give either 'expires-at' or 'ttl-seconds', not both."))
  (unless (exact-integer? created-at)
    (error "bwk5-hyb-seal: The 'created-at' must be an integer timestamp."))
  (when (and expires-at (not (exact-integer? expires-at)))
    (error "bwk5-hyb-seal: The 'expires-at' must be an integer timestamp."))
  (when (and ttl-seconds (not (exact-integer? ttl-seconds)))
    (error
     "bwk5-hyb-seal: The 'ttl-seconds' must be an integer number of seconds."))
  (let* ((fingerprint (bwk5-fingerprint recipient-public-key))
         (effective-expires (cond (expires-at expires-at)
                                  (ttl-seconds (+ created-at ttl-seconds))
                                  (else #f)))
         ;; The header is built first because its bytes are the first half of
         ;; the associated data the outer tag covers.
         (header (format #f "~a.~a.~a.~a"
                         bwk5-version
                         (or key-id (bwk5-key-id fingerprint))
                         created-at
                         (or effective-expires bwk5-no-expiry))))
    (call-with-values
        (lambda () (bwk5-hybrid-encapsulate recipient-public-key))
      (lambda (kem-material shared-secret)
        (let* ((kem-prefix (bytes-concatenate
                            (make-bytevector 1 bwk5-hyb-suite)
                            (make-bytevector 1 bwk5-flags)
                            fingerprint
                            (bytevector-slice kem-material 0
                                              ml-kem-768-ciphertext-length)
                            (bytevector-slice kem-material
                                              ml-kem-768-ciphertext-length
                                              bwk5-hybrid-ciphertext-length)))
               (transcript (bytes-concatenate (string->utf8 header)
                                              kem-prefix)))
          (call-with-values
              (lambda ()
                (hyb-key-material shared-secret transcript kem-material))
            (lambda (k-inner iv-inner k-outer commitment)
              (let* ((nonce (random-source gcm-nonce-length))
                     (inner-text
                      (string->utf8
                       (string-garble-2
                        (bytes->base64 (inner-seal plaintext k-inner
                                                   iv-inner)))))
                     ;; Associated data is the header and every body byte that
                     ;; precedes the ciphertext, so the tag covers the suite, the
                     ;; flags, the fingerprint, the KEM material, the commitment
                     ;; and the nonce as well as the payload.
                     (associated-data (bytes-concatenate transcript commitment
                                                         nonce))
                     (sealed-body (aes-256-gcm-encrypt k-outer nonce inner-text
                                                       associated-data))
                     (raw-body (bytes-concatenate kem-prefix commitment nonce
                                                  sealed-body)))
                (format #f "~a.~a" header
                        (string-garble-3 (bytes->base64url raw-body)))))))))))

(define (check-freshness info enforce-expiry? now max-age-seconds)
  "Raise an error when the envelope described by @var{info} has expired or is
   older than @var{max-age-seconds}.

   Only call this once the tag has verified: it acts on metadata that is only
   trustworthy after that, and expiry is deliberately the one distinguishable
   answer, because it is only reachable by someone who could already open the
   envelope."
  (let ((expires-at (assoc-ref info 'expires-at))
        (created-at (assoc-ref info 'created-at))
        (key-id (assoc-ref info 'key-id)))
    (when (and enforce-expiry? expires-at (> now expires-at))
      (error
       (format #f "bewaking: the sealed data expired at ~a (key '~a')."
               expires-at key-id)))
    (when (and max-age-seconds created-at
               (> (- now created-at) max-age-seconds))
      (error
       (format #f "bewaking: the sealed data was created at ~a, older than the allowed maximum age of ~a seconds."
               created-at max-age-seconds)))))

(define* (bwk5-hyb-open #:key sealed recipient-public-key recipient-secret-key
                        (enforce-expiry? #t) (now (current-time))
                        max-age-seconds)
  "Open the BWK5-HYB envelope @var{sealed} and return its plaintext.

   #:args
     sealed: the envelope string.
     recipient-public-key: the 1216-byte public half of the recipient key. It is
                needed -- and checked -- because the fingerprint in the body
                binds the envelope to one key.
     recipient-secret-key: the 2432-byte secret half, which decapsulates.

   #:returns
     The plaintext string.

   #:key enforce-expiry?: when #t (the default), an envelope whose recorded
              expiry has passed is refused. The check runs only after the tag
              has verified.
   #:key now: the Unix timestamp to compare with (default: now).
   #:key max-age-seconds: refuse data older than this even if it has not
              expired.

   #:example
     (bwk5-hyb-open #:sealed sealed
                    #:recipient-public-key public-key
                    #:recipient-secret-key secret-key)

   Every cryptographic failure -- a wrong secret key, a public half that does
   not match the body, an altered header, an altered KEM share, a bad
   commitment, an altered nonce or tag, a padding error -- raises the same
   message, and no plaintext exists before the outer tag has verified."
  (unless (string? sealed)
    (error "bwk5-hyb-open: The 'sealed' must be a string."))
  (unless (and (bytevector? recipient-public-key)
               (= (bytevector-length recipient-public-key)
                  bwk5-hybrid-public-key-length))
    (error
     (format #f "bwk5-hyb-open: opening needs the ~a-byte public half of the recipient key, for the fingerprint check."
             bwk5-hybrid-public-key-length)))
  (unless (and (bytevector? recipient-secret-key)
               (= (bytevector-length recipient-secret-key)
                  bwk5-hybrid-secret-key-length))
    (error
     (format #f "bwk5-hyb-open: opening needs the ~a-byte secret half of the recipient key."
             bwk5-hybrid-secret-key-length)))
  (let* ((info (parse-envelope sealed))
         (header (envelope-header info))
         (raw-body (base64url->bytes
                    (string-ungarble-3 (assoc-ref info 'body)))))
    (unless (>= (bytevector-length raw-body) bwk5-hyb-minimum-body-length)
      (error
       (format #f "bewaking: malformed ~a envelope (body too short)" bwk5-version)))
    (let ((suite (bytevector-u8-ref raw-body 0))
          (flags (bytevector-u8-ref raw-body 1)))
      (unless (= suite bwk5-hyb-suite)
        (error
         (format #f "bewaking: unsupported ~a suite ~a (this build reads BWK5-HYB only)."
                 bwk5-version suite)))
      (unless (= flags bwk5-flags)
        (error (format #f "bewaking: malformed ~a envelope (flags)" bwk5-version))))
    (let* ((fingerprint-start 2)
           (kem-start (+ fingerprint-start bwk5-fingerprint-length))
           (commitment-start (+ kem-start bwk5-hybrid-ciphertext-length))
           (nonce-start (+ commitment-start bwk5-commitment-length))
           (ciphertext-start (+ nonce-start gcm-nonce-length))
           (fingerprint (bytevector-slice raw-body fingerprint-start kem-start))
           (kem-material (bytevector-slice raw-body kem-start commitment-start))
           (commitment (bytevector-slice raw-body commitment-start nonce-start))
           (nonce (bytevector-slice raw-body nonce-start ciphertext-start))
           (sealed-body (bytevector-slice raw-body ciphertext-start
                                          (bytevector-length raw-body)))
           (transcript (bytes-concatenate
                        (string->utf8 header)
                        (bytevector-slice raw-body 0 commitment-start)))
           (associated-data (bytes-concatenate transcript commitment nonce)))
      (let ((plaintext
             (with-bwk5-refusal
              (lambda ()
                (call-with-values
                    (lambda ()
                      (bwk5-hybrid-decapsulate recipient-secret-key
                                               kem-material))
                  (lambda (shared-secret)
                    (call-with-values
                        (lambda ()
                          (hyb-key-material shared-secret transcript
                                            kem-material))
                      (lambda (k-inner iv-inner k-outer expected-commitment)
                        ;; The fingerprint binds the key pair the caller
                        ;; supplied to the body, and the commitment proves the
                        ;; body commits to one recipient key. Both are compared
                        ;; in constant time and both failures are the one
                        ;; refusal. The fingerprint is checked here, after
                        ;; decapsulation, on purpose: a public half that does
                        ;; not match then costs the same work as a wrong secret
                        ;; key, which is what keeps the refusal uniform.
                        (unless (and (constant-time-equal?
                                      commitment expected-commitment)
                                     (constant-time-equal?
                                      fingerprint
                                      (bwk5-fingerprint
                                       recipient-public-key)))
                          (refuse))
                        (let* ((inner-text
                                (utf8->string
                                 (aes-256-gcm-decrypt k-outer nonce
                                                      sealed-body
                                                      associated-data)))
                               (inner (base64->bytes
                                       (string-ungarble-2 inner-text))))
                          (inner-open inner k-inner iv-inner))))))))))
        ;; Expiry is enforced only now, outside the refusal wrapper: the tag has
        ;; verified, so this is the one answer that is allowed to differ. It
        ;; says nothing an attacker could not already read from the clear-text
        ;; header.
        (check-freshness info enforce-expiry? now max-age-seconds)
        plaintext))))

;; ====== Key files ======
;;
;; A recipient key pair travels as text, so it survives a copy-paste, a backup
;; and a diff, and so a second implementation reads it with nothing but a hex
;; decoder:
;;
;;     bewaking-bwk5-key 1
;;     key-id pq-9f2c1a7b4e0d3c58
;;     public <2432 lowercase hex characters>
;;     secret <4864 lowercase hex characters>
;;
;; A public-only file uses =bewaking-bwk5-public 1= and carries no =secret=
;; line. The parser is strict: every line is known, the version is the one this
;; build writes, and both decoded lengths are exact, so a file that is short,
;; long, misspelled or partly missing is refused whole rather than used in part.

(define bwk5-key-magic
  "bewaking-bwk5-key")

(define bwk5-public-key-magic
  "bewaking-bwk5-public")

(define bwk5-key-file-version
  1)

(define ml-kem-768-public-key-offset-in-secret-key
  ;; FIPS 203 lays a decapsulation key out as dkPKE(1152) || ek(1184) ||
  ;; H(ek)(32) || z(32), so the encapsulation key sits inside it and can be
  ;; compared with the public half instead of trusted.
  (- ml-kem-768-secret-key-length ml-kem-768-public-key-length 64))

(define (check-key-length what bytes expected)
  "Raise an error unless @var{bytes} is a bytevector of @var{expected} bytes."
  (unless (bytevector? bytes)
    (error (format #f "bewaking: ~a must be a bytevector." what)))
  (unless (= (bytevector-length bytes) expected)
    (error (format #f "bewaking: ~a must be ~a bytes, not ~a."
                   what expected (bytevector-length bytes)))))

(define (bwk5-ml-kem-half-matches? public-key secret-key)
  "Return #t when the ML-KEM encapsulation key inside @var{secret-key} equals
   the ML-KEM half of @var{public-key}.

   Only half the pair can be checked here: an X25519 public key cannot be
   recomputed from its secret scalar without an implementation of the RFC 7748
   ladder, which the KEM entry points do not expose. A key inspection therefore
   proves the ML-KEM half and calls the other one unchecked."
  (check-key-length "a BWK5-HYB public key" public-key
                    bwk5-hybrid-public-key-length)
  (check-key-length "a BWK5-HYB secret key" secret-key
                    bwk5-hybrid-secret-key-length)
  (constant-time-equal?
   (bytevector-slice public-key 0 ml-kem-768-public-key-length)
   (bytevector-slice secret-key ml-kem-768-public-key-offset-in-secret-key
                     (+ ml-kem-768-public-key-offset-in-secret-key
                        ml-kem-768-public-key-length))))

(define* (bwk5-key-text #:key key-id public-key secret-key)
  "Return the text of a recipient key file for @var{public-key} and
   @var{secret-key}, with @var{key-id} as the label (default: the id derived
   from the fingerprint).

   The pair is written only when the two halves belong together, so a file this
   function produces is one the opener can use. Write the result with mode 0600:
   the secret half is the key."
  (check-key-length "a BWK5-HYB public key" public-key
                    bwk5-hybrid-public-key-length)
  (check-key-length "a BWK5-HYB secret key" secret-key
                    bwk5-hybrid-secret-key-length)
  (when (and key-id (not (valid-key-id? key-id)))
    (error
     "bewaking: a key id must be a non-empty label without dots or whitespace."))
  (unless (bwk5-ml-kem-half-matches? public-key secret-key)
    (error
     "bewaking: the secret key does not belong to this public key, so it is not written."))
  (format #f "~a ~a~%key-id ~a~%public ~a~%secret ~a~%"
          bwk5-key-magic bwk5-key-file-version
          (or key-id (bwk5-key-id (bwk5-fingerprint public-key)))
          (bytes->base16 public-key)
          (bytes->base16 secret-key)))

(define* (bwk5-public-key-text #:key key-id public-key)
  "Return the text of a public-only recipient key file for @var{public-key}."
  (check-key-length "a BWK5-HYB public key" public-key
                    bwk5-hybrid-public-key-length)
  (when (and key-id (not (valid-key-id? key-id)))
    (error
     "bewaking: a key id must be a non-empty label without dots or whitespace."))
  (format #f "~a ~a~%key-id ~a~%public ~a~%"
          bwk5-public-key-magic bwk5-key-file-version
          (or key-id (bwk5-key-id (bwk5-fingerprint public-key)))
          (bytes->base16 public-key)))

(define (key-file-lines text)
  "Return the non-empty, whitespace-trimmed lines of @var{text}."
  (let loop ((lines (string-split text #\newline)) (kept '()))
    (if (null? lines)
        (reverse kept)
        (let ((line (string-trim-both (car lines))))
          (loop (cdr lines)
                (if (string-null? line) kept (cons line kept)))))))

(define (bwk5-parse-key-text text)
  "Parse the text of a recipient key file into an alist with @code{key-id},
   @code{public-key} and @code{secret-key} (#f for a public-only file).

   Raises an error when the text is not exactly one well-formed key file of a
   version this build knows: an unknown magic, an unknown version, an unknown
   line, a repeated line, a missing line, a non-hexadecimal value, a decoded
   length that is not the hybrid size, or a secret in a public-only file."
  (unless (string? text)
    (error "bewaking: bwk5-parse-key-text expects a string."))
  (let* ((lines (key-file-lines text))
         (header (and (pair? lines) (string-split (car lines) #\space))))
    (unless (and header (= 2 (length header)))
      (error "bewaking: not a BWK5 key file."))
    (let ((magic (car header))
          (version (cadr header)))
      (unless (or (string=? magic bwk5-key-magic)
                  (string=? magic bwk5-public-key-magic))
        (error "bewaking: not a BWK5 key file."))
      (unless (string=? version (number->string bwk5-key-file-version))
        (error
         (format #f "bewaking: unknown BWK5 key file version '~a'." version)))
      (let loop ((rest (cdr lines)) (key-id #f) (public-key #f) (secret-key #f))
        (if (null? rest)
            (begin
              (unless key-id
                (error "bewaking: a BWK5 key file needs a 'key-id' line."))
              (unless public-key
                (error "bewaking: a BWK5 key file needs a 'public' line."))
              (check-key-length "the public key" public-key
                                bwk5-hybrid-public-key-length)
              (cond ((and (string=? magic bwk5-key-magic) (not secret-key))
                     (error
                      "bewaking: a BWK5 key file needs a 'secret' line; a public key uses the public form."))
                    ((and (string=? magic bwk5-public-key-magic) secret-key)
                     (error
                      "bewaking: a public key file must not carry a secret line.")))
              (when secret-key
                (check-key-length "the secret key" secret-key
                                  bwk5-hybrid-secret-key-length))
              (list (cons 'key-id key-id)
                    (cons 'public-key public-key)
                    (cons 'secret-key secret-key)))
            (let* ((line (car rest))
                   (parts (string-split line #\space)))
              (unless (= 2 (length parts))
                ;; Only the public and secret lines can reach here, so echoing
                ;; the line would print a key half into a terminal, a log or a
                ;; bug report. Name the field and nothing else.
                (error
                 (format #f "bewaking: unknown line in a BWK5 key file (field '~a')."
                         (car parts))))
              (let ((field (car parts))
                    (value (cadr parts)))
                (cond
                 ((string=? field "key-id")
                  (unless (valid-key-id? value)
                    (error
                     "bewaking: a key id must be a non-empty label without dots or whitespace."))
                  (when key-id
                    (error "bewaking: a BWK5 key file has one 'key-id' line."))
                  (loop (cdr rest) value public-key secret-key))
                 ((string=? field "public")
                  (when public-key
                    (error "bewaking: a BWK5 key file has one 'public' line."))
                  (loop (cdr rest) key-id (base16->bytes value) secret-key))
                 ((string=? field "secret")
                  (when secret-key
                    (error "bewaking: a BWK5 key file has one 'secret' line."))
                  (loop (cdr rest) key-id public-key (base16->bytes value)))
                 (else
                  (error
                   (format #f "bewaking: unknown line in a BWK5 key file (field '~a')."
                           field)))))))))))
