;; bewaking
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Regenerates resources/vectors/bwk5-tokens.json, the BWK5 token and
;; sealed-file vectors. Run it from the repository root:
;;
;;     guix shell -m manifest.scm -- guile -L ./src \
;;       resources/vectors/generate-bwk5-token-vectors.scm \
;;       > resources/vectors/bwk5-tokens.json
;;
;; The token layer is the datum serialization: a token's payload is
;; =Base64(write(datum))=, and that text is what the envelope seals.  A
;; BWK5-SYM token is deterministic once its three draws are fixed, so its bytes
;; are pinned.  A BWK5-HYB token draws fresh KEM randomness, so it is recorded
;; as an envelope to open, with the key pair that opens it.  Both are opened
;; again before they are printed, so a file this writes holds only tokens the
;; suite can read.
;;
;;; Code:

(use-modules (rnrs bytevectors)
             (ice-9 format)
             (srfi srfi-1)
             (bewaking bewaking)
             (bewaking bwk5)
             (bewaking crypto))

(define encryption-key
  "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0")

(define signing-key
  "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f")

(define owner-details
  '((id . "owner-1")
    (email . "joe@example.com")
    (name . "Joe")
    (permissions read write)))

(define (json-escape text)
  "Return @var{text} safe between two JSON double quotes.

   The payload text is ASCII with quotes and backslashes in it, so escaping
   those two and the control characters is the whole job."
  (list->string
   (append-map
    (lambda (character)
      (case character
        ((#\") (string->list "\\\""))
        ((#\\) (string->list "\\\\"))
        ((#\newline) (string->list "\\n"))
        ((#\return) (string->list "\\r"))
        ((#\tab) (string->list "\\t"))
        (else (list character))))
    (string->list text))))

(define (random-source-of draws)
  "Return a random source that hands out the recorded @var{draws} in order."
  (let ((pending draws))
    (lambda (count)
      (unless (pair? pending)
        (error "the generator ran out of recorded draws"))
      (let ((bytes (base16->bytes (car pending))))
        (unless (= count (bytevector-length bytes))
          (error "a recorded draw has the wrong length" count))
        (set! pending (cdr pending))
        bytes))))

(define* (sym-token #:key (kdf 'pbkdf2) (created-at 1800000000)
                    (validity 3600) (token-id "123e4567-e89b-12d3-a456-426655440000")
                    (key-id "default") expires-at (draws '()))
  "Return two values: the JSON object for one BWK5-SYM token and the token
   itself, or raise when the token does not open again to the payload text."
  (let* ((spec (kdf-spec kdf))
         (argon2id? (eq? (assoc-ref spec 'kdf) 'argon2id))
         (token (unsafe-generate-token
                 #:encryption-key encryption-key
                 #:signing-key signing-key
                 #:key-id key-id
                 #:get-owner-details (lambda () owner-details)
                 #:token-validity-seconds validity
                 #:expires-at expires-at
                 #:kdf spec
                 #:now created-at
                 #:token-id token-id
                 #:random-source (random-source-of draws)))
         (payload (unsafe-decrypt-token #:token token
                                        #:encryption-key encryption-key
                                        #:signing-key signing-key
                                        #:now created-at))
         (payload-text (with-output-to-string (lambda () (write payload))))
         (parts (string-split token #\.))
         (header (string-join (take parts 4) ".")))
    (values
     (format #f "    {
      \"name\": \"~a\",
      \"kdf\": \"~a\",
~a      \"keyId\": \"~a\",
      \"now\": ~a,
      \"tokenValiditySeconds\": ~a,
      \"tokenId\": \"~a\",
~a      \"randomDraws\": [~a],
      \"header\": \"~a\",
      \"payloadText\": \"~a\",
      \"plaintextBase64\": \"~a\",
      \"token\": \"~a\"
    }"
             (if argon2id? "argon2id-token" "pbkdf2-token")
             (if argon2id? "argon2id" "pbkdf2")
             (if argon2id?
                 (format #f "      \"kdfParameters\": {\"memoryKib\": ~a, \"iterations\": ~a, \"parallelism\": ~a},~%"
                         (assoc-ref spec 'memory-kib)
                         (assoc-ref spec 'iterations)
                         (assoc-ref spec 'parallelism))
                 "")
             key-id created-at validity token-id
             (if expires-at
                 (format #f "      \"expiresAt\": ~a,~%" expires-at)
                 "")
             (string-join (map (lambda (draw) (format #f "\"~a\"" draw)) draws)
                          ", ")
             header
             (json-escape payload-text)
             (base64-encode payload-text)
             token)
     token)))

(define* (hybrid-token #:key public-key secret-key (created-at 1800000000)
                       (validity 3600) (ttl 86400)
                       (token-id "223e4567-e89b-12d3-a456-426655440000")
                       key-id)
  "Return the JSON object for one BWK5-HYB token sealed to @var{public-key}."
  (let* ((token (unsafe-generate-token
                 #:recipient-public-key public-key
                 #:key-id key-id
                 #:get-owner-details (lambda () owner-details)
                 #:token-validity-seconds validity
                 #:ttl-seconds ttl
                 #:now created-at
                 #:token-id token-id))
         (payload (unsafe-decrypt-token #:token token
                                        #:recipient-public-key public-key
                                        #:recipient-secret-key secret-key
                                        #:now created-at))
         (payload-text (with-output-to-string (lambda () (write payload))))
         (parts (string-split token #\.))
         (header (string-join (take parts 4) ".")))
    (format #f "    {
      \"name\": \"hybrid-token\",
      \"keyId\": \"~a\",
      \"now\": ~a,
      \"tokenValiditySeconds\": ~a,
      \"expiresAt\": ~a,
      \"tokenId\": \"~a\",
      \"header\": \"~a\",
      \"payloadText\": \"~a\",
      \"plaintextBase64\": \"~a\",
      \"token\": \"~a\"
    }"
            key-id created-at validity (+ created-at ttl) token-id header
            (json-escape payload-text)
            (base64-encode payload-text)
            token)))

(define-values (public-key secret-key) (bwk5-hybrid-keypair))
(define fingerprint (bwk5-fingerprint public-key))
(define hybrid-key-id (bwk5-key-id fingerprint))

;; The same three draws the BWK5-SYM envelope vectors record, in the order
;; `bwk5-sym-seal' asks for them: the inner salt, the GCM salt, the nonce.
(define sym-draws
  '("0001020304050607"
    "101112131415161718191a1b1c1d1e1f"
    "202122232425262728292a2b"))

(define cheap-argon2id
  (list (cons 'kdf 'argon2id)
        (cons 'memory-kib 64)
        (cons 'iterations 1)
        (cons 'parallelism 1)))

(define-values (pbkdf2-token-json pbkdf2-token-string)
  (sym-token #:draws sym-draws))

;; Only the JSON is printed for this one: the Argon2id token is here to pin the
;; KDF path through the token layer, and the PBKDF2 token above already carries
;; the datum's byte layout.
(define argon2id-token-json
  (call-with-values
      (lambda ()
        (sym-token #:kdf cheap-argon2id
                   #:token-id "323e4567-e89b-12d3-a456-426655440000"
                   #:draws '("d0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
                             "e0e1e2e3e4e5e6e7e8e9eaebecedeeef"
                             "f0f1f2f3f4f5f6f7f8f9fafb")))
    (lambda (json token) json)))

(display
 (format #f "{
  \"about\": \"BWK5 tokens and sealed files written by (bewaking bewaking) 2.1.0. The symmetric token is deterministic once its three draws are fixed, so its bytes are pinned; the hybrid token draws fresh KEM randomness, so it is recorded as an envelope to open, with the key pair that opens it.\",
  \"version\": \"BWK5\",
  \"license\": \"MIT\",
  \"encryptionKey\": \"~a\",
  \"signingKey\": \"~a\",
  \"ownerDetails\": {
    \"id\": \"owner-1\",
    \"email\": \"joe@example.com\",
    \"name\": \"Joe\",
    \"permissions\": [\"read\", \"write\"]
  },
  \"symmetric\": [
~a
  ],
  \"hybrid\": {
    \"key\": {
      \"keyId\": \"~a\",
      \"fingerprintHex\": \"~a\",
      \"publicKeyHex\": \"~a\",
      \"secretKeyHex\": \"~a\"
    },
    \"tokens\": [
~a
    ]
  },
  \"sealedFiles\": [
    {
      \"name\": \"sealed-file-sym\",
      \"envelope\": \"~a\",
      \"text\": \"~a\"
    }
  ]
}
"
         encryption-key signing-key
         (string-join (list pbkdf2-token-json argon2id-token-json) ",\n")
         hybrid-key-id
         (bytes->base16 fingerprint)
         (bytes->base16 public-key)
         (bytes->base16 secret-key)
         (hybrid-token #:public-key public-key #:secret-key secret-key
                       #:key-id hybrid-key-id)
         pbkdf2-token-string
         (json-escape (sealed-file-text #:sealed pbkdf2-token-string))))
