;; bewaking
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

(define-module (veritas unit bwk5-token-vectors-spec)
  #:use-module (veritas veritas)
  #:use-module (json)
  #:use-module (ice-9 format)
  #:use-module (rnrs bytevectors)
  #:use-module (srfi srfi-1)
  #:use-module (bewaking bewaking)
  #:use-module (bewaking bwk5)
  #:use-module (bewaking crypto))

;; resources/vectors/bwk5-tokens.json is the token layer's contract: a token's
;; payload is =Base64(write(datum))=, and that text is what the envelope seals.
;; The symmetric token is deterministic once its three draws are fixed, so these
;; tests reproduce every byte; the hybrid token is recorded as an envelope to
;; open, with the key pair that opens it.
;;
;; Without this file the datum serialization was pinned only for BWK3, so a
;; change to the payload order or to a field's spelling could ship and only a
;; token from an older release would notice. See docs/wire.org, "The BWK5 token
;; payload".

(define vector-file "resources/vectors/bwk5-tokens.json")

(define (vectors)
  (call-with-input-file vector-file json->scm))

(define (field entry name)
  "Return the value of @var{name} in the JSON object @var{entry}."
  (let ((found (assoc name entry)))
    (unless found
      (error "the vector file has no field named" name))
    (cdr found)))

(define (top-field name)
  (field (vectors) name))

(define (kdf-of vector)
  (if (string=? (field vector "kdf") "argon2id")
      (let ((parameters (field vector "kdfParameters")))
        (list (cons 'kdf 'argon2id)
              (cons 'memory-kib (field parameters "memoryKib"))
              (cons 'iterations (field parameters "iterations"))
              (cons 'parallelism (field parameters "parallelism"))))
      'pbkdf2))

(define (random-source-of vector)
  "Return a random source that hands out the vector's recorded draws in order."
  (let ((pending (vector->list (field vector "randomDraws"))))
    (lambda (count)
      (unless (pair? pending)
        (error "the vector records no more random bytes"))
      (let ((bytes (base16->bytes (car pending))))
        (unless (= count (bytevector-length bytes))
          (error "the vector records a draw of the wrong length"
                 (bytevector-length bytes) count))
        (set! pending (cdr pending))
        bytes))))

(define (owner-details)
  (let ((owner (top-field "ownerDetails")))
    `((id . ,(field owner "id"))
      (email . ,(field owner "email"))
      (name . ,(field owner "name"))
      (permissions ,@(map string->symbol
                          (vector->list (field owner "permissions")))))))

(define (token-from-vector vector)
  (unsafe-generate-token #:encryption-key (top-field "encryptionKey")
                         #:signing-key (top-field "signingKey")
                         #:key-id (field vector "keyId")
                         #:get-owner-details owner-details
                         #:token-validity-seconds
                         (field vector "tokenValiditySeconds")
                         #:expires-at (assoc-ref vector "expiresAt")
                         #:kdf (kdf-of vector)
                         #:now (field vector "now")
                         #:token-id (field vector "tokenId")
                         #:random-source (random-source-of vector)))

(define (opened-symmetric token)
  (unsafe-decrypt-token #:token token
                        #:encryption-key (top-field "encryptionKey")
                        #:signing-key (top-field "signingKey")
                        #:now 1800000001))

(define (refused? thunk)
  (catch #t (lambda () (thunk) #f) (lambda args #t)))

(define (refused-symmetric? token)
  (refused? (lambda () (opened-symmetric token))))

(define (hybrid-key-field name)
  (field (field (top-field "hybrid") "key") name))

(define (hybrid-token-vectors)
  (vector->list (field (top-field "hybrid") "tokens")))

(define (hybrid-public-key)
  (base16->bytes (hybrid-key-field "publicKeyHex")))

(define (hybrid-secret-key)
  (base16->bytes (hybrid-key-field "secretKeyHex")))

(define* (opened-hybrid token #:optional (now 1800000001))
  (unsafe-decrypt-token #:token token
                        #:recipient-public-key (hybrid-public-key)
                        #:recipient-secret-key (hybrid-secret-key)
                        #:now now))

(define (refused-hybrid? token)
  (refused? (lambda () (opened-hybrid token))))

(define (header-of envelope)
  (string-join (take (string-split envelope #\.) 4) "."))

(define (raw-body-of envelope)
  (base64url->bytes
   (string-ungarble-3 (list-ref (string-split envelope #\.) 4))))

(define (with-raw-body envelope raw)
  (let ((parts (string-split envelope #\.)))
    (set-car! (list-tail parts 4) (string-garble-3 (bytes->base64url raw)))
    (string-join parts ".")))

(define (flip-byte envelope offset)
  (let ((raw (raw-body-of envelope)))
    (bytevector-u8-set! raw offset (logxor (bytevector-u8-ref raw offset) 1))
    (with-raw-body envelope raw)))

(define (edited-expiry envelope)
  (let ((parts (string-split envelope #\.)))
    (set-car! (list-tail parts 3) "1800000001")
    (string-join parts ".")))

(define (datum-of payload)
  (with-output-to-string (lambda () (write payload))))

(define bwk5-token-vectors-suite
  (suite "BWK5 token and sealed-file vectors"
         (test "the file describes the layer this build writes"
               (assert-equal #:expect "BWK5" #:got (top-field "version")
                             #:name "the file names the envelope version")
               (assert-equal #:expect "MIT" #:got (top-field "license")
                             #:name "and carries its licence")
               (assert-equal #:expect 2
                             #:got (length (vector->list (top-field
                                                          "symmetric")))
                             #:name "two symmetric tokens are pinned"))

         (test "every symmetric token reproduces byte for byte"
               (for-each
                (lambda (vector)
                  (assert-equal #:expect (field vector "token")
                                #:got (token-from-vector vector)
                                #:name (format #f "~a reproduces its bytes"
                                               (field vector "name"))))
                (vector->list (top-field "symmetric"))))

         (test "every symmetric token opens to its recorded payload"
               (for-each
                (lambda (vector)
                  (let* ((token (field vector "token"))
                         (text (datum-of (opened-symmetric token))))
                    (assert-equal #:expect (field vector "payloadText")
                                  #:got text
                                  #:name (format #f "~a carries its datum"
                                                 (field vector "name")))
                    (assert-equal #:expect (field vector "plaintextBase64")
                                  #:got (base64-encode text)
                                  #:name (format #f "~a seals Base64(datum)"
                                                 (field vector "name")))
                    (assert-equal #:expect (field vector "header")
                                  #:got (header-of token)
                                  #:name (format #f "~a keeps its header"
                                                 (field vector "name")))))
                (vector->list (top-field "symmetric"))))

         (test "the payload text is the field order the token path writes"
               ;; The recorded text is written out here as well, so a reader of
               ;; the vector file sees the serialization without running Guile,
               ;; and a change to `write' or to the order fails here.
               (let ((vector (car (vector->list (top-field "symmetric")))))
                 (assert-equal
                  #:expect
                  (string-append
                   "((token-type . bewaking-token) "
                   "(token-id . \"123e4567-e89b-12d3-a456-426655440000\") "
                   "(token-created-at . 1800000000) "
                   "(token-expires-at . 1800003600) "
                   "(owner-id . \"owner-1\") "
                   "(owner-email . \"joe@example.com\") "
                   "(owner-name . \"Joe\") "
                   "(owner-permissions read write))")
                  #:got (field vector "payloadText")
                  #:name "the datum is one ordered alist, as wire.org says")))

         (test "a tampered symmetric token is refused"
               (for-each
                (lambda (vector)
                  (let ((token (field vector "token"))
                        (name (field vector "name")))
                    (assert-true (refused-symmetric? (flip-byte token 0))
                                 #:name (format #f "~a refuses a flipped suite byte"
                                                name))
                    ;; A salt byte: the prefix is suite(1) kdf-id(1)
                    ;; [params(12)] salt(16) nonce(12) ciphertext tag(16).
                    (assert-true (refused-symmetric?
                                  (flip-byte token
                                             (if (string=? (field vector "kdf")
                                                           "argon2id")
                                                 15 3)))
                                 #:name (format #f "~a refuses a flipped salt byte"
                                                name))
                    (assert-true (refused-symmetric? (edited-expiry token))
                                 #:name (format #f "~a refuses an edited expiry"
                                                name))))
                (vector->list (top-field "symmetric"))))

         (test "the hybrid key pair and token are the recorded ones"
               (let* ((vector (car (hybrid-token-vectors)))
                      (key-id (hybrid-key-field "keyId"))
                      (fingerprint (hybrid-key-field "fingerprintHex"))
                      (token (field vector "token")))
                 (assert-equal #:expect fingerprint
                               #:got (bytes->base16
                                      (bwk5-fingerprint (hybrid-public-key)))
                               #:name "the fingerprint is the key's")
                 (assert-equal #:expect key-id
                               #:got (bwk5-key-id (base16->bytes fingerprint))
                               #:name "the key id is derived from it")
                 (assert-equal #:expect key-id
                               #:got (assoc-ref (bwk5-metadata #:sealed token)
                                                'key-id)
                               #:name "the token names that key")
                 (assert-equal #:expect (field vector "header")
                               #:got (header-of token)
                               #:name "the hybrid token keeps its header")
                 (assert-equal #:expect (field vector "payloadText")
                               #:got (datum-of (opened-hybrid token))
                               #:name "and opens to the same datum")))

         (test "a hybrid token answers only to the bytes its tag covers"
               (let ((token (field (car (hybrid-token-vectors)) "token")))
                 (assert-true (refused-hybrid? (flip-byte token 1200))
                              #:name "a flipped KEM ciphertext byte is refused")
                 (assert-true (refused-hybrid? (edited-expiry token))
                              #:name "an edited expiry is refused")
                 (assert-equal #:expect (field (car (hybrid-token-vectors))
                                               "expiresAt")
                               #:got (assoc-ref (bwk5-metadata #:sealed token)
                                                'expires-at)
                               #:name "the envelope carries its recorded expiry")
                 (assert-true
                  (refused? (lambda () (opened-hybrid token 1800086401)))
                  #:name "past the recorded expiry the envelope is refused")))

         (test "the sealed file prints and reads back as recorded"
               (for-each
                (lambda (entry)
                  (let ((envelope (field entry "envelope")))
                    (assert-equal #:expect (field entry "text")
                                  #:got (sealed-file-text #:sealed envelope)
                                  #:name (format #f "~a reproduces its text"
                                                 (field entry "name")))
                    (assert-equal #:expect envelope
                                  #:got (sealed-file-envelope
                                         #:text (field entry "text"))
                                  #:name (format #f "~a reads back its envelope"
                                                 (field entry "name")))
                    (assert-true (bwk5-envelope? envelope)
                                 #:name (format #f "~a holds a BWK5 envelope"
                                                (field entry "name")))))
                (vector->list (top-field "sealedFiles"))))))

(define (spec)
  (veritas-run bwk5-token-vectors-suite))
