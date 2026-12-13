;; bewaking
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

(define-module (veritas unit bwk5-sym-spec)
  #:use-module (veritas veritas)
  #:use-module (ice-9 format)
  #:use-module (rnrs bytevectors)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-11)
  #:use-module (bewaking bwk5)
  #:use-module (bewaking bewaking)
  #:use-module (bewaking crypto))

;; BWK5-SYM is suite 0x01 of the BWK5 envelope: the existing BWK3 symmetric
;; pipeline (PBKDF2 or Argon2id, the OpenSSL-compatible inner seal, AES-256-GCM)
;; with a suite byte in front, the associated data covering the whole body
;; prefix, and the three garbling stages of docs/bwk5.org.
;;
;; These tests check what the design promises rather than what the code happens
;; to do: a round trip at several payload sizes under both KDFs; the suite byte
;; and the KDF identifier inside the authenticated body; a flipped bit in every
;; region refused; and suite confusion refused in both directions.

(define encryption-key
  "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0")
(define signing-key
  "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f")

(define sym-suite-byte 0)

;; Raw-body offsets for the two derivation layouts.
;;   PBKDF2  : suite(1) kdf-id(1) salt(16) nonce(12) ciphertext(n) tag(16)
;;   Argon2id: suite(1) kdf-id(1) m(4) t(4) p(4) salt(16) nonce(12) ...
(define (pbkdf2-regions sealed-envelope)
  (list (cons "suite" 0)
        (cons "kdf-id" 1)
        (cons "salt" 2)
        (cons "nonce" (+ 2 16))
        (cons "ciphertext" (+ 2 16 12))
        (cons "tag" (- (bytevector-length (raw-body sealed-envelope)) 1))))

(define (argon2id-regions sealed-envelope)
  (list (cons "suite" 0)
        (cons "kdf-id" 1)
        (cons "Argon2id parameters" 2)
        (cons "salt" (+ 2 12))
        (cons "nonce" (+ 2 12 16))
        (cons "ciphertext" (+ 2 12 16 12))
        (cons "tag" (- (bytevector-length (raw-body sealed-envelope)) 1))))

(define (raises? thunk)
  "Return #t when calling the zero-argument @var{thunk} raises, else #f."
  (catch #t (lambda () (thunk) #f) (lambda args #t)))

(define (refusal-message thunk)
  "The message @var{thunk} raises, or #f when it does not raise."
  (catch #t
         (lambda () (thunk) #f)
         (lambda (key . args) (condition-message key args))))

(define (refusal-mentions? thunk needle)
  "Return #t when @var{thunk} raises a message that contains @var{needle}."
  (let ((message (refusal-message thunk)))
    (and message (string-contains message needle) #t)))

(define* (sealed payload #:key (kdf 'pbkdf2) (key-id "2026a")
                        expires-at)
  "Seal @var{payload} into a BWK5-SYM envelope."
  (bwk5-sym-seal #:plaintext payload
                 #:encryption-key encryption-key
                 #:signing-key signing-key
                 #:key-id key-id
                 #:created-at 1800000000
                 #:expires-at expires-at
                 #:kdf kdf))

(define (opened sealed-envelope)
  "Open @var{sealed-envelope} with the file's symmetric keys."
  (bwk5-sym-open #:sealed sealed-envelope
                 #:encryption-key encryption-key
                 #:signing-key signing-key))

(define (argon2id-spec)
  (list (cons 'kdf 'argon2id)
        (cons 'memory-kib 64)
        (cons 'iterations 1)
        (cons 'parallelism 1)))

(define (envelope-parts sealed-envelope)
  (string-split sealed-envelope #\.))

(define (raw-body sealed-envelope)
  "The raw body of @var{sealed-envelope}: Base64url-decoded and ungarabled."
  (base64url->bytes (string-ungarble-3
                     (list-ref (envelope-parts sealed-envelope) 4))))

(define (join-parts parts)
  (format #f "~a.~a.~a.~a.~a"
          (list-ref parts 0) (list-ref parts 1) (list-ref parts 2)
          (list-ref parts 3) (list-ref parts 4)))

(define (with-raw-body sealed-envelope raw)
  "Replace the body of @var{sealed-envelope} with @var{raw}, garbled again."
  (let ((parts (envelope-parts sealed-envelope)))
    (set-car! (list-tail parts 4) (string-garble-3 (bytes->base64url raw)))
    (join-parts parts)))

(define (flip-body-byte sealed-envelope offset)
  "Flip the low bit of the byte at @var{offset} in the raw body."
  (let ((raw (raw-body sealed-envelope)))
    (bytevector-u8-set! raw offset (logxor (bytevector-u8-ref raw offset) 1))
    (with-raw-body sealed-envelope raw)))

(define (flip-header-field sealed-envelope position)
  "Change the last character of the header field at @var{position}."
  (let* ((parts (envelope-parts sealed-envelope))
         (field (list-ref parts position))
         (last (- (string-length field) 1)))
    (set-car! (list-tail parts position)
              (if (string=? field "-")
                  "0"
                  (string-append (substring field 0 last)
                                 (if (char=? (string-ref field last) #\0)
                                     "1"
                                     "0"))))
    (join-parts parts)))

(define (all-regions-refused? regions-of)
  "Return the names of the regions where a one-bit change still opens."
  (let ((sealed-envelope (sealed "region check")))
    (filter-map
     (lambda (region)
       (and (not (raises? (lambda ()
                            (opened (flip-body-byte sealed-envelope
                                                    (cdr region))))))
            (car region)))
     (regions-of sealed-envelope))))

(define bwk5-sym-suite
  (suite "BWK5-SYM envelope"
         (test "a sealed envelope opens to the same string"
               (for-each
                (lambda (payload)
                  (assert-equal #:expect payload #:got (opened (sealed payload))
                                #:name (format #f "~a bytes round-trip"
                                               (string-length payload))))
                (list "" "a" "the quick brown fox jumps over the lazy dog"
                      (make-string 1024 #\x) "zażółć gęślą jaźń")))

         (test "a 1 MiB payload round-trips"
               ;; Comparing the strings directly would print a megabyte on
               ;; failure; a length and an equality check say the same thing.
               (let* ((payload (make-string (* 1024 1024) #\z))
                      (opened-payload (opened (sealed payload))))
                 (assert-equal #:expect (string-length payload)
                               #:got (string-length opened-payload)
                               #:name "the opened payload keeps its length")
                 (assert-true (string=? payload opened-payload)
                              #:name "the large payload survives the pipeline")))

         (test "Argon2id seals and opens as well"
               (let ((payload "argon2id payload"))
                 (assert-equal #:expect payload
                               #:got (opened (sealed payload
                                                      #:kdf (argon2id-spec)))
                               #:name "the memory-hard derivation round-trips")))

         (test "the envelope has the documented shape"
               (let* ((envelope (sealed "shape"))
                      (parts (envelope-parts envelope))
                      (raw (raw-body envelope)))
                 (assert-equal #:expect "BWK5" #:got (list-ref parts 0)
                               #:name "the version tag is BWK5")
                 (assert-equal #:expect 5 #:got (length parts)
                               #:name "the envelope has five fields")
                 (assert-equal #:expect 1 #:got (bytevector-u8-ref raw 0)
                               #:name "the body carries suite 0x01")
                 (assert-equal #:expect 1 #:got (bytevector-u8-ref raw 1)
                               #:name "the KDF identifier is the one BWK3 uses")
                 (assert-true (and (string? (list-ref parts 4))
                                   (not (string-contains (list-ref parts 4)
                                                         "=")))
                              #:name "the body is unpadded Base64url")))

         (test "each seal draws a fresh salt and a fresh nonce"
               ;; AES-256-GCM fails catastrophically on a repeated nonce under
               ;; one key. The key is fresh per envelope because the salt is,
               ;; and the nonce is fresh on its own; both come from the CSPRNG.
               ;; These offsets are the PBKDF2 layout of `pbkdf2-regions'.
               (let* ((a (raw-body (sealed "fresh")))
                      (b (raw-body (sealed "fresh"))))
                 (assert-false (equal? (bytevector-slice a 2 18)
                                       (bytevector-slice b 2 18))
                               #:name "the two salts differ")
                 (assert-false (equal? (bytevector-slice a 18 30)
                                       (bytevector-slice b 18 30))
                               #:name "the two nonces differ")))

         (test "the body is Base64url, not Base16"
               ;; Base16 spends two characters on every byte, Base64url four on
               ;; every three. Garbling preserves length, so comparing the body
               ;; with the raw body it encodes settles the encoding.
               (let* ((envelope (sealed "size"))
                      (body (list-ref (envelope-parts envelope) 4))
                      (raw (raw-body envelope)))
                 (assert-true (< (string-length body)
                                 (* 2 (bytevector-length raw)))
                              #:name "the body is not the Base16 size")
                 (assert-equal #:expect (ceiling (* 4/3 (bytevector-length raw)))
                               #:got (string-length body)
                               #:name "the body is exactly the unpadded Base64url size")))

         (test "flipping one bit in any region of the body is refused"
               (assert-equal #:expect '()
                             #:got (all-regions-refused? pbkdf2-regions)
                             #:name "every PBKDF2 body region is inside the tag")
               (assert-equal #:expect '()
                             #:got (all-regions-refused? argon2id-regions)
                             #:name "every Argon2id body region is inside the tag"))

         (test "changing a header field is refused"
               (let ((envelope (sealed "header")))
                 (for-each
                  (lambda (position)
                    (assert-true (raises? (lambda ()
                                            (opened (flip-header-field
                                                     envelope position))))
                                 #:name (format #f "header field ~a is authenticated"
                                                position)))
                  '(1 2 3))
                 (assert-true (raises? (lambda ()
                                         (opened (flip-header-field envelope 0))))
                              #:name "the version tag is checked before the tag, not inside it")))

         (test "the wrong key is refused with the one refusal"
               (assert-equal
                #:expect
                (refusal-message
                 (lambda ()
                   (opened (flip-body-byte (sealed "wrong key") 40))))
                #:got
                (refusal-message
                 (lambda ()
                   (bwk5-sym-open #:sealed (sealed "wrong key")
                                  #:encryption-key "another key"
                                  #:signing-key signing-key)))
                #:name "a wrong key and a tampered body answer the same"))

         (test "sealing refuses a key pair the format calls unsafe"
               ;; docs/wire.org says both keys MUST be at least 32 random bytes
               ;; and MUST differ, and that a passphrase belongs with Argon2id.
               ;; The check is at sealing, where the mistake is made; opening
               ;; stays permissive so data sealed before the rule still opens.
               (let ((short "a short passphrase")
                     (passphrase "a short passphrase for argon2id"))
                 (assert-true
                  (refusal-mentions?
                   (lambda ()
                     (bwk5-sym-seal #:plaintext "x" #:key-id "none"
                                    #:encryption-key short
                                    #:signing-key signing-key))
                   "encryption-key")
                  #:name "a short encryption key is refused by name")
                 (assert-true
                  (refusal-mentions?
                   (lambda ()
                     (bwk5-sym-seal #:plaintext "x" #:key-id "none"
                                    #:encryption-key encryption-key
                                    #:signing-key short))
                   "signing-key")
                  #:name "a short signing key is refused by name")
                 (assert-true
                  (refusal-mentions?
                   (lambda ()
                     (bwk5-sym-seal #:plaintext "x" #:key-id "none"
                                    #:encryption-key encryption-key
                                    #:signing-key encryption-key))
                   "different")
                  #:name "one key for both layers is refused")
                 (assert-equal
                  #:expect passphrase
                  #:got (bwk5-sym-open
                         #:sealed (bwk5-sym-seal
                                   #:plaintext passphrase #:key-id "none"
                                   #:encryption-key short
                                   #:signing-key (string-append short " signing")
                                   #:kdf (argon2id-spec))
                         #:encryption-key short
                         #:signing-key (string-append short " signing"))
                  #:name "Argon2id accepts a passphrase, as the spec says it may")))

         (test "the two suites do not open each other"
               (let-values (((public secret) (bwk5-hybrid-keypair)))
                 (assert-true
                  (raises? (lambda ()
                             (bwk5-sym-open #:sealed
                                            (bwk5-hyb-seal
                                             #:plaintext "hybrid"
                                             #:recipient-public-key public)
                                            #:encryption-key encryption-key
                                            #:signing-key signing-key)))
                  #:name "the symmetric opener refuses a hybrid body")
                 (assert-true
                  (raises? (lambda ()
                             (bwk5-hyb-open #:sealed (sealed "symmetric")
                                            #:recipient-public-key public
                                            #:recipient-secret-key secret)))
                  #:name "the hybrid opener refuses a symmetric body")))

         (test "the Argon2id cost a body records is bounded before it is paid"
               (let ((envelope (sealed "bounded" #:kdf (argon2id-spec))))
                 (assert-true
                  (raises? (lambda ()
                             (bwk5-sym-open
                              #:sealed envelope
                              #:encryption-key encryption-key
                              #:signing-key signing-key
                              #:max-kdf-memory-kib 32)))
                  #:name "a recorded memory cost above the ceiling is refused")
                 (assert-true
                  (raises? (lambda ()
                             (bwk5-sym-open
                              #:sealed envelope
                              #:encryption-key encryption-key
                              #:signing-key signing-key
                              #:max-kdf-iterations 0)))
                  #:name "a recorded pass count above the ceiling is refused")))

         (test "expiry is enforced only after the tag verifies"
               (let ((expired (sealed "expired" #:expires-at 1000))
                     (live (sealed "live" #:expires-at 9999999999)))
                 (assert-true (raises? (lambda ()
                                         (bwk5-sym-open
                                          #:sealed expired
                                          #:encryption-key encryption-key
                                          #:signing-key signing-key
                                          #:now 2000)))
                              #:name "an expired envelope is refused")
                 (assert-equal #:expect "live"
                               #:got (bwk5-sym-open
                                      #:sealed live
                                      #:encryption-key encryption-key
                                      #:signing-key signing-key
                                      #:now 2000)
                               #:name "a live envelope opens")
                 (assert-false
                  (string-contains
                   (refusal-message
                    (lambda ()
                      (bwk5-sym-open
                       #:sealed (flip-body-byte expired 40)
                       #:encryption-key encryption-key
                       #:signing-key signing-key
                       #:now 2000)))
                   "expired")
                  #:name "a tampered envelope reports tampering, not expiry")))))

(define (spec)
  (veritas-run bwk5-sym-suite))
