;; bewaking
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

(define-module (veritas unit bwk5-sym-vectors-spec)
  #:use-module (veritas veritas)
  #:use-module (json)
  #:use-module (ice-9 format)
  #:use-module (rnrs bytevectors)
  #:use-module (srfi srfi-1)
  #:use-module (bewaking bewaking)
  #:use-module (bewaking crypto))

;; resources/vectors/bwk5-sym-vectors.json is the BWK5-SYM contract. Unlike the
;; hybrid file, its seal path is deterministic once the inner salt, the GCM
;; salt and the nonce are fixed, so these tests reproduce every envelope byte
;; for byte and open it again.
;;
;; The independent check is resources/interop/bwk5_open.py, which reads a 0x01
;; body from the specification alone. This suite is what keeps the Guile side
;; on the bytes that reader sees.

(define vector-file "resources/vectors/bwk5-sym-vectors.json")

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

(define (envelope-vectors)
  (vector->list (field (vectors) "envelopes")))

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

(define (sealed-from-vector vector)
  (bwk5-sym-seal #:plaintext (field vector "plaintext")
                 #:encryption-key (top-field "encryptionKey")
                 #:signing-key (top-field "signingKey")
                 #:key-id (field vector "keyId")
                 #:created-at (field vector "createdAt")
                 #:expires-at (assoc-ref vector "expiresAt")
                 #:kdf (kdf-of vector)
                 #:random-source (random-source-of vector)))

(define (opened-from-vector vector)
  (bwk5-sym-open #:sealed (field vector "envelope")
                 #:encryption-key (top-field "encryptionKey")
                 #:signing-key (top-field "signingKey")
                 #:now (field vector "createdAt")))

(define (envelope-vector-holds? vector)
  (let ((sealed (sealed-from-vector vector)))
    (and (string=? sealed (field vector "envelope"))
         (string=? (string-join (take (string-split sealed #\.) 4) ".")
                   (field vector "header"))
         (string=? (opened-from-vector vector) (field vector "plaintext")))))

(define (raw-body envelope)
  (base64url->bytes (string-ungarble-3 (list-ref (string-split envelope #\.)
                                                 4))))

(define (with-raw-body envelope raw)
  (let ((parts (string-split envelope #\.)))
    (set-car! (list-tail parts 4) (string-garble-3 (bytes->base64url raw)))
    (string-join parts ".")))

(define (flip-byte envelope offset)
  (let ((raw (raw-body envelope)))
    (bytevector-u8-set! raw offset (logxor (bytevector-u8-ref raw offset) 1))
    (with-raw-body envelope raw)))

(define (tampered-refused? vector offset)
  (catch #t
    (lambda ()
      (bwk5-sym-open #:sealed (flip-byte (field vector "envelope") offset)
                     #:encryption-key (top-field "encryptionKey")
                     #:signing-key (top-field "signingKey")
                     #:now (field vector "createdAt"))
      #f)
    (lambda args #t)))

(define bwk5-sym-vectors-suite
  (suite "BWK5-SYM vectors"
         (test "the file describes the suite this build writes"
               (assert-equal #:expect "BWK5" #:got (top-field "version")
                             #:name "the file names the envelope version")
               (assert-equal #:expect "BWK5-SYM" #:got (top-field "suite")
                             #:name "and the suite it pins")
               (assert-equal #:expect 1 #:got (top-field "suiteByte")
                             #:name "the suite byte is 0x01"))

         (test "every envelope reproduces byte for byte and opens"
               (for-each
                (lambda (vector)
                  (assert-true (envelope-vector-holds? vector)
                               #:name (format #f "~a reproduces its recorded bytes"
                                              (field vector "name"))))
                (envelope-vectors)))

         (test "every envelope carries suite 0x01 in its raw body"
               (for-each
                (lambda (vector)
                  (assert-equal #:expect 1
                                #:got (bytevector-u8-ref
                                       (raw-body (field vector "envelope")) 0)
                                #:name (format #f "~a starts with the suite byte"
                                               (field vector "name"))))
                (envelope-vectors)))

         (test "the KDF identifier is inside the tag"
               ;; Flipping the one-byte identifier changes how the prefix is
               ;; parsed; it must be refused, never guessed at.
               (for-each
                (lambda (vector)
                  (assert-true (tampered-refused? vector 1)
                               #:name (format #f "~a refuses a flipped KDF id"
                                              (field vector "name"))))
                (envelope-vectors)))

         (test "an Argon2id parameter is inside the tag"
               (let ((argon2id (find (lambda (vector)
                                       (string=? (field vector "kdf")
                                                 "argon2id"))
                                     (envelope-vectors))))
                 (unless argon2id
                   (error "the vector file has no Argon2id envelope"))
                 ;; Bytes 2 to 5 are the memory cost. Setting its top bit makes
                 ;; the recorded cost exceed any reader ceiling, so it must be
                 ;; refused before a byte of memory is allocated.
                 (assert-true (tampered-refused? argon2id 2)
                              #:name "a tampered memory cost is refused")
                 (assert-true (tampered-refused? argon2id 6)
                              #:name "a tampered pass count is refused")))

         (test "the salt, nonce and ciphertext are inside the tag"
               (for-each
                (lambda (vector)
                  (let ((pbkdf2? (string=? (field vector "kdf") "pbkdf2")))
                    (for-each
                     (lambda (offset)
                       (assert-true (tampered-refused? vector offset)
                                    #:name (format #f "~a refuses a flipped byte at ~a"
                                                   (field vector "name")
                                                   offset)))
                     (if pbkdf2? '(2 18 30) '(14 30 42)))))
                (envelope-vectors)))))

(define (spec)
  (veritas-run bwk5-sym-vectors-suite))
