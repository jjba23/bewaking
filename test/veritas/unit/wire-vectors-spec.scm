;; bewaking
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

(define-module (veritas unit wire-vectors-spec)
  #:use-module (veritas veritas)
  #:use-module (json)
  #:use-module (ice-9 textual-ports)
  #:use-module (rnrs bytevectors)
  #:use-module (srfi srfi-1)
  #:use-module (bewaking bewaking)
  #:use-module (bewaking crypto))

;; The vectors are the wire format's contract. Every value in
;; resources/vectors/bwk3-vectors.json was produced by this implementation and
;; then opened by an implementation written from docs/wire.org alone, so these
;; tests are what keep the code on the bytes the document promises: a change to
;; the pipeline fails here instead of failing in somebody else's language.
;;
;; Sealing draws three random values, which a vector cannot leave to chance. The
;; file records them as randomDraws, in the order `seal-envelope' asks for them:
;; the inner salt, the GCM salt, then the nonce.

(define vector-file "resources/vectors/bwk3-vectors.json")

(define (vectors)
  (call-with-input-file vector-file json->scm))

(define (field entry name)
  "Return the value of @var{name} in the JSON object @var{entry}."
  (let ((entry (assoc name entry)))
    (unless entry
      (error "the vector file has no field named" name))
    (cdr entry)))

(define (failing-names check entries)
  "Return the names of the JSON array @var{entries} for which @var{check}
   returns #f or raises, so a failure names the vector instead of only the
   assertion."
  (filter-map (lambda (vector)
                (and (catch #t (lambda () (not (check vector)))
                            (lambda args #t))
                     (field vector "name")))
              (vector->list entries)))

(define (kdf-of vector)
  "Return the key-derivation arguments a vector records."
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

(define (seal-from-vector vector)
  (seal-envelope #:plaintext (field vector "plaintext")
                 #:encryption-key (field vector "encryptionKey")
                 #:signing-key (field vector "signingKey")
                 #:key-id (field vector "keyId")
                 #:created-at (field vector "createdAt")
                 #:expires-at (assoc-ref vector "expiresAt")
                 #:kdf (kdf-of vector)
                 #:random-source (random-source-of vector)))

(define (envelope-vector-holds? vector)
  (let* ((sealed (seal-from-vector vector))
         (metadata (envelope-metadata #:sealed sealed))
         (header (string-join (take (string-split sealed #\.) 4) ".")))
    (and (string=? sealed (field vector "envelope"))
         (string=? header (field vector "header"))
         (equal? (assoc-ref metadata 'key-id) (field vector "keyId"))
         (equal? (assoc-ref metadata 'created-at) (field vector "createdAt"))
         (equal? (assoc-ref metadata 'expires-at)
                 (assoc-ref vector "expiresAt"))
         (string=? (open-envelope #:sealed sealed
                                  ;; Judged at the moment it was sealed, so a
                                  ;; vector's recorded expiry is not "expired"
                                  ;; merely because the file is old.
                                  #:now (field vector "createdAt")
                                  #:encryption-key (field vector "encryptionKey")
                                  #:signing-key (field vector "signingKey"))
                   (field vector "plaintext")))))

(define (tampered-envelope-refused? vector)
  ;; The last digit of the envelope is the tail of the GCM tag: no single
  ;; change to a recorded envelope may open, or the vector proves nothing.
  (let* ((envelope (field vector "envelope"))
         (last (- (string-length envelope) 1))
         (changed (string-append (substring envelope 0 last)
                                 (if (char=? (string-ref envelope last) #\0)
                                     "1"
                                     "0"))))
    (catch #t
      (lambda ()
        (open-envelope #:sealed changed
                       #:encryption-key (field vector "encryptionKey")
                       #:signing-key (field vector "signingKey"))
        #f)
      (lambda args #t))))

(define (owner-details-of vector)
  (let ((owner (field vector "ownerDetails")))
    `((id . ,(field owner "id"))
      (email . ,(field owner "email"))
      (name . ,(field owner "name"))
      (permissions ,@(map string->symbol
                          (vector->list (field owner "permissions")))))))

(define (token-payload-of vector)
  "The payload `generate-token' builds, reconstructed from the vector, so the
   recorded payload text is checked against the library's own serialization."
  (let* ((owner (owner-details-of vector))
         (now (field vector "now")))
    `((token-type . bewaking-token)
      (token-id . ,(field vector "tokenId"))
      (token-created-at . ,now)
      (token-expires-at . ,(+ now (field vector "tokenValiditySeconds")))
      (owner-id . ,(assoc-ref owner 'id))
      (owner-email . ,(assoc-ref owner 'email))
      (owner-name . ,(assoc-ref owner 'name))
      (owner-permissions ,@(assoc-ref owner 'permissions)))))

(define (token-vector-holds? vector)
  (let* ((owner (owner-details-of vector))
         (payload (token-payload-of vector))
         (text (with-output-to-string (lambda () (write payload))))
         (token (unsafe-generate-token
                 #:encryption-key (field vector "encryptionKey")
                 #:signing-key (field vector "signingKey")
                 #:key-id (field vector "keyId")
                 #:get-owner-details (lambda () owner)
                 #:token-validity-seconds (field vector "tokenValiditySeconds")
                 #:now (field vector "now")
                 #:token-id (field vector "tokenId")
                 #:kdf (kdf-of vector)
                 #:random-source (random-source-of vector))))
    (and (string=? token (field vector "token"))
         (string=? (base64-encode text) (field vector "plaintextBase64"))
         (equal? (unsafe-decrypt-token
                  #:token token
                  #:encryption-key (field vector "encryptionKey")
                  #:signing-key (field vector "signingKey"))
                 payload))))

(define (sealed-file-vector-holds? vector)
  (string=? (sealed-file-text #:sealed (field vector "envelope"))
            (field vector "text")))

(define wire-vectors-suite
  (suite "Wire format vectors"
         (test "every envelope vector seals to its recorded bytes"
               (assert-equal #:expect '()
                             #:got (failing-names envelope-vector-holds?
                                                   (field (vectors) "envelopes"))
                             #:name "each vector reproduces its header, body and plaintext")
               (assert-equal #:expect '()
                             #:got (failing-names tampered-envelope-refused?
                                                   (field (vectors) "envelopes"))
                             #:name "no recorded envelope opens once its tag is altered"))
         (test "the token vector reproduces its payload text"
               (assert-equal #:expect '()
                             #:got (failing-names token-vector-holds?
                                                   (field (vectors) "tokens"))
                             #:name "the payload serialization travels with the vectors"))
         (test "the sealed file vector prints as recorded"
               (assert-equal #:expect '()
                             #:got (failing-names sealed-file-vector-holds?
                                                   (field (vectors) "sealedFiles"))
                             #:name "the file text is the header and the envelope"))
         (test "the vector file covers every layer"
               (assert-equal #:expect 1 #:got (field (vectors) "version")
                             #:name "the vector file carries its own version")
               (assert-true (and (> (vector-length (field (vectors) "envelopes")) 0)
                                 (> (vector-length (field (vectors) "tokens")) 0)
                                 (> (vector-length
                                     (field (vectors) "sealedFiles"))
                                    0))
                            #:name "envelopes, tokens and sealed files are all present"))))

(define (spec)
  (veritas-run wire-vectors-suite))
