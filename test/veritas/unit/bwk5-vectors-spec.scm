;; bewaking
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

(define-module (veritas unit bwk5-vectors-spec)
  #:use-module (veritas veritas)
  #:use-module (json)
  #:use-module (ice-9 format)
  #:use-module (rnrs bytevectors)
  #:use-module (srfi srfi-1)
  #:use-module (bewaking bwk5)
  #:use-module (bewaking bewaking)
  #:use-module (bewaking crypto))

;; resources/vectors/bwk5-hyb-vectors.json is the BWK5-HYB contract, and the
;; open path is what it pins: a fixed recipient key pair, and envelopes sealed
;; to it, each with the plaintext it must give back and the commitment its body
;; must carry.
;;
;; The seal path cannot be pinned the same way, because ML-KEM encapsulation and
;; X25519 draw their own randomness. That is why the file holds envelopes rather
;; than a recipe: a second implementation reads the key, opens the envelopes and
;; compares, without having to reproduce a random seal. The file was produced by
;; (bewaking bwk5) itself; the independent check is Phase 5's second
;; implementation, not this suite, and the note in the file says so.

(define vector-file "resources/vectors/bwk5-hyb-vectors.json")

;; Every envelope is opened at a fixed instant, so a vector does not start
;; failing on the day its recorded expiry passes.
(define vector-now 1790000100)

(define (vectors)
  (call-with-input-file vector-file json->scm))

(define (field entry name)
  "Return the value of @var{name} in the JSON object @var{entry}."
  (let ((found (assoc name entry)))
    (unless found
      (error "the vector file has no field named" name))
    (cdr found)))

(define (key-field name)
  (field (field (vectors) "key") name))

(define (vector-public-key)
  (base16->bytes (key-field "publicKeyHex")))

(define (vector-secret-key)
  (base16->bytes (key-field "secretKeyHex")))

(define (raw-body envelope)
  "The raw body of @var{envelope}: Base64url-decoded and ungarabled with g3."
  (base64url->bytes
   (string-ungarble-3 (list-ref (string-split envelope #\.) 4))))

;; guile-json reads a JSON array as a vector, so the envelope list is converted
;; once here rather than at each use.
(define (envelope-vectors)
  "Return the file's envelope array as a list."
  (vector->list (field (vectors) "envelopes")))

(define (opened envelope)
  (bwk5-hyb-open #:sealed envelope
                 #:recipient-public-key (vector-public-key)
                 #:recipient-secret-key (vector-secret-key)
                 #:now vector-now))

(define bwk5-vectors-suite
  (suite "BWK5-HYB vectors"
         (test "the file describes the envelope this build writes"
               (assert-equal #:expect "BWK5"
                             #:got (field (vectors) "version")
                             #:name "the file names the envelope version")
               (assert-equal #:expect "BWK5-HYB"
                             #:got (field (vectors) "suite")
                             #:name "and the suite it pins")
               (assert-equal #:expect 1216
                             #:got (bytevector-length (vector-public-key))
                             #:name "the public key is the hybrid size")
               (assert-equal #:expect 2432
                             #:got (bytevector-length (vector-secret-key))
                             #:name "the secret key is the hybrid size"))

         (test "the key pair is the one the fingerprint names"
               (assert-equal #:expect (key-field "fingerprintHex")
                             #:got (bytes->base16
                                    (bwk5-fingerprint (vector-public-key)))
                             #:name "the recorded fingerprint is the key's")
               (assert-equal #:expect (key-field "keyId")
                             #:got (string-append
                                    "pq-"
                                    (substring (key-field "fingerprintHex")
                                               0 16))
                             #:name "the recorded key id is derived from it"))

         (test "every envelope opens to its recorded plaintext"
               (for-each
                (lambda (entry)
                  (let ((envelope (field entry "envelope")))
                    (assert-true (bwk5-envelope? envelope)
                                 #:name (format #f "~a is a BWK5 envelope"
                                                (field entry "name")))
                    (assert-equal #:expect (field entry "plaintext")
                                  #:got (opened envelope)
                                  #:name (format #f "~a opens"
                                                 (field entry "name")))))
                (envelope-vectors)))

         (test "every envelope carries its recorded header and commitment"
               (for-each
                (lambda (entry)
                  (let* ((envelope (field entry "envelope"))
                         (metadata (bwk5-metadata #:sealed envelope))
                         (body (raw-body envelope)))
                    (assert-equal #:expect (key-field "keyId")
                                  #:got (assoc-ref metadata 'key-id)
                                  #:name (format #f "~a names the vector key"
                                                 (field entry "name")))
                    (assert-equal #:expect (field entry "createdAt")
                                  #:got (assoc-ref metadata 'created-at)
                                  #:name (format #f "~a keeps its creation time"
                                                 (field entry "name")))
                    (assert-equal #:expect (if (assoc "expiresAt" entry)
                                               (field entry "expiresAt")
                                               #f)
                                  #:got (assoc-ref metadata 'expires-at)
                                  #:name (format #f "~a keeps its expiry"
                                                 (field entry "name")))
                    ;; Bytes 1138 to 1154 of the raw body are the commitment.
                    (assert-equal #:expect (field entry "commitmentHex")
                                  #:got (bytes->base16
                                         (bytevector-slice body 1138 1154))
                                  #:name (format #f "~a carries its commitment"
                                                 (field entry "name")))))
                (envelope-vectors)))

         (test "the vectors stay inside the published size budget"
               ;; docs/bwk5.org: about 1665 Base64url characters of fixed
               ;; overhead plus roughly 2.4 per payload byte. The empty vector
               ;; pins the overhead; the others get slack over the coefficient.
               (for-each
                (lambda (entry)
                  (let ((plaintext (field entry "plaintext")))
                    (assert-true
                     (<= (string-length (field entry "envelope"))
                         (+ 1700 (* 3 (string-length plaintext))))
                     #:name (format #f "~a is inside the budget"
                                    (field entry "name")))))
                (envelope-vectors)))))

(define (spec)
  (veritas-run bwk5-vectors-suite))
