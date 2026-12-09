;; bewaking
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Regenerates resources/vectors/bwk5-sym-vectors.json, the BWK5-SYM envelope
;; vectors. Run it from the repository root:
;;
;;     guix shell -m manifest.scm -- guile -L ./src \
;;       resources/vectors/generate-bwk5-sym-vectors.scm \
;;       > resources/vectors/bwk5-sym-vectors.json
;;
;; BWK5-SYM is deterministic once its three draws -- the inner salt, the GCM
;; salt and the nonce -- are fixed, so unlike the hybrid suite this file pins
;; the seal path as well as the open path. The generator opens each envelope
;; before printing it, so a file it writes is one the suite can open.
;;
;;; Code:

(use-modules (rnrs bytevectors)
             (ice-9 format)
             (srfi srfi-1)
             (bewaking bewaking)
             (bewaking crypto))

(define encryption-key
  "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0")
(define signing-key
  "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f")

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

(define* (entry name plaintext #:key (kdf 'pbkdf2) (key-id "2026a")
                   (created-at 1800000000) expires-at (draws '()))
  "Return the JSON object for one BWK5-SYM envelope, or raise when it does not
   reproduce the recorded bytes and plaintext."
  (let* ((spec (kdf-spec kdf))
         (argon2id? (eq? (assoc-ref spec 'kdf) 'argon2id))
         (envelope (bwk5-sym-seal #:plaintext plaintext
                                  #:encryption-key encryption-key
                                  #:signing-key signing-key
                                  #:key-id key-id
                                  #:created-at created-at
                                  #:expires-at expires-at
                                  #:kdf spec
                                  #:random-source (random-source-of draws)))
         (opened (bwk5-sym-open #:sealed envelope
                                #:encryption-key encryption-key
                                #:signing-key signing-key
                                #:now created-at))
         (parts (string-split envelope #\.))
         (header (string-join (take parts 4) ".")))
    (unless (string=? opened plaintext)
      (error "the generator produced an envelope that does not open"))
    (format #f "    {
      \"name\": \"~a\",
      \"plaintext\": \"~a\",
      \"kdf\": \"~a\",
~a      \"keyId\": \"~a\",
      \"createdAt\": ~a,
~a      \"randomDraws\": [~a],
      \"header\": \"~a\",
      \"envelope\": \"~a\"
    }"
            name plaintext
            (if argon2id? "argon2id" "pbkdf2")
            (if argon2id?
                (format #f "      \"kdfParameters\": {\"memoryKib\": ~a, \"iterations\": ~a, \"parallelism\": ~a},~%"
                        (assoc-ref spec 'memory-kib)
                        (assoc-ref spec 'iterations)
                        (assoc-ref spec 'parallelism))
                "")
            key-id created-at
            (if expires-at
                (format #f "      \"expiresAt\": ~a,~%" expires-at)
                "")
            (string-join (map (lambda (draw) (format #f "\"~a\"" draw)) draws)
                         ", ")
            header envelope)))

(define cheap-argon2id
  (list (cons 'kdf 'argon2id)
        (cons 'memory-kib 64)
        (cons 'iterations 1)
        (cons 'parallelism 1)))

(display
 (format #f "{
  \"about\": \"BWK5-SYM envelopes sealed by (bewaking bewaking) 2.0.0. Sealing is deterministic once the inner salt, the GCM salt and the nonce are fixed, so this file pins the seal path and the open path.\",
  \"version\": \"BWK5\",
  \"suite\": \"BWK5-SYM\",
  \"suiteByte\": 1,
  \"license\": \"MIT\",
  \"encryptionKey\": \"~a\",
  \"signingKey\": \"~a\",
  \"envelopes\": [
~a
  ]
}
"
         encryption-key signing-key
         (string-join
          (list
           (entry "pbkdf2-empty" ""
                  #:draws '("0001020304050607"
                           "101112131415161718191a1b1c1d1e1f"
                           "202122232425262728292a2b")
                  #:expires-at 1800086400)
           (entry "pbkdf2-sentence"
                  "the quick brown fox jumps over the lazy dog"
                  #:draws '("a0a1a2a3a4a5a6a7"
                            "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
                            "c0c1c2c3c4c5c6c7c8c9cacb")
                  #:created-at 1700000000
                  #:expires-at 1700003600)
           (entry "argon2id"
                  "argon2id vector"
                  #:kdf cheap-argon2id
                  #:draws '("d0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
                            "e0e1e2e3e4e5e6e7e8e9eaebecedeeef"
                            "f0f1f2f3f4f5f6f7f8f9fafb")
                  #:created-at 1700000000))
          ",\n")))
