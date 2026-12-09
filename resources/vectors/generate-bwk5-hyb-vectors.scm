;; bewaking
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Regenerates resources/vectors/bwk5-hyb-vectors.json, the BWK5-HYB envelope
;; vectors. Run it from the repository root:
;;
;;     guix shell -m manifest.scm -- guile -L ./src \
;;       resources/vectors/generate-bwk5-hyb-vectors.scm \
;;       > resources/vectors/bwk5-hyb-vectors.json
;;
;; Every run makes a fresh key pair and fresh envelopes, because ML-KEM
;; encapsulation and X25519 draw their own randomness: the file records
;; envelopes to open, not a recipe to reproduce. The generator opens each
;; envelope before printing it, so a file it writes is one the suite can open.
;;
;;; Code:

(use-modules (rnrs bytevectors)
             (ice-9 format)
             (bewaking bwk5)
             (bewaking bewaking)
             (bewaking crypto))

(define (commitment-of envelope)
  "Return the commitment a raw BWK5-HYB body carries, as lowercase hex."
  (let* ((parts (string-split envelope #\.))
         (raw (base64url->bytes (string-ungarble-3 (list-ref parts 4)))))
    (bytes->base16 (bytevector-slice raw 1138 1154))))

(define* (entry public-key secret-key name plaintext created-at expires-at)
  "Return the JSON object for one envelope, or raise when it does not open."
  (let* ((envelope (bwk5-hyb-seal #:plaintext plaintext
                                  #:recipient-public-key public-key
                                  #:created-at created-at
                                  #:expires-at expires-at))
         (opened (bwk5-hyb-open #:sealed envelope
                                #:recipient-public-key public-key
                                #:recipient-secret-key secret-key)))
    (unless (string=? opened plaintext)
      (error "the generator produced an envelope that does not open"))
    (format #f "    {
      \"name\": \"~a\",
      \"plaintext\": \"~a\",
      \"createdAt\": ~a,
~a      \"commitmentHex\": \"~a\",
      \"envelope\": \"~a\"
    }"
            name plaintext created-at
            (if expires-at (format #f "      \"expiresAt\": ~a,~%" expires-at) "")
            (commitment-of envelope) envelope)))

(define-values (public-key secret-key) (bwk5-hybrid-keypair))
(define fingerprint (bwk5-fingerprint public-key))
(define key-id (string-append "pq-" (substring (bytes->base16 fingerprint) 0 16)))

(display
 (format #f "{
  \"about\": \"BWK5-HYB envelopes sealed by (bewaking bwk5) 1.2.0. The open path is pinned from the fixed key pair below; the seal path draws fresh KEM randomness, so it cannot be re-pinned deterministically.\",
  \"version\": \"BWK5\",
  \"suite\": \"BWK5-HYB\",
  \"key\": {
    \"keyId\": \"~a\",
    \"fingerprintHex\": \"~a\",
    \"publicKeyHex\": \"~a\",
    \"secretKeyHex\": \"~a\"
  },
  \"envelopes\": [
~a
  ]
}
"
         key-id
         (bytes->base16 fingerprint)
         (bytes->base16 public-key)
         (bytes->base16 secret-key)
         (string-join
          (list (entry public-key secret-key "empty" "" 1790000000 #f)
                (entry public-key secret-key "sentence"
                       "the quick brown fox jumps over the lazy dog"
                       1790000000 1810000000)
                (entry public-key secret-key "utf8" "zażółć gęślą jaźń"
                       1790000000 #f))
          ",\n")))
