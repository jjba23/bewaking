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
  #:use-module (bewaking bwk5)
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

(define (legacy-header-of vector)
  "The header a BWK3 vector records: its first four dot-separated fields."
  (string-join (take (string-split (field vector "envelope") #\.) 4) "."))

(define (envelope-vector-holds? vector)
  ;; These are BWK3 vectors, so they open through the legacy entry point, at
  ;; the instant they were sealed: a recorded expiry is not "expired" merely
  ;; because the file is old. The current reader must refuse them, which is the
  ;; other half of the contract issue #9 pins.
  (let ((envelope (field vector "envelope")))
    (and (string=? (legacy-header-of vector) (field vector "header"))
         (not (bwk5-envelope? envelope))
         (string=? (open-legacy-envelope
                    #:sealed envelope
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
        (open-legacy-envelope #:sealed changed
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
  ;; The recorded token is BWK3. Its payload text is still reproduced from the
  ;; vector's inputs, and the token itself is opened through the legacy path;
  ;; the default reader must not read it.
  (let* ((payload (token-payload-of vector))
         (text (with-output-to-string (lambda () (write payload)))))
    (and (string=? text (field vector "payloadText"))
         (string=? (base64-encode text) (field vector "plaintextBase64"))
         (equal? (unsafe-decrypt-token
                  #:token (field vector "token")
                  #:seal-format 'bwk3
                  #:now (field vector "now")
                  #:encryption-key (field vector "encryptionKey")
                  #:signing-key (field vector "signingKey"))
                 payload))))

(define (sealed-file-vector-holds? vector)
  (string=? (sealed-file-text #:sealed (field vector "envelope"))
            (field vector "text")))

(define wire-vectors-suite
  (suite "Wire format vectors"
         (test "every BWK3 vector opens through the legacy path"
               (assert-equal #:expect '()
                             #:got (failing-names envelope-vector-holds?
                                                   (field (vectors) "envelopes"))
                             #:name "each vector keeps its header and opens to its plaintext")
               (assert-equal #:expect '()
                             #:got (failing-names tampered-envelope-refused?
                                                   (field (vectors) "envelopes"))
                             #:name "no recorded envelope opens once its tag is altered"))
         (test "the default reader refuses BWK3 vectors"
               (assert-equal #:expect '()
                             #:got (failing-names
                                    (lambda (vector)
                                      (catch #t
                                        (lambda ()
                                          (open-envelope
                                           #:sealed (field vector "envelope")
                                           #:now (field vector "createdAt")
                                           #:encryption-key
                                           (field vector "encryptionKey")
                                           #:signing-key
                                           (field vector "signingKey"))
                                          #f)
                                        (lambda args #t)))
                                    (field (vectors) "envelopes"))
                             #:name "open-envelope never falls back to the old format"))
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
