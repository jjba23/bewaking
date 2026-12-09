;; bewaking
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

(define-module (veritas unit bwk5-spec)
  #:use-module (veritas veritas)
  #:use-module (ice-9 format)
  #:use-module (ice-9 string-fun)
  #:use-module (rnrs bytevectors)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-11)
  #:use-module (bewaking bwk5)
  #:use-module (bewaking bewaking)
  #:use-module (bewaking crypto))

;; BWK5-HYB is the hybrid post-quantum envelope of docs/bwk5.org: X25519 +
;; ML-KEM-768 key establishment, HKDF-SHA256 over a transcript, an AES-256-CBC
;; inner seal, three garbling stages, an AES-256-GCM outer seal and an unpadded
;; Base64url body.
;;
;; These tests check what the design promises rather than what the code happens
;; to do: a round trip at several payload sizes, the envelope's shape and size,
;; the fingerprint that binds the key, a flipped bit in every region of the body
;; and every header field, the wrong key, structural damage, and the single
;; refusal message every cryptographic failure is supposed to give.
;;
;; The key pairs are fixed for the whole file, because generating ML-KEM key
;; pairs is the expensive part and no test may depend on which key it got.

(define-values (alice-public alice-secret) (bwk5-hybrid-keypair))
(define-values (mallory-public mallory-secret) (bwk5-hybrid-keypair))

;; Where each raw-body field starts: suite(1), flags(1), fingerprint(16),
;; ML-KEM ciphertext(1088), X25519 ephemeral public key(32), commitment(16),
;; nonce(12), ciphertext(n), tag(16).
(define suite-offset 0)
(define flags-offset 1)
(define fingerprint-offset 2)
(define mlkem-ciphertext-offset 18)
(define x25519-public-offset 1106)
(define commitment-offset 1138)
(define nonce-offset 1154)
(define ciphertext-offset 1166)

(define (raises? thunk)
  "Return #t when calling the zero-argument @var{thunk} raises, else #f."
  (catch #t (lambda () (thunk) #f) (lambda args #t)))

(define (sealed payload)
  "Seal @var{payload} to the file's recipient key."
  (bwk5-hyb-seal #:plaintext payload #:recipient-public-key alice-public))

(define (opened sealed-envelope)
  "Open @var{sealed-envelope} with the file's recipient key pair."
  (bwk5-hyb-open #:sealed sealed-envelope
                 #:recipient-public-key alice-public
                 #:recipient-secret-key alice-secret))

(define (envelope-parts sealed-envelope)
  "The five dot-separated fields of @var{sealed-envelope}."
  (string-split sealed-envelope #\.))

(define (raw-body sealed-envelope)
  "The raw body of @var{sealed-envelope}: Base64url-decoded and ungarabled."
  (base64url->bytes (string-ungarble-3
                     (list-ref (envelope-parts sealed-envelope) 4))))

(define (join-parts parts)
  "Join @var{parts} back into an envelope string."
  (format #f "~a.~a.~a.~a.~a"
          (list-ref parts 0) (list-ref parts 1) (list-ref parts 2)
          (list-ref parts 3) (list-ref parts 4)))

(define (with-raw-body sealed-envelope raw)
  "Replace the body of @var{sealed-envelope} with @var{raw}, garbled and
   encoded again."
  (let ((parts (envelope-parts sealed-envelope)))
    (set-car! (list-tail parts 4) (string-garble-3 (bytes->base64url raw)))
    (join-parts parts)))

(define (flip-body-byte sealed-envelope offset)
  "Flip the low bit of the byte at @var{offset} in the raw body."
  (let ((raw (raw-body sealed-envelope)))
    (bytevector-u8-set! raw offset (logxor (bytevector-u8-ref raw offset) 1))
    (with-raw-body sealed-envelope raw)))

(define (flip-header-field sealed-envelope position)
  "Change the last character of the header field at @var{position}, keeping the
   envelope's shape."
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

(define (refusal-message thunk)
  "The message @var{thunk} raises, or #f when it does not raise."
  (catch #t
         (lambda () (thunk) #f)
         (lambda (key . args) (condition-message key args))))

(define (tampered-envelope-refusal)
  "The refusal a body the tag rejects gives: the reference that every
   cryptographic failure has to match."
  (let ((sealed-envelope (sealed "hello")))
    (refusal-message
     (lambda ()
       (opened (flip-body-byte sealed-envelope
                               (- (bytevector-length
                                   (raw-body sealed-envelope))
                                  1)))))))

(define (for-each-region sealed-envelope proc)
  "Call @var{proc} with a name and an offset for each region of the raw body."
  (for-each
   (lambda (region) (proc (car region) (cdr region)))
   (list (cons "suite" suite-offset)
         (cons "flags" flags-offset)
         (cons "fingerprint" fingerprint-offset)
         (cons "ML-KEM ciphertext" mlkem-ciphertext-offset)
         (cons "X25519 public key" x25519-public-offset)
         (cons "commitment" commitment-offset)
         (cons "nonce" nonce-offset)
         (cons "ciphertext" ciphertext-offset)
         (cons "tag" (- (bytevector-length (raw-body sealed-envelope)) 1)))))

(define bwk5-envelope-suite
  (suite "BWK5-HYB envelope"
         (test "a sealed envelope opens to the same string"
               (for-each
                (lambda (payload)
                  (assert-equal #:expect payload
                                #:got (opened (sealed payload))
                                #:name (format #f "~a bytes round-trip"
                                               (string-length payload))))
                (list ""
                      "a"
                      "hello"
                      "a secret that must survive the envelope"
                      (make-string 1024 #\x)
                      (make-string (* 1024 1024) #\y)
                      "zażółć gęślą jaźń")))

         (test "the envelope has the documented shape"
               (let* ((sealed-envelope (sealed "hello"))
                      (parts (envelope-parts sealed-envelope))
                      (body (list-ref parts 4))
                      (metadata (bwk5-metadata #:sealed sealed-envelope)))
                 (assert-equal #:expect 5
                               #:got (length parts)
                               #:name "five dot-separated fields")
                 (assert-equal #:expect "BWK5"
                               #:got (list-ref parts 0)
                               #:name "the version field is BWK5")
                 (assert-true
                  (and (string? (list-ref parts 1))
                       (string-prefix? "pq-" (list-ref parts 1))
                       (= 19 (string-length (list-ref parts 1))))
                  #:name "the default key id is derived from the fingerprint")
                 (assert-equal #:expect #f
                               #:got (string-any
                                      (lambda (character)
                                        (not (memv character
                                                   (string->list
                                                    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"))))
                                      body)
                               #:name "the body is unpadded Base64url")
                 (assert-true (bwk5-envelope? sealed-envelope)
                              #:name "the envelope is recognised")
                 (assert-false (bwk5-envelope? "BWK3.default.1.-.00")
                               #:name "a BWK3 envelope is not a BWK5 envelope")
                 (assert-true (integer? (assoc-ref metadata 'created-at))
                              #:name "the creation time is recorded")
                 (assert-equal #:expect #f
                               #:got (assoc-ref metadata 'expires-at)
                               #:name "no expiry is recorded by default")))

         (test "the body is the Base64url size, not the Base16 one"
               (let ((with-payload (string-length (sealed "hello")))
                     (empty (string-length (sealed ""))))
                 ;; docs/bwk5.org: about 1665 Base64url characters plus 1.78 per
                 ;; Base64 payload character. Hexadecimal costs about 2490 plus
                 ;; 2.67, so the lower bound catches a regression to Base16 as
                 ;; well.
                 (assert-true (<= empty 1700)
                              #:name "an empty payload stays under 1700 characters")
                 (assert-true (>= empty 1600)
                              #:name "and not below what the KEM material costs")
                 (assert-true (<= with-payload (+ empty 100))
                              #:name "a five-byte payload costs one inner block")))

         (test "the fingerprint binds the recipient key"
               (let* ((raw (raw-body (sealed "hello")))
                      (fingerprint (bytevector-slice raw fingerprint-offset
                                                     (+ fingerprint-offset 16))))
                 (assert-equal #:expect fingerprint
                               #:got (bwk5-fingerprint alice-public)
                               #:name "the body carries the key's fingerprint")
                 (assert-equal #:expect 16
                               #:got (bytevector-length
                                      (bwk5-fingerprint alice-public))
                               #:name "the fingerprint is 128 bits")
                 (assert-equal
                  #:expect (bytevector-slice (sha256-bytes alice-public) 0 16)
                  #:got (bwk5-fingerprint alice-public)
                  #:name "the fingerprint is SHA-256 of the public key")))

         (test "flipping one bit in any region of the body is refused"
               (let ((sealed-envelope (sealed "hello"))
                     (refusal (tampered-envelope-refusal)))
                 (for-each-region
                  sealed-envelope
                  (lambda (name offset)
                    (assert-true
                     (raises?
                      (lambda ()
                        (opened (flip-body-byte sealed-envelope offset))))
                     #:name (format #f "an altered ~a is refused" name))))
                 ;; The suite and the flags are refused by the parser, before a
                 ;; key is touched, and their message may say so. Every other
                 ;; region has to give the one cryptographic refusal, because its
                 ;; answer must not reveal which part of the body was altered.
                 (for-each
                  (lambda (region)
                    (assert-equal
                     #:expect refusal
                     #:got (refusal-message
                            (lambda ()
                              (opened (flip-body-byte sealed-envelope
                                                      (cdr region)))))
                     #:name (format #f
                                    "an altered ~a is one refusal, like a wrong key"
                                    (car region))))
                  (list (cons "fingerprint" fingerprint-offset)
                        (cons "ML-KEM ciphertext" mlkem-ciphertext-offset)
                        (cons "X25519 public key" x25519-public-offset)
                        (cons "commitment" commitment-offset)
                        (cons "nonce" nonce-offset)
                        (cons "ciphertext" ciphertext-offset)
                        (cons "tag" (- (bytevector-length
                                        (raw-body sealed-envelope))
                                       1))))))

         (test "changing a header field is refused"
               (let ((sealed-envelope (sealed "hello")))
                 (for-each
                  (lambda (position)
                    (assert-true
                     (raises?
                      (lambda ()
                        (opened (flip-header-field sealed-envelope position))))
                     #:name (format #f "header field ~a is authenticated"
                                    position)))
                  (list 1 2 3))))

         (test "the wrong key is refused"
               (let ((sealed-envelope (sealed "hello")))
                 (assert-equal
                  #:expect (tampered-envelope-refusal)
                  #:got (refusal-message
                         (lambda ()
                           (bwk5-hyb-open #:sealed sealed-envelope
                                          #:recipient-public-key mallory-public
                                          #:recipient-secret-key mallory-secret)))
                  #:name "another recipient's key is one refusal, like a wrong key")
                 (assert-equal
                  #:expect (tampered-envelope-refusal)
                  #:got (refusal-message
                         (lambda ()
                           (bwk5-hyb-open #:sealed sealed-envelope
                                          #:recipient-public-key mallory-public
                                          #:recipient-secret-key alice-secret)))
                  #:name "a public half that does not match the body is refused")))

         (test "structural damage is refused"
               (let ((sealed-envelope (sealed "hello")))
                 (assert-true
                  (raises?
                   (lambda ()
                     (opened (with-raw-body
                              sealed-envelope
                              (let ((raw (raw-body sealed-envelope)))
                                (bytevector-u8-set! raw suite-offset 3)
                                raw)))))
                  #:name "an unknown suite is refused")
                 (assert-true
                  (raises?
                   (lambda ()
                     (opened (with-raw-body
                              sealed-envelope
                              (let ((raw (raw-body sealed-envelope)))
                                (bytevector-u8-set! raw flags-offset 1)
                                raw)))))
                  #:name "a non-zero flags byte is refused")
                 (assert-true
                  (raises?
                   (lambda ()
                     (opened (with-raw-body
                              sealed-envelope
                              (bytevector-slice (raw-body sealed-envelope)
                                                0 1000)))))
                  #:name "a truncated body is refused")
                 (assert-true
                  (raises?
                   (lambda ()
                     (bwk5-hyb-open #:sealed "BWK5.default.1.-.not base64url!"
                                    #:recipient-public-key alice-public
                                    #:recipient-secret-key alice-secret)))
                  #:name "a body that is not Base64url is refused")
                 (assert-true
                  (raises?
                   (lambda ()
                     (bwk5-hyb-open #:sealed "BWK3.default.1.-.00"
                                    #:recipient-public-key alice-public
                                    #:recipient-secret-key alice-secret)))
                  #:name "a BWK3 envelope is refused")))

         (test "a doubled or missing garble stage is refused"
               (let* ((sealed-envelope (sealed "hello"))
                      (parts (envelope-parts sealed-envelope))
                      (body (list-ref parts 4)))
                 (assert-true
                  (raises?
                   (lambda ()
                     (opened (format #f "~a.~a.~a.~a.~a"
                                     (list-ref parts 0) (list-ref parts 1)
                                     (list-ref parts 2) (list-ref parts 3)
                                     (string-garble-3 body)))))
                  #:name "g3 applied twice is refused")
                 (assert-true
                  (raises?
                   (lambda ()
                     (opened (format #f "~a.~a.~a.~a.~a"
                                     (list-ref parts 0) (list-ref parts 1)
                                     (list-ref parts 2) (list-ref parts 3)
                                     (string-ungarble-3 body)))))
                  #:name "g3 skipped is refused")))

         (test "both halves of the recipient key are needed"
               (let ((sealed-envelope (sealed "hello")))
                 (assert-true
                  (raises? (lambda ()
                             (bwk5-hyb-open
                              #:sealed sealed-envelope
                              #:recipient-public-key alice-public)))
                  #:name "opening without the secret half is refused")
                 (assert-true
                  (raises? (lambda ()
                             (bwk5-hyb-open
                              #:sealed sealed-envelope
                              #:recipient-secret-key alice-secret)))
                  #:name "opening without the public half is refused, not skipped")
                 (assert-true
                  (raises? (lambda ()
                             (bwk5-hyb-open
                              #:sealed sealed-envelope
                              #:recipient-public-key
                              (bytevector-slice alice-public 0 100)
                              #:recipient-secret-key alice-secret)))
                  #:name "a public half of the wrong length is refused")))

         (test "expiry is enforced only after the tag verifies"
               ;; A fixed creation time keeps the arithmetic off the wall clock.
               (let ((sealed-envelope (bwk5-hyb-seal #:plaintext "hello"
                                                     #:recipient-public-key
                                                     alice-public
                                                     #:created-at 1000
                                                     #:ttl-seconds 60)))
                 (assert-equal #:expect "hello"
                               #:got (bwk5-hyb-open
                                      #:sealed sealed-envelope
                                      #:recipient-public-key alice-public
                                      #:recipient-secret-key alice-secret
                                      #:now 1000)
                               #:name "a fresh envelope opens")
                 (assert-equal #:expect "hello"
                               #:got (bwk5-hyb-open
                                      #:sealed sealed-envelope
                                      #:recipient-public-key alice-public
                                      #:recipient-secret-key alice-secret
                                      #:now 1060)
                               #:name "the expiry second itself still opens")
                 (let ((message (refusal-message
                                 (lambda ()
                                   (bwk5-hyb-open
                                    #:sealed sealed-envelope
                                    #:recipient-public-key alice-public
                                    #:recipient-secret-key alice-secret
                                    #:now 2000)))))
                   (assert-true (string? message)
                                #:name "an expired envelope is refused")
                   (assert-false (string=? message (tampered-envelope-refusal))
                                 #:name "expiry is the one distinguishable answer")
                   (assert-true (and (string-contains message "expired") #t)
                                #:name "and the message says so"))
                 (assert-true
                  (string? (refusal-message
                            (lambda ()
                              (bwk5-hyb-open
                               #:sealed sealed-envelope
                               #:recipient-public-key alice-public
                               #:recipient-secret-key alice-secret
                               #:now 1100
                               #:max-age-seconds 10))))
                  #:name "max-age bounds an envelope that has not expired yet")
                 ;; The tag comes first: an expired envelope that was also
                 ;; altered gives the uniform refusal, not the expiry answer, so
                 ;; expiry cannot be used to probe a forged envelope.
                 (assert-equal
                  #:expect (tampered-envelope-refusal)
                  #:got (refusal-message
                         (lambda ()
                           (opened (flip-body-byte
                                    sealed-envelope
                                    (- (bytevector-length
                                        (raw-body sealed-envelope))
                                       1)))))
                  #:name "a tampered envelope is refused as tampered, not as expired")))

         (test "sealing twice gives two envelopes"
               (assert-false (string=? (sealed "hello") (sealed "hello"))
                             #:name "a fresh KEM share and nonce each time")
               (assert-false (string-contains (sealed "hello") "hello")
                             #:name "the payload does not appear in the envelope"))))

;; The key file is the transport for a recipient key pair: text, so it survives
;; a copy-paste, a backup and a diff, and so a second implementation can read it
;; with nothing but a hex decoder. These tests pin the shape docs/bwk5.org
;; specifies and, just as importantly, that a file which is short, long, has a
;; bad character or names an unknown version is refused whole rather than used
;; in part.
(define bwk5-key-file-suite
  (suite "BWK5 key files"
         (test "a key pair round-trips through the text form"
               (let* ((text (bwk5-key-text #:public-key alice-public
                                           #:secret-key alice-secret))
                      (parsed (bwk5-parse-key-text text)))
                 (assert-true (string-prefix? "bewaking-bwk5-key 1\n" text)
                              #:name "the file names its format and version")
                 (assert-equal #:expect "pq-"
                               #:got (substring (assoc-ref parsed 'key-id) 0 3)
                               #:name "the key id defaults to the fingerprint form")
                 (assert-equal #:expect alice-public
                               #:got (assoc-ref parsed 'public-key)
                               #:name "the public half survives")
                 (assert-equal #:expect alice-secret
                               #:got (assoc-ref parsed 'secret-key)
                               #:name "the secret half survives")
                 (assert-equal #:expect (bwk5-fingerprint alice-public)
                               #:got (bwk5-fingerprint
                                      (assoc-ref parsed 'public-key))
                               #:name "and the fingerprint still names the key")))

         (test "a public-only file carries no secret"
               (let* ((text (bwk5-public-key-text #:public-key alice-public))
                      (parsed (bwk5-parse-key-text text)))
                 (assert-true (string-prefix? "bewaking-bwk5-public 1\n" text)
                              #:name "the public form names itself")
                 (assert-equal #:expect alice-public
                               #:got (assoc-ref parsed 'public-key)
                               #:name "the public half survives")
                 (assert-equal #:expect #f
                               #:got (assoc-ref parsed 'secret-key)
                               #:name "there is no secret in it")))

         (test "a chosen key id is kept and validated"
               (let ((text (bwk5-key-text #:key-id "pq-2026a"
                                          #:public-key alice-public
                                          #:secret-key alice-secret)))
                 (assert-equal #:expect "pq-2026a"
                               #:got (assoc-ref (bwk5-parse-key-text text)
                                                'key-id)
                               #:name "a label survives the round trip"))
               (assert-true (raises?
                             (lambda ()
                               (bwk5-key-text #:key-id "has a space"
                                              #:public-key alice-public
                                              #:secret-key alice-secret)))
                            #:name "a key id with whitespace is refused")
               (assert-true (raises?
                             (lambda ()
                               (bwk5-key-text #:key-id "has.a.dot"
                                              #:public-key alice-public
                                              #:secret-key alice-secret)))
                            #:name "a key id with a dot is refused"))

                  (test "a damaged key file is refused whole"
               (let* ((good (bwk5-key-text #:public-key alice-public
                                          #:secret-key alice-secret))
                     (one-byte-short
                      (string-join
                       (map (lambda (line)
                              (if (string-prefix? "secret " line)
                                  (substring line 0 (- (string-length line) 2))
                                  line))
                            (string-split good #\newline))
                       "\n")))
                 (assert-equal #:expect (length (string-split good #\newline))
                               #:got (length (string-split
                                              (bwk5-key-text
                                               #:public-key alice-public
                                               #:secret-key alice-secret)
                                              #\newline))
                               #:name "the same input writes the same file")
                 (assert-true
                  (raises?
                   (lambda ()
                     (bwk5-key-text #:public-key alice-public
                                    #:secret-key (bytevector-slice
                                                 alice-secret 0 2431))))
                  #:name "the writer refuses a secret of the wrong length")
                 (assert-true
                  (raises?
                   (lambda ()
                     (bwk5-key-text #:public-key mallory-public
                                    #:secret-key alice-secret)))
                  #:name "the writer refuses a pair whose halves disagree")
                 (for-each
                  (lambda (case)
                    (assert-true (raises? (lambda ()
                                            (bwk5-parse-key-text (cdr case))))
                                 #:name (car case)))
                  (list (cons "an empty file is refused" "")
                        (cons "another format is refused"
                              (string-replace-substring good
                                                        "bewaking-bwk5-key"
                                                        "bewaking-bwk5-keys"))
                        (cons "an unknown version is refused"
                              (string-replace-substring good
                                                        "bewaking-bwk5-key 1"
                                                        "bewaking-bwk5-key 2"))
                        (cons "a missing public line is refused"
                              (string-join
                               (filter (lambda (line)
                                         (not (string-prefix? "public " line)))
                                       (string-split good #\newline))
                               "\n"))
                        (cons "a secret line in a public-only file is refused"
                              (string-replace-substring good
                                                        "bewaking-bwk5-key"
                                                        "bewaking-bwk5-public"))
                        (cons "a truncated secret is refused one-byte-short"
                              one-byte-short)
                        (cons "a non-hexadecimal public key is refused"
                              (string-replace-substring good "public "
                                                        "public zz"))
                        (cons "an unknown field is refused"
                              (string-append good "\nextra 1\n"))
                        (cons "a short public key is refused"
                              (string-append "bewaking-bwk5-public 1\n"
                                             "key-id pq-x\n"
                                             "public 00ff\n"))))))

         (test "the two halves of a key pair are checked against each other"
               (assert-true (bwk5-ml-kem-half-matches? alice-public alice-secret)
                            #:name "a matching pair is recognised")
               (assert-false (bwk5-ml-kem-half-matches? mallory-public
                                                       alice-secret)
                             #:name "a public half from another pair is caught")
               (assert-true (raises?
                             (lambda ()
                               (bwk5-ml-kem-half-matches?
                                alice-public
                                (bytevector-slice alice-secret 0 2400))))
                            #:name "a secret of the wrong length is refused"))))

;; The header bytes are authenticated as they appear, so the opener must accept
;; only the spelling this library writes. These tests exist because a review
;; found that `+1000', `01000' and `1000' were three spellings of one envelope
;; that all opened: any deny-list or single-use table keyed on the envelope
;; string would have missed two of them.
;;
;; The key-file error test is a regression test for a leak rather than a
;; correctness bug: the parser used to quote the offending line, and the only
;; lines that could fail were the `public' and `secret' ones - so one stray space
;; printed a key half into a terminal, a log or a bug report.
(define bwk5-hardening-suite
  (suite "BWK5 header and key-file hardening"
         (test "only the canonical stamp spelling opens"
               (let* ((sealed-envelope (bwk5-hyb-seal #:plaintext "hello"
                                                     #:recipient-public-key
                                                     alice-public
                                                     #:created-at 1000))
                      (parts (envelope-parts sealed-envelope))
                      (re-spelled
                       (lambda (position field)
                         (set-car! (list-tail parts position) field)
                         (format #f "~a.~a.~a.~a.~a"
                                 (list-ref parts 0) (list-ref parts 1)
                                 (list-ref parts 2) (list-ref parts 3)
                                 (list-ref parts 4)))))
                 (assert-equal #:expect "hello"
                               #:got (opened sealed-envelope)
                               #:name "the canonical envelope opens")
                 (let ((plus (re-spelled 2 "+1000")))
                   (assert-false (bwk5-envelope? plus)
                                 #:name "a created-at with a plus sign is not an envelope")
                   (assert-error (lambda () (opened plus))
                                 #:name "and it is refused"))
                 (let ((padded (re-spelled 2 "01000")))
                   (assert-false (bwk5-envelope? padded)
                                 #:name "a zero-padded created-at is not an envelope")
                   (assert-error (lambda () (opened padded))
                                 #:name "and it is refused"))
                 (let ((expires (re-spelled 3 "+1060")))
                   (assert-false (bwk5-envelope? expires)
                                 #:name "a plus sign in expires-at is not an envelope"))))

         (test "a non-integer timestamp is refused when sealing"
               (for-each
                (lambda (case)
                  (assert-true (raises? (cdr case)) #:name (car case)))
                (list (cons "a float created-at is refused"
                            (lambda ()
                              (bwk5-hyb-seal #:plaintext "x"
                                             #:recipient-public-key alice-public
                                             #:created-at 1000.0)))
                      (cons "a float expiry is refused"
                            (lambda ()
                              (bwk5-hyb-seal #:plaintext "x"
                                             #:recipient-public-key alice-public
                                             #:expires-at 2000.5)))
                      (cons "a float ttl is refused"
                            (lambda ()
                              (bwk5-hyb-seal #:plaintext "x"
                                             #:recipient-public-key alice-public
                                             #:ttl-seconds 60.5))))))

         (test "a key id longer than the format allows is refused"
               (let ((long-id (make-string 129 #\a)))
                 (assert-true (raises? (lambda ()
                                         (bwk5-hyb-seal
                                          #:plaintext "x"
                                          #:recipient-public-key alice-public
                                          #:key-id long-id)))
                              #:name "sealing with an oversized key id is refused")
                 (assert-true (raises? (lambda ()
                                         (bwk5-key-text #:key-id long-id
                                                        #:public-key alice-public
                                                        #:secret-key alice-secret)))
                              #:name "and so is writing a key file with one")
                 (let ((control-id (string-append "a"
                                                  (string (integer->char 0))
                                                  "b")))
                   (assert-true (raises? (lambda ()
                                           (bwk5-hyb-seal
                                            #:plaintext "x"
                                            #:recipient-public-key alice-public
                                            #:key-id control-id)))
                                #:name "a control character in a key id is refused")
                   (assert-true (raises? (lambda ()
                                           (bwk5-key-text #:key-id control-id
                                                          #:public-key
                                                          alice-public
                                                          #:secret-key
                                                          alice-secret)))
                                #:name "and so is writing a key file with one"))))

         (test "a key-file error never quotes the line"
               (let* ((good (bwk5-key-text #:public-key alice-public
                                           #:secret-key alice-secret))
                      ;; One extra space is what a paste or an editor does; the
                      ;; line then has three fields and is refused.
                      (broken (string-replace-substring good "secret " "secret  "))
                      (message (refusal-message
                                (lambda () (bwk5-parse-key-text broken))))
                      (secret-hex (substring (list-ref (string-split good
                                                                     #\newline)
                                                       3)
                                             7)))
                 (assert-true (string? message)
                              #:name "the file is refused")
                 (assert-false (string-contains message secret-hex)
                               #:name "and the message does not contain the secret")
                 (assert-false (and (string-contains message "secret  ") #t)
                               #:name "nor the offending line")))))

(define (spec)
  (veritas-run bwk5-envelope-suite bwk5-key-file-suite
               bwk5-hardening-suite))
