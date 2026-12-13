;; bewaking
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

(define-module (veritas unit bewaking-spec)
  #:use-module (veritas veritas)
  #:use-module (bewaking bewaking)
  #:use-module (bewaking crypto)
  #:use-module (ice-9 string-fun)
  #:use-module (rnrs bytevectors)
  #:use-module (uuid generate))

(set! *random-state*
      (random-state-from-platform))

(define char-pool
  (string->list "abcdefghijklmnopqrstuvwxyz0123456789"))

(define (get-random-char)
  (list-ref char-pool
            (random (length char-pool))))

(define (generate-random-string length)
  (list->string (let loop
                  ((count 0)
                   (chars '()))
                  (if (= count length)
                      (reverse chars)
                      (loop (+ count 1)
                            (cons (get-random-char) chars))))))

(define (raises? thunk)
  "Return #t when calling the zero-argument @var{thunk} raises, else #f."
  (catch #t (lambda () (thunk) #f) (lambda args #t)))

(define get-owner-details
  (lambda ()
    `((id . "444959d3-7a8e-455e-b608-31e35145a2fa")
      (email . "someone@jointhefreeworld.org")
      (name . "Legolas son of Thandruil")
      (permissions byggsteg:modify-permissions
                   byggsteg:job-create
                   byggsteg:job-delete
                   byggsteg:profile-create
                   byggsteg:profile-delete
                   byggsteg:user-create
                   byggsteg:user-delete))))

(define some-valid-encryption-key
  "952e0690-6c3b-4828-b191-961bf98d055c")

(define some-valid-signing-key
  "503f5869-0a3c-4460-971f-5a88662de3fc")

;; ====== Frozen envelopes of the earlier format versions ======
;;
;; These strings were sealed by the released code from *before* version 3
;; existed (commit 4ffd244), with the two keys above and the key id "2026a",
;; and are kept verbatim here. They used to be opened for compatibility; now
;; the module reads only BWK3, so they are kept as *rejection* fixtures: every
;; one of them must be refused, with no plaintext and no metadata, exactly like
;; arbitrary text. That way a reintroduced reader for an old format would fail
;; the suite instead of slipping in.
;;
;;   BWK1 carries no timestamps and authenticates with an HMAC over
;;   "BWK1.<key-id>.<body>"; BWK2 adds the two timestamps to header and MAC.
;;
;; They are also the realistic thing an attacker would paste at a token API, so
;; they double as "pasted someone else's old token" coverage.

(define bwk1-envelope
  "BWK1.2026a.3d3d777446656270514d637a49705634384c6c4e426a7a306f6d31314f6c6749434a464456574d2b7a78334965726c306e69364f65543745716e6d4d774947323348527536564e5844523777372b31586b56476473463255.5127137487dd307f4e0a4d69c06706983944369f0200166d500e0988f466982a")

(define bwk2-envelope
  "BWK2.2026a.1791715315.1791718915.3d3d774f3141672b664b4e6b77436a364939715936726c6b4e6e4d334c41476d744a37445a5831483663482b4e7a76653174626d556a2f426d4f647779384e773066495476422b4141794265312f31586b56476473463255.acb8a942c0cb195c275de2d89b4c984479437f1f6d62a097650fb395087e8ae1")

(define bwk2-no-expiry-envelope
  "BWK2.2026a.1791715315.-.3d3d77512f794e4d546b45364f5a624263347749386a4f574a447267354e72574d774c512b2b6f6732445a3647744373696c62756a4a5875724e5544754369664d57443432484a4643316f45383831586b56476473463255.e4fdbe668517e8a1e3f08b1f1c1c03d2b126df8e17c8d3967a17b051b9e455c3")

;; A bare, pre-versioning Base16 token (the shape the CLI used to emit).
(define bare-base16-token
  "3d4d714938487a384a56717573394169")


(define generate-token-suite
  (suite "generate-token"
         (test "works properly with correct details"
               (assert-true (let* ((get-owner-details get-owner-details)
                                   (t (generate-token #:encryption-key
                                       some-valid-encryption-key
                                       #:signing-key some-valid-signing-key
                                       #:get-owner-details get-owner-details)))
                              (display (format #f "\nowner-details: ~s\n"
                                               (get-owner-details)))
                              (display (format #f "\ngenerate-token: ~a\n" t))
                              (and (not (equal? #f t))
                                   (not (equal? "" t))
                                   (not (equal? '() t))))))))

(define (a-fresh-token)
  (generate-token #:encryption-key some-valid-encryption-key
                  #:signing-key some-valid-signing-key
                  #:get-owner-details get-owner-details))

(define decode-token-suite
  (suite "Decryption"
         (test "decrypt-token"
               (assert-false (decrypt-token #:encryption-key
                                            some-valid-encryption-key
                                            #:signing-key "some-signing-key"
                                            #:token (a-fresh-token))
                             #:name
                             "fails gracefully when signing key is not valid")
               (assert-false (decrypt-token #:encryption-key
                                            some-valid-encryption-key
                                            #:signing-key
                                            some-valid-signing-key
                                            #:token "some-token")
                             #:name "fails gracefully when token is not valid")
               (assert-true (let ((d (decrypt-token #:encryption-key
                                                    some-valid-encryption-key
                                                    #:signing-key
                                                    some-valid-signing-key
                                                    #:token (a-fresh-token))))
                              (and d
                                   (equal? (assoc-ref d 'owner-name)
                                           "Legolas son of Thandruil")
                                   (equal? (assoc-ref d 'owner-email)
                                           "someone@jointhefreeworld.org")))
                            #:name "works properly with valid token"))))

(define lossless-token-suite
  (suite "Lossless Token Decryption"
         (test "lossless-token"

               (assert-true (let* ((get-owner-details get-owner-details)
                                   (t (generate-token #:encryption-key
                                       some-valid-encryption-key
                                       #:signing-key some-valid-signing-key
                                       #:get-owner-details get-owner-details))
                                   (d (decrypt-token #:encryption-key
                                       some-valid-encryption-key
                                       #:signing-key some-valid-signing-key
                                       #:token t)))
                              (display (format #f "\nowner-details: ~s\n"
                                               (get-owner-details)))
                              (display (format #f "\ngenerate-token: ~a\n" t))
                              (display (format #f "\ndecoded: ~a\n" d))
                              (and (equal? (assoc-ref d
                                                      'owner-id)
                                           (assoc-ref (get-owner-details)
                                                      'id))
                                   (equal? (assoc-ref d
                                                      'owner-permissions)
                                           (assoc-ref (get-owner-details)
                                                      'permissions))
                                   (equal? (assoc-ref d
                                                      'owner-email)
                                           (assoc-ref (get-owner-details)
                                                      'email))))
                            #:name "works properly with correct details"))))

(define garble-ungarble-string-suite
  (suite "Garbling and Ungarbling"
         (test "garble-ungarble"
               (assert-equal #:expect "dlrow"
                             #:got (string-garble "world"))
               (assert-equal #:expect "lrow"
                             #:got (string-garble "worl"))
               (assert-equal #:expect "row"
                             #:got (string-garble "wor"))
               (assert-equal #:expect "ow"
                             #:got (string-garble "wo"))
               (assert-equal #:expect "w"
                             #:got (string-garble "w"))
               (assert-equal #:expect "dlrow olleh"
                             #:got (string-garble "hello world"))
               (assert-equal #:expect "hello world"
                             #:got (string-ungarble (string-garble
                                                     "hello world")))
               (let ((some-random-string (generate-random-string 128)))
                 (assert-equal #:expect some-random-string
                               #:got (string-ungarble (string-garble
                                                       some-random-string)))))))

(define (make-garble-test-string length)
  "Return a deterministic ASCII string of @var{length} characters whose bytes
   vary with position, so a reordering transform cannot hide as the identity."
  (list->string
   (let loop ((index 0) (chars '()))
     (if (= index length)
         (reverse chars)
         (loop (+ index 1)
               (cons (integer->char (+ 33 (modulo index 90))) chars))))))

(define bwk5-garble-suite
  (suite "BWK5 garbling stages"
         (test "g1, g2 and g3 round-trip every length from 0 to 256"
               (let loop ((length 0))
                 (if (> length 256)
                     #t
                     (let ((s (make-garble-test-string length)))
                       (assert-equal #:expect s
                                     #:got (string-ungarble (string-garble s))
                                     #:name (format #f "g1 round-trips at length ~a" length))
                       (assert-equal #:expect s
                                     #:got (string-ungarble-2 (string-garble-2 s))
                                     #:name (format #f "g2 round-trips at length ~a" length))
                       (assert-equal #:expect s
                                     #:got (string-ungarble-3 (string-garble-3 s))
                                     #:name (format #f "g3 round-trips at length ~a" length))
                       (assert-equal #:expect length
                                     #:got (string-length (string-garble-2 s))
                                     #:name (format #f "g2 preserves length ~a" length))
                       (assert-equal #:expect length
                                     #:got (string-length (string-garble-3 s))
                                     #:name (format #f "g3 preserves length ~a" length))
                       (loop (+ length 1))))))
         (test "g1, g2 and g3 round-trip random ASCII strings"
               (let loop ((iteration 0))
                 (if (= iteration 100)
                     #t
                     (let* ((length (random 257))
                            (s (generate-random-string length)))
                       (assert-equal #:expect s
                                     #:got (string-ungarble (string-garble s))
                                     #:name (format #f "g1 random round-trip ~a" iteration))
                       (assert-equal #:expect s
                                     #:got (string-ungarble-2 (string-garble-2 s))
                                     #:name (format #f "g2 random round-trip ~a" iteration))
                       (assert-equal #:expect s
                                     #:got (string-ungarble-3 (string-garble-3 s))
                                     #:name (format #f "g3 random round-trip ~a" iteration))
                       (assert-equal #:expect length
                                     #:got (string-length (string-garble-2 s))
                                     #:name (format #f "g2 random length ~a" iteration))
                       (assert-equal #:expect length
                                     #:got (string-length (string-garble-3 s))
                                     #:name (format #f "g3 random length ~a" iteration))
                       (loop (+ iteration 1))))))
         (test "g2 and g3 are not involutions at length 3 and above"
               (let loop ((length 3))
                 (if (> length 256)
                     #t
                     (let ((s (make-garble-test-string length)))
                       (assert-false (string=? (string-garble-2 s)
                                               (string-ungarble-2 s))
                                     #:name (format #f "g2 is not its own inverse at length ~a" length))
                       (assert-false (string=? (string-garble-3 s)
                                               (string-ungarble-3 s))
                                     #:name (format #f "g3 is not its own inverse at length ~a" length))
                       (loop (+ length 1))))))
         (test "lengths 0, 1 and 2 are the identity or a swap"
               (assert-equal #:expect "" #:got (string-garble-2 ""))
               (assert-equal #:expect "a" #:got (string-garble-2 "a"))
               (assert-equal #:expect "ba" #:got (string-garble-2 "ab"))
               (assert-equal #:expect "" #:got (string-garble-3 ""))
               (assert-equal #:expect "a" #:got (string-garble-3 "a"))
               (assert-equal #:expect "ba" #:got (string-garble-3 "ab")))
         (test "known outputs pin the three and four part permutations"
               (assert-equal #:expect "febadc"
                             #:got (string-garble-2 "abcdef"))
               (assert-equal #:expect "gfebadc"
                             #:got (string-garble-2 "abcdefg"))
               (assert-equal #:expect "hgdcbafe"
                             #:got (string-garble-3 "abcdefgh"))
               (assert-equal #:expect "ihgdcbafe"
                             #:got (string-garble-3 "abcdefghi")))
         (test "a wrong inverse does not round-trip"
               (let ((s (make-garble-test-string 16)))
                 (assert-false (string=? s (string-ungarble-2 (string-garble-3 s)))
                               #:name "ungarble-2 does not reverse g3")
                 (assert-false (string=? s (string-ungarble-3 (string-garble-2 s)))
                               #:name "ungarble-3 does not reverse g2")))))

(define has-needed-permissions-suite
  (suite "Permissions"
         (test "has-needed-permissions?"
               (assert-false (has-needed-permissions? #:present '()
                                                      #:needed '(admin)))
               (assert-true (has-needed-permissions? #:present '(admin)
                                                     #:needed '(admin)))
               (assert-false (has-needed-permissions? #:present '(reader)
                                                      #:needed '(admin)))
               (assert-true (has-needed-permissions? #:present '(reader admin)
                                                     #:needed '(admin)))
               (assert-true (has-needed-permissions? #:present '(admin reader)
                                                     #:needed '(admin reader)))
               (assert-true (has-needed-permissions? #:present '(reader admin)
                                                     #:needed '(admin reader)))
               (assert-false (has-needed-permissions? #:present '(reader
                                                                  legolas)
                                                      #:needed '(admin reader)))
               (assert-false (has-needed-permissions? #:present '()
                                                      #:needed '(admin reader)))

               )))

(define is-token-expired-suite
  (suite "Token expiry"
         (test "is-token-expired?"
               (assert-true (is-token-expired? #:token '((token-expires-at . 1)))
                            #:name "a token whose expiry is in the past is expired")
               (assert-false (is-token-expired? #:token
                                                `((token-expires-at . ,(+ (current-time)
                                                                          3600))))
                             #:name "a token whose expiry is in the future is not expired")
               (assert-false (is-token-expired? #:token
                                                '((token-expires-at . 999999999999)))
                             #:name "a far-future token is not expired")
               (assert-error (lambda ()
                               (is-token-expired? #:token '((token-id . "x"))))
                             #:name "a missing token-expires-at raises an error")
               (assert-error (lambda ()
                               (is-token-expired? #:token
                                                  '((token-expires-at . "soon"))))
                             #:name "a malformed token-expires-at raises an error"))))

(define token-helpers-suite
  (suite "Token validity helpers"
         (test "token-remaining-seconds and token-valid?"
               (assert-true (> (token-remaining-seconds
                                #:token `((token-expires-at . ,(+ (current-time)
                                                                 100))))
                               0)
                            #:name "remaining seconds is positive for a live token")
               (assert-true (< (token-remaining-seconds
                                #:token '((token-expires-at . 1))) 0)
                            #:name "remaining seconds is negative for an expired token")
               (assert-error (lambda ()
                               (token-remaining-seconds #:token '()))
                             #:name "a missing expiry raises an error")
               (let* ((t (generate-token #:encryption-key
                                         some-valid-encryption-key
                                         #:signing-key some-valid-signing-key
                                         #:get-owner-details get-owner-details))
                      (d (decrypt-token #:encryption-key
                                        some-valid-encryption-key
                                        #:signing-key
                                        some-valid-signing-key
                                        #:token t)))
                 (assert-true (token-valid? #:token d)
                              #:name "a freshly generated token is valid")
                 (assert-false (is-token-expired? #:token d)
                               #:name "a freshly generated token is not expired")))))

(define generic-object-suite
  (suite "Generic object encryption"
         (test "encrypt-object and decrypt-object"
               (let ((payload '((user . "joe")
                                (age . 42)
                                (roles admin editor)
                                (tags "a" "b")
                                (nested . ((x . 1) (y . 2))))))
                 (let ((sealed (encrypt-object #:payload payload
                                               #:encryption-key
                                               some-valid-encryption-key
                                               #:signing-key
                                               some-valid-signing-key)))
                   (assert-true (and (string? sealed)
                                     (> (string-length sealed) 0))
                                #:name "sealing produces a non-empty string")
                   (assert-equal #:expect payload
                                 #:got (decrypt-object #:object sealed
                                                       #:encryption-key
                                                       some-valid-encryption-key
                                                       #:signing-key
                                                       some-valid-signing-key)
                                 #:name "round-trips an arbitrary alist payload")
                   (assert-false (decrypt-object #:object sealed
                                                 #:encryption-key
                                                 some-valid-encryption-key
                                                 #:signing-key
                                                 "wrong-signing-key")
                                 #:name "fails gracefully with a wrong signing key")))
               (assert-equal #:expect "just a string"
                             #:got (decrypt-object #:object
                                                   (encrypt-object #:payload
                                                                   "just a string"
                                                                   #:encryption-key
                                                                   some-valid-encryption-key
                                                                   #:signing-key
                                                                   some-valid-signing-key)
                                                   #:encryption-key
                                                   some-valid-encryption-key
                                                   #:signing-key
                                                   some-valid-signing-key)
                             #:name "round-trips a plain string payload")
               (assert-equal #:expect 1234
                             #:got (decrypt-object #:object
                                                   (encrypt-object #:payload 1234
                                                                   #:encryption-key
                                                                   some-valid-encryption-key
                                                                   #:signing-key
                                                                   some-valid-signing-key)
                                                   #:encryption-key
                                                   some-valid-encryption-key
                                                   #:signing-key
                                                   some-valid-signing-key)
                             #:name "round-trips a number payload")
               (assert-equal #:expect '(1 2 3)
                             #:got (decrypt-object #:object
                                                   (encrypt-object #:payload '(1 2 3)
                                                                   #:encryption-key
                                                                   some-valid-encryption-key
                                                                   #:signing-key
                                                                   some-valid-signing-key)
                                                   #:encryption-key
                                                   some-valid-encryption-key
                                                   #:signing-key
                                                   some-valid-signing-key)
                             #:name "round-trips a list payload"))
         (test "decrypted data is data, never code"
               ;; The payload is parsed with `read', which does not evaluate.
               ;; Guile's `#.' read-eval syntax is off by default, so a sealed
               ;; value that *looks* like a program comes back as the string it
               ;; was sealed as — knowing the format buys no code execution.
               (assert-true (raises? (lambda ()
                                       (read (open-input-string "#.(+ 1 2)"))))
                            #:name "Guile refuses the #. read-eval syntax")
               (assert-equal #:expect "#.(+ 1 2)"
                             #:got (decrypt-object
                                    #:object (encrypt-object
                                              #:payload "#.(+ 1 2)"
                                              #:encryption-key
                                              some-valid-encryption-key
                                              #:signing-key
                                              some-valid-signing-key)
                                    #:encryption-key
                                    some-valid-encryption-key
                                    #:signing-key
                                    some-valid-signing-key)
                             #:name "a sealed payload that looks like code stays a string"))))

(define (tamper-hex-at s i)
  "Return @var{s} with the character at index @var{i} replaced by a different
   hexadecimal digit, to simulate tampering."
  (let* ((ch (string-ref s i))
         (replacement (if (char=? ch #\0) #\1 #\0))
         (prefix (substring s 0 i))
         (suffix (substring s (+ i 1) (string-length s))))
    (string-append prefix (string replacement) suffix)))

(define (refusal-text thunk)
  "Return the text of the error @var{thunk} raises, or the string \"(no error)\"
   when it returns at all, so that two refusals can be compared with
   =assert-equal= instead of merely both being known to raise."
  (catch #t (lambda () (thunk) "(no error)")
         (lambda args (format #f "~a" args))))

;; ====== The refusal must not enumerate the keyring ======
;;
;; A key id travels in the clear, so an attacker can put any label in a token and
;; watch how the attempt is refused. If an unknown label failed differently from
;; a bad tag — or if the message merely named the label — the refusal would tell
;; them which key ids a deployment configures. Every "we could not open this"
;; cause therefore has to produce one identical answer.

(define atomic-keyring
  '( ("2026a" (encryption-key . "fixture-encryption-key-2026a-a-0000000001")
               (signing-key . "fixture-signing-key-2026a-a-0000000001"))))

(define (keyring-with-window extra)
  `(("2026a" (encryption-key . "fixture-encryption-key-2026a-a-0000000001")
             (signing-key . "fixture-signing-key-2026a-a-0000000001")
             ,@extra)))

(define (keyring-sealed-object)
  (encrypt-object #:payload '((v . 1)) #:keyring atomic-keyring
                  #:key-id "2026a"))

(define (relabel-key-id sealed key-id)
  "Return @var{sealed} with its key id replaced by @var{key-id}, as an attacker
   probing with a made-up label would."
  (string-replace-substring sealed "BWK5.2026a."
                            (string-append "BWK5." key-id ".")))

(define (open-by-keyring sealed keyring now)
  (open-envelope #:sealed sealed #:keyring keyring #:now now))

(define (key-id-nobody-configured)
  "a-label-nobody-configured")

(define (unknown-key-id-refusal)
  (refusal-text
   (lambda ()
     (open-by-keyring (relabel-key-id (keyring-sealed-object)
                                      (key-id-nobody-configured))
                      atomic-keyring 1000))))

(define (missing-entry-refusal)
  (refusal-text
   (lambda ()
     (open-by-keyring (keyring-sealed-object)
                      '( ("other" (encryption-key . "e")
                                  (signing-key . "s")))
                      1000))))

(define (retired-key-refusal)
  (refusal-text
   (lambda ()
     (open-by-keyring (keyring-sealed-object)
                      (keyring-with-window '((not-after . 1000)))
                      2000))))

(define (inactive-key-refusal)
  (refusal-text
   (lambda ()
     (open-by-keyring (keyring-sealed-object)
                      (keyring-with-window '((not-before . 9999999999)))
                      1))))

(define (tampered-body-refusal)
  (let ((sealed (keyring-sealed-object)))
    (refusal-text
     (lambda ()
       (open-envelope
        #:sealed (tamper-hex-at sealed (quotient (string-length sealed) 2))
        #:keyring atomic-keyring #:now 1000)))))

(define (expired-refusal)
  ;; The deliberate exception: this is only reached once the tag has proved the
  ;; envelope genuine, so an operator can be told that live data went stale
  ;; without telling an attacker anything the header does not already show.
  (refusal-text
   (lambda ()
     (open-envelope
      #:sealed (seal-envelope #:plaintext "x"
                              #:encryption-key some-valid-encryption-key
                              #:signing-key some-valid-signing-key
                              #:expires-at 1000)
      #:encryption-key some-valid-encryption-key
      #:signing-key some-valid-signing-key))))

(define (sealed-envelope-example)
  (seal-envelope #:plaintext "top secret payload"
                 #:encryption-key some-valid-encryption-key
                 #:signing-key some-valid-signing-key))

(define (envelope-round-trip-value)
  (open-envelope #:sealed (sealed-envelope-example)
                 #:encryption-key some-valid-encryption-key
                 #:signing-key some-valid-signing-key))

(define (tampered-envelope-rejected?)
  (let ((sealed (sealed-envelope-example)))
    (raises? (lambda ()
               (open-envelope #:sealed (tamper-hex-at
                                        sealed
                                        (quotient (string-length sealed) 2))
                              #:encryption-key some-valid-encryption-key
                              #:signing-key some-valid-signing-key)))))

(define (wrong-signing-key-rejected?)
  (raises? (lambda ()
             (open-envelope #:sealed (sealed-envelope-example)
                            #:encryption-key some-valid-encryption-key
                            #:signing-key "some-other-signing-key"))))

(define (tampered-header-rejected? sealed index value)
  "Return #t when replacing envelope field @var{index} with @var{value} makes
   the envelope impossible to open, i.e. when that field is authenticated."
  (raises? (lambda ()
             (open-envelope #:sealed (with-envelope-field sealed index value)
                            #:encryption-key some-valid-encryption-key
                            #:signing-key some-valid-signing-key))))

(define (mutated-envelope-rejected? sealed)
  "Return #t when no ciphertext-shaped mutation of @var{sealed} can be opened.

   Every non-marker digit of the value is flipped in turn; with the source code
   public, that is the cheapest forgery attempt there is — take a genuine
   token and edit it. Each mutation must be refused."
  (let loop ((index 0))
    (cond ((= index (string-length sealed)) #t)
          ((member (string-ref sealed index)
                   '(#\. #\- #\B #\W #\K #\3))
           (loop (+ index 1)))
          ((raises? (lambda ()
                      (open-envelope #:sealed (tamper-hex-at sealed index)
                                     #:encryption-key
                                     some-valid-encryption-key
                                     #:signing-key
                                     some-valid-signing-key)))
           (loop (+ index 1)))
          (else #f))))

(define (with-envelope-field sealed index value)
  "Return @var{sealed} with dot-separated field @var{index} replaced by
   @var{value}, as an attacker editing the cleartext header would."
  (let ((fields (string-split sealed #\.)))
    (list-set! fields index value)
    (string-join fields ".")))

(define (envelope-body sealed)
  "Return the sealed body of @var{sealed}, whichever version it is."
  (let ((fields (string-split sealed #\.)))
    (if (string=? (car fields) "BWK1")
        (list-ref fields 2)
        (list-ref fields 4))))

(define (mac-key-option-gone?)
  ;; Sealing and opening no longer take a MAC key. Passing one is a loud error
  ;; rather than a silently ignored security parameter.
  ;;
  ;; The call is assembled with `apply' so the compiler does not flag the
  ;; deliberately wrong arity: the extra keyword has to reach the procedure at
  ;; run time in order to be rejected, which is the whole point of the test.
  (raises? (lambda ()
             (apply open-envelope
                    (list #:sealed (sealed-envelope-example)
                          #:encryption-key some-valid-encryption-key
                          #:signing-key some-valid-signing-key
                          #:mac-key "ignored")))))

(define (same-plaintext-seals-differ?)
  ;; A fresh salt and nonce per payload: two seals of the same plaintext with
  ;; the same keys must not be equal, or an observer could tell which sessions
  ;; carry the same data.
  (let ((a (sealed-envelope-example))
        (b (sealed-envelope-example)))
    (not (string=? a b))))

(define (plaintext-absent-from-envelope?)
  ;; The documented promise is that the sealed value leaks nothing a reader of
  ;; the source could use. The cleartext payload must not appear in the
  ;; envelope, not even in its Base16 form.
  (let* ((secret "the-specific-owner-email-at-joe@example.com")
         (sealed (seal-envelope #:plaintext secret
                                #:encryption-key some-valid-encryption-key
                                #:signing-key some-valid-signing-key)))
    (and (not (string-contains sealed secret))
         (not (string-contains sealed (base16-encode secret)))
         (not (string-contains sealed (base64-encode secret))))))

(define (tampered-token-rejected?)
  (let* ((t (generate-token #:encryption-key some-valid-encryption-key
                            #:signing-key some-valid-signing-key
                            #:get-owner-details get-owner-details))
         (tampered (tamper-hex-at t (quotient (string-length t) 2))))
    (not (decrypt-token #:token tampered
                        #:encryption-key some-valid-encryption-key
                        #:signing-key some-valid-signing-key))))

(define (tampered-object-rejected?)
  (let* ((sealed (encrypt-object #:payload '((a . 1))
                                 #:encryption-key some-valid-encryption-key
                                 #:signing-key some-valid-signing-key))
         (tampered (tamper-hex-at sealed (quotient (string-length sealed) 2))))
    (not (decrypt-object #:object tampered
                         #:encryption-key some-valid-encryption-key
                         #:signing-key some-valid-signing-key))))

(define (keyring-rotation-works?)
  (let* ((keyring '(("2026a" (encryption-key . "fixture-encryption-key-2026a-0000000001")
                             (signing-key . "fixture-signing-key-2026a-0000000001"))
                    ("2025b" (encryption-key . "fixture-encryption-key-2025b-0000000001")
                             (signing-key . "fixture-signing-key-2025b-0000000001"))))
         (sealed (encrypt-object #:payload '((v . new))
                                 #:keyring keyring
                                 #:key-id "2026a"))
         (other-keyring '(("2025b" (encryption-key . "fixture-encryption-key-2025b-0000000001")
                                   (signing-key . "fixture-signing-key-2025b-0000000001")))))
    (and (and (string-contains sealed "BWK5.2026a.") #t)
         (equal? (decrypt-object #:object sealed #:keyring keyring) '((v . new)))
         (not (decrypt-object #:object sealed #:keyring other-keyring))
         (not (decrypt-object #:object sealed #:keyring '())))))

(define sealed-envelope-suite
  (suite "Sealed envelope (versioned, authenticated)"
         (test "seal-envelope and open-envelope"
               (assert-true (sealed-envelope? (sealed-envelope-example))
                            #:name "the result is a versioned envelope")
               (assert-true (and (string-prefix? "BWK5."
                                                 (sealed-envelope-example))
                                 #t)
                            #:name "the envelope starts with the version tag")
               (assert-equal #:expect "BWK5" #:got seal-format-version
                             #:name "the module exposes the current format version")
               (assert-equal #:expect '("BWK5")
                             #:got readable-seal-format-versions
                             #:name "BWK5 is the only version this reader accepts")
               (assert-equal #:expect "top secret payload"
                             #:got (envelope-round-trip-value)
                             #:name "the plaintext round-trips")
               (assert-true (tampered-envelope-rejected?)
                            #:name "a tampered envelope fails the integrity check")
               (assert-true (wrong-signing-key-rejected?)
                            #:name "a wrong signing key fails the cipher check")
               (assert-true (mac-key-option-gone?)
                            #:name "passing a MAC key to open-envelope is refused, not ignored"))

         (test "tokens and objects are envelopes and reject tampering"
               (assert-true (sealed-envelope?
                             (generate-token #:encryption-key
                                             some-valid-encryption-key
                                             #:signing-key
                                             some-valid-signing-key
                                             #:get-owner-details
                                             get-owner-details))
                            #:name "generated tokens are enveloped")
               (assert-true (sealed-envelope?
                             (encrypt-object #:payload '((a . 1))
                                             #:encryption-key
                                             some-valid-encryption-key
                                             #:signing-key
                                             some-valid-signing-key))
                            #:name "sealed objects are enveloped")
               (assert-true (tampered-token-rejected?)
                            #:name "a tampered token is rejected")
               (assert-true (tampered-object-rejected?)
                            #:name "a tampered object is rejected"))
         (test "data that is not a current envelope is refused"
               (assert-false (sealed-envelope? "not-an-envelope")
                             #:name "arbitrary text is not an envelope")
               (assert-false (sealed-envelope? "BWK9.2026a.1.2.deadbeef")
                             #:name "an unknown envelope version is not recognised")
               (assert-true (raises? (lambda ()
                                       (open-envelope
                                        #:sealed (substring (sealed-envelope-example)
                                                            0 25)
                                        #:encryption-key
                                        some-valid-encryption-key
                                        #:signing-key
                                        some-valid-signing-key)))
                            #:name "a truncated envelope is refused when it is opened")
               (assert-true (and (sealed-envelope? "BWK3.2026a.1.2.deadbeef.abc1")
                                 #t)
                            #:name "recognition is a version-tag check, not a structure check")
               (assert-true (raises? (lambda ()
                                       (open-envelope
                                        #:sealed "BWK3.2026a.1.2.deadbeef.abc1"
                                        #:encryption-key
                                        some-valid-encryption-key
                                        #:signing-key
                                        some-valid-signing-key)))
                            #:name "a legacy BWK3 envelope is refused by the current reader")
               (assert-true (raises? (lambda ()
                                       (open-envelope
                                        #:sealed "BWK9.2026a.1.2.deadbeef"
                                        #:encryption-key
                                        some-valid-encryption-key
                                        #:signing-key
                                        some-valid-signing-key)))
                            #:name "an unsupported version raises rather than being guessed at")
               (assert-false (decrypt-token #:encryption-key
                                            some-valid-encryption-key
                                            #:signing-key
                                            some-valid-signing-key
                                            #:token bare-base16-token)
                             #:name "a pre-versioning bare Base16 token is refused")
                              (assert-false (decrypt-object #:object bare-base16-token
                                                            #:encryption-key
                                                            some-valid-encryption-key
                                                            #:signing-key
                                                            some-valid-signing-key)
                                           #:name "a bare Base16 object is refused")
                              ;; The key id is a header field, and the format says it carries
                              ;; no whitespace: a reader validates it rather than reporting a
                              ;; label the writer could never have produced.
                              (assert-false (envelope-metadata #:sealed "BWK3.a b.1.-.deadbeef")
                                            #:name "a key id with whitespace is not metadata")
                              (assert-true (raises? (lambda ()
                                                      (open-envelope
                                                       #:sealed "BWK3.a b.1.-.deadbeef"
                                                       #:encryption-key
                                                       some-valid-encryption-key
                                                       #:signing-key
                                                       some-valid-signing-key)))
                                           #:name "a key id with whitespace is refused when opening"))
         (test "no reader is left for the earlier formats"
               ;; Versions 1 and 2 authenticated with an HMAC. Keeping a reader
               ;; around would keep that code reachable; there is none, and these
               ;; frozen artifacts are refused with no plaintext and no metadata.
               (assert-false (sealed-envelope? bwk1-envelope)
                             #:name "a BWK1 envelope is not recognised")
               (assert-false (sealed-envelope? bwk2-envelope)
                             #:name "a BWK2 envelope is not recognised")
               (assert-false (sealed-envelope? bwk2-no-expiry-envelope)
                             #:name "a BWK2 envelope with no expiry is not recognised")
               (assert-false (envelope-metadata #:sealed bwk1-envelope)
                             #:name "no metadata is read out of a BWK1 envelope")
               (assert-false (envelope-metadata #:sealed bwk2-envelope)
                             #:name "no metadata is read out of a BWK2 envelope")
               (assert-false (envelope-expired? #:sealed bwk2-envelope)
                             #:name "an unreadable envelope is never reported as live")
               (assert-false (decrypt-token #:token bwk2-envelope
                                            #:encryption-key
                                            some-valid-encryption-key
                                            #:signing-key
                                            some-valid-signing-key)
                             #:name "a BWK2 token is refused even with the keys that sealed it")
               (assert-false (decrypt-object #:object bwk1-envelope
                                             #:encryption-key
                                             some-valid-encryption-key
                                             #:signing-key
                                             some-valid-signing-key)
                             #:name "a BWK1 object is refused likewise"))
         (test "key rotation with a keyring"
               (assert-true (keyring-rotation-works?)
                            #:name "a keyring seals and opens by key id"))
         (test "the requested key id is embedded in generated tokens"
               (assert-true (and (string-contains
                                  (generate-token #:encryption-key
                                                  some-valid-encryption-key
                                                  #:signing-key
                                                  some-valid-signing-key
                                                  #:key-id "rotate-1"
                                                  #:get-owner-details
                                                  get-owner-details)
                                  "BWK5.rotate-1.")
                                 #t)
                            #:name "the token carries the key id"))
         ;; ====== The source code is public ======
         ;;
         ;; bewaking is free software: an attacker has the algorithms, the
         ;; layout, the constants and this test suite. What they do not have is
         ;; the two keys. These tests pin the properties that make that
         ;; distinction hold: the sealed value reveals nothing, every edit to a
         ;; genuine value is refused, and the same plaintext never seals twice.
         (test "knowing the format is not knowing the plaintext"
               (assert-true (plaintext-absent-from-envelope?)
                            #:name "the plaintext, its Base16 and its Base64 do not appear in the envelope")
               (assert-true (string-prefix? "BWK5." (sealed-envelope-example))
                            #:name "the format is not hidden, only the content is")
               (assert-equal #:expect
                             '(version key-id created-at expires-at)
                             #:got (map car (envelope-metadata
                                            #:sealed (sealed-envelope-example)))
                             #:name "the public metadata is exactly what is authenticated"))
         (test "editing a genuine envelope never yields a plaintext"
               (assert-true (mutated-envelope-rejected? (sealed-envelope-example))
                            #:name "every single-digit mutation of a real envelope is refused")
               (assert-true (mutated-envelope-rejected?
                             (encrypt-object #:payload '((role . admin))
                                             #:encryption-key
                                             some-valid-encryption-key
                                             #:signing-key
                                             some-valid-signing-key))
                            #:name "and every mutation of a real sealed object too"))
         (test "the same plaintext never seals to the same value"
               (assert-true (same-plaintext-seals-differ?)
                            #:name "a fresh salt and nonce make each envelope unique")
               (assert-false (equal? (encrypt-object #:payload '((a . 1))
                                                     #:encryption-key
                                                     some-valid-encryption-key
                                                     #:signing-key
                                                     some-valid-signing-key)
                                     (encrypt-object #:payload '((a . 1))
                                                     #:encryption-key
                                                     some-valid-encryption-key
                                                     #:signing-key
                                                     some-valid-signing-key))
                             #:name "equal objects seal to different strings"))
         (test "a refusal never says which key id the keyring configures"
               ;; One message covers every cause, so nothing about the keyring can
               ;; be read off how a token is refused. The first assertion keeps
               ;; the rest honest: without it, every comparison below would also
               ;; hold if the opens had silently *succeeded* and returned the
               ;; sentinel instead of a refusal.
               (assert-true (and (string-contains (unknown-key-id-refusal)
                                                  "could not be opened")
                                 #t)
                            #:name "the refusal is a refusal, not an accidental success")
               (assert-equal #:expect (unknown-key-id-refusal)
                             #:got (tampered-body-refusal)
                             #:name "an unknown key id and a tampered body fail identically")
               (assert-equal #:expect (unknown-key-id-refusal)
                             #:got (missing-entry-refusal)
                             #:name "a keyring with no matching entry fails identically")
               (assert-equal #:expect (unknown-key-id-refusal)
                             #:got (retired-key-refusal)
                             #:name "a retired key fails identically")
               (assert-equal #:expect (unknown-key-id-refusal)
                             #:got (inactive-key-refusal)
                             #:name "a key that is not active yet fails identically")
               (assert-false (string-contains (unknown-key-id-refusal)
                                              (key-id-nobody-configured))
                             #:name "the refusal does not name the key id it could not resolve")
               (assert-false (string-contains (unknown-key-id-refusal) "2026a")
                             #:name "and it does not name a configured key id either")
               (assert-false (string-contains (unknown-key-id-refusal) "fixture-encryption-key-2026a-a-0000000001")
                             #:name "nor does it carry any key material")
               ;; Expiry stays the one exception: it is only reached once the tag
               ;; has proved the envelope genuine.
               (assert-false (string=? (unknown-key-id-refusal) (expired-refusal))
                             #:name "an expired genuine envelope is still told apart, since it authenticated first"))))

;; ====== Envelope metadata (rotation policy and audit) ======

(define (metadata-field sealed field)
  (assoc-ref (envelope-metadata #:sealed sealed) field))

(define (sealed-with-metadata)
  (seal-envelope #:plaintext "ttl payload"
                 #:encryption-key some-valid-encryption-key
                 #:signing-key some-valid-signing-key
                 #:key-id "2026a" #:created-at 1000 #:ttl-seconds 3600))

(define (token-sealed-with-expiry)
  (generate-token #:encryption-key some-valid-encryption-key
                  #:signing-key some-valid-signing-key
                  #:get-owner-details get-owner-details
                  #:expires-at 1000))

(define (expired-token-rejected?)
  (not (decrypt-token #:token (token-sealed-with-expiry)
                      #:encryption-key some-valid-encryption-key
                      #:signing-key some-valid-signing-key)))

(define (expired-object-rejected?)
  (let ((sealed (encrypt-object #:payload '((a . 1))
                                #:encryption-key some-valid-encryption-key
                                #:signing-key some-valid-signing-key
                                #:expires-at 1000)))
    (not (decrypt-object #:object sealed
                         #:encryption-key some-valid-encryption-key
                         #:signing-key some-valid-signing-key))))

(define (tampered-created-at-rejected?)
  (raises?
   (lambda ()
     (open-envelope #:sealed (string-replace-substring (sealed-with-metadata)
                                                       "1000" "9000")
                    #:encryption-key some-valid-encryption-key
                    #:signing-key some-valid-signing-key))))

;; A keyring entry is (KEY-ID (encryption-key . K) (signing-key . K)
;;               (not-before . T) (not-after . T)); the two windows are optional.
;; The keys are distinctive strings rather than UUIDs so that a test failure
;; cannot be blamed on a key being the one from the fixtures above.
(define (rotation-keyring extra)
  `(("2026a" (encryption-key . "fixture-encryption-key-2026a-0000000001")
             (signing-key . "fixture-signing-key-2026a-0000000001")
             ,@extra)))

(define (key-with-window-works?)
  ;; Inside the window: sealing and opening both use the key. Sealing always
  ;; uses the current time, so the window is chosen to contain it.
  (let* ((keyring (rotation-keyring '((not-before . 1)
                                      (not-after . 9999999999))))
         (sealed (encrypt-object #:payload '((v . 1)) #:keyring keyring
                                 #:key-id "2026a")))
    (and (equal? '((v . 1)) (unsafe-decrypt-object #:object sealed
                                                   #:keyring keyring))
         (equal? '((v . 1)) (unsafe-decrypt-object #:object sealed
                                                   #:keyring keyring
                                                   #:now 9999999998)))))

(define (retired-key-rejected?)
  ;; Sealed with an active key, then opened after the key's not-after: the
  ;; payload is intact, so only the rotation policy can be refusing it.
  (let* ((active (rotation-keyring '()))
         (retired (rotation-keyring '((not-after . 1000))))
         (sealed (encrypt-object #:payload '((v . 1)) #:keyring active
                                 #:key-id "2026a")))
    (and (equal? '((v . 1)) (unsafe-decrypt-object #:object sealed
                                                   #:keyring active))
         (raises? (lambda ()
                    (unsafe-decrypt-object #:object sealed #:keyring retired
                                           #:now 2000))))))

(define (future-key-rejected?)
  ;; A key whose not-before is in the future must not be used to seal, even
  ;; though the data would otherwise be perfectly sealable.
  (raises?
   (lambda ()
     (unsafe-encrypt-object #:payload '((v . 1)) #:key-id "2026a"
                            #:keyring (rotation-keyring
                                       '((not-before . 9999999999)))))))

(define envelope-metadata-suite
  (suite "Envelope metadata (key id, created-at, expiry)"
         (test "metadata is reported without any key"
               (assert-true (integer? (metadata-field (sealed-envelope-example)
                                                      'created-at))
                            #:name "created-at is a Unix timestamp")
               (assert-equal #:expect default-key-id
                             #:got (metadata-field (sealed-envelope-example)
                                                   'key-id)
                             #:name "the key id is reported")
               (assert-false (metadata-field (sealed-envelope-example)
                                             'expires-at)
                             #:name "there is no expiry unless one was requested")
               (assert-equal #:expect "BWK5"
                             #:got (metadata-field (sealed-envelope-example)
                                                   'version)
                             #:name "the format version is reported")
               (assert-false (envelope-metadata #:sealed "not-an-envelope")
                             #:name "metadata is only read from envelopes")
               (assert-false (envelope-metadata #:sealed bwk1-envelope)
                             #:name "an envelope of a dropped format reports no metadata")
               (assert-false (metadata-field "BWK3.2026a.1000.-" 'version)
                             #:name "a malformed BWK3 envelope reports no metadata"))
         (test "ttl-seconds records an absolute expiry"
               (assert-equal #:expect 1000
                             #:got (metadata-field (sealed-with-metadata)
                                                   'created-at)
                             #:name "created-at is the requested timestamp")
               (assert-equal #:expect 4600
                             #:got (metadata-field (sealed-with-metadata)
                                                   'expires-at)
                             #:name "expires-at is created-at plus the ttl")
               (assert-false (envelope-expired? #:sealed (sealed-with-metadata)
                                                #:now 2000)
                             #:name "the envelope is live before its expiry")
               (assert-true (envelope-expired? #:sealed (sealed-with-metadata)
                                               #:now 5000)
                            #:name "the envelope is expired after its expiry"))
         (test "expiry is enforced when opening"
               (assert-true (raises? (lambda ()
                                       (open-envelope
                                        #:sealed (sealed-with-metadata)
                                        #:encryption-key some-valid-encryption-key
                                        #:signing-key some-valid-signing-key
                                        #:now 5000)))
                            #:name "an expired envelope is refused")
               (assert-equal #:expect "ttl payload"
                             #:got (open-envelope
                                    #:sealed (sealed-with-metadata)
                                    #:encryption-key some-valid-encryption-key
                                    #:signing-key some-valid-signing-key
                                    #:now 5000 #:enforce-expiry? #f)
                             #:name "enforce-expiry? #f still opens it")
               (assert-true (raises? (lambda ()
                                       (open-envelope
                                        #:sealed (sealed-with-metadata)
                                        #:encryption-key some-valid-encryption-key
                                        #:signing-key some-valid-signing-key
                                        #:now 2000 #:max-age-seconds 100)))
                            #:name "max-age-seconds enforces a rotation policy"))
         (test "the metadata is authenticated"
               ;; Version 3 has no MAC field: the header is bound to the body as
               ;; the cipher's associated data, so editing any part of it must
               ;; break the tag rather than change what the envelope means.
               (assert-true (tampered-created-at-rejected?)
                            #:name "editing created-at in an envelope breaks its tag")
               (assert-true (tampered-header-rejected? (sealed-with-metadata) 1
                                                       "another-key-id")
                            #:name "editing the key id breaks the tag")
               (assert-true (tampered-header-rejected? (sealed-with-metadata) 3
                                                       "9999999999")
                            #:name "extending the expiry in the envelope breaks the tag")
               (assert-true (tampered-header-rejected? (sealed-with-metadata) 3
                                                       "-")
                            #:name "removing the expiry marker breaks the tag")
               (assert-true (tampered-header-rejected? (sealed-envelope-example) 0
                                                       "BWK2")
                            #:name "relabelling the version is refused")
               (assert-true (tampered-header-rejected? (sealed-envelope-example) 2
                                                       "0")
                            #:name "backdating created-at breaks the tag")
               (assert-true (tampered-header-rejected? (sealed-envelope-example) 4
                                                       "00")
                            #:name "editing the body breaks the tag"))
         (test "expired tokens and objects are refused"
               (assert-true (expired-token-rejected?)
                            #:name "a token sealed with a past expiry is refused")
               (assert-true (expired-object-rejected?)
                            #:name "an object sealed with a past expiry is refused")
               (assert-false (envelope-expired? #:sealed "not-an-envelope")
                             #:name "expiry auditing ignores non-envelopes"))
         (test "keyring validity windows enforce rotation"
               (assert-true (key-with-window-works?)
                            #:name "a key inside its window seals and opens")
               (assert-true (retired-key-rejected?)
                            #:name "a key past not-after cannot open data")
               (assert-true (future-key-rejected?)
                            #:name "a key before not-before cannot seal data")
               (assert-true (list? (envelope-metadata #:sealed
                                                      (sealed-envelope-example)))
                            #:name "no keyring is needed to read metadata"))
         (test "a malformed envelope is rejected"
               (assert-true (raises? (lambda ()
                                       (open-envelope
                                        #:sealed "BWK5.2026a.1000.-"
                                        #:encryption-key
                                        some-valid-encryption-key
                                        #:signing-key
                                        some-valid-signing-key)))
                            #:name "a missing body is refused")
               (assert-true (raises? (lambda ()
                                       (open-envelope
                                        #:sealed "BWK5.2026a.not-a-number.-.body"
                                        #:encryption-key
                                        some-valid-encryption-key
                                        #:signing-key
                                        some-valid-signing-key)))
                            #:name "a non-numeric created-at is refused")
               (assert-true (raises? (lambda ()
                                       (open-envelope
                                        #:sealed "BWK5.2026a.1000.-.not-base64"
                                        #:encryption-key
                                        some-valid-encryption-key
                                        #:signing-key
                                        some-valid-signing-key)))
                            #:name "a body that is not a known suite is refused")
               (assert-true (raises? (lambda ()
                                       (open-envelope
                                        #:sealed "BWK5.2026a.1000.-.abc"
                                        #:encryption-key
                                        some-valid-encryption-key
                                        #:signing-key
                                        some-valid-signing-key)))
                            #:name "a truncated body is refused")
               (assert-true (raises? (lambda ()
                                       (seal-envelope
                                        #:plaintext 'not-a-string
                                        #:encryption-key
                                        some-valid-encryption-key
                                        #:signing-key
                                        some-valid-signing-key)))
                            #:name "sealing a non-string plaintext is refused")
               (assert-true (raises? (lambda ()
                                       (seal-envelope #:plaintext "x"
                                                      #:encryption-key
                                                      some-valid-encryption-key)))
                            #:name "sealing without a signing key is refused")
               (assert-true (raises? (lambda ()
                                       (seal-envelope #:plaintext "x"
                                                      #:encryption-key "x"
                                                      #:signing-key
                                                      some-valid-signing-key
                                                      #:key-id "")))
                            #:name "an empty key id is refused"))
         (test "invalid sealing options are rejected"
               (assert-true (raises? (lambda ()
                                       (seal-envelope
                                        #:plaintext "x"
                                        #:encryption-key some-valid-encryption-key
                                        #:signing-key some-valid-signing-key
                                        #:expires-at 20 #:ttl-seconds 10)))
                            #:name "expires-at and ttl-seconds are mutually exclusive")
               (assert-true (raises? (lambda ()
                                       (seal-envelope
                                        #:plaintext "x"
                                        #:encryption-key some-valid-encryption-key
                                        #:signing-key some-valid-signing-key
                                        #:ttl-seconds "an hour")))
                            #:name "a non-integer ttl-seconds is rejected")
               (assert-true (raises? (lambda ()
                                       (seal-envelope
                                        #:plaintext "x"
                                        #:encryption-key some-valid-encryption-key
                                        #:signing-key some-valid-signing-key
                                        #:key-id "has.a.dot")))
                            #:name "a key id containing a dot is rejected")
               (assert-true (raises? (lambda ()
                                       (seal-envelope
                                        #:plaintext "x"
                                        #:encryption-key some-valid-encryption-key
                                        #:signing-key some-valid-signing-key
                                        #:key-id (string-append
                                                  "a" (string (integer->char 0))
                                                  "b"))))
                            #:name "a control character in a key id is rejected"))))

(define (fixed-bytes length)
  "A random source for a reproducible seal: every byte is zero. Safe in a test
   and nowhere else, because a constant source repeats the GCM nonce."
  (make-bytevector length 0))

(define (deterministic-envelope)
  (seal-envelope #:plaintext "hello"
                 #:encryption-key some-valid-encryption-key
                 #:signing-key some-valid-signing-key
                 #:created-at 1800000000
                 #:random-source fixed-bytes))

(define (deterministic-token)
  (generate-token #:encryption-key some-valid-encryption-key
                  #:signing-key some-valid-signing-key
                  #:get-owner-details
                  (lambda ()
                    '((id . "owner-1")
                      (email . "joe@example.com")
                      (name . "Joe")
                      (permissions read)))
                  #:now 1800000000
                  #:token-id "123e4567-e89b-12d3-a456-426655440000"
                  #:random-source fixed-bytes))

(define (deterministic-payload)
  (unsafe-decrypt-token #:token (deterministic-token)
                        #:encryption-key some-valid-encryption-key
                        #:signing-key some-valid-signing-key
                        #:now 1800000000))

(define (decrypt-failure-streams)
  "The (standard output . standard error) a failing safe wrapper produces.

   A library that prints its diagnosis on standard output makes it impossible
   to pipe the result of a successful call while a failure is printed beside it,
   so the pair is pinned here rather than left to inspection."
  (let ((output (make-vector 1 "")))
    (let ((errors (with-error-to-string
                   (lambda ()
                     (vector-set! output 0
                                  (with-output-to-string
                                    (lambda ()
                                      (decrypt-token
                                       #:token "not a bewaking envelope"
                                       #:encryption-key
                                       some-valid-encryption-key
                                       #:signing-key
                                       some-valid-signing-key))))))))
      (cons (vector-ref output 0) errors))))

(define determinism-suite
  (suite "Deterministic sealing and diagnostics"
         (test "a fixed clock and random source make sealing reproducible"
               (assert-equal #:expect (deterministic-envelope)
                             #:got (deterministic-envelope)
                             #:name "two envelopes sealed the same way are identical")
               (assert-equal #:expect (deterministic-token)
                             #:got (deterministic-token)
                             #:name "two tokens generated the same way are identical")
               (assert-equal #:expect 1800000000
                             #:got (assoc-ref (envelope-metadata
                                               #:sealed (deterministic-envelope))
                                              'created-at)
                             #:name "the envelope header records the supplied clock")
               (assert-equal #:expect "123e4567-e89b-12d3-a456-426655440000"
                             #:got (assoc-ref (deterministic-payload) 'token-id)
                             #:name "the supplied token id is the one read back")
               (assert-equal #:expect 1800000000
                             #:got (assoc-ref (deterministic-payload)
                                              'token-created-at)
                             #:name "the supplied clock is the payload's creation time"))
         (test "an explicit clock drives the age policy"
               (assert-true (raises? (lambda ()
                                       (open-envelope
                                        #:sealed (deterministic-envelope)
                                        #:encryption-key
                                        some-valid-encryption-key
                                        #:signing-key some-valid-signing-key
                                        #:now (+ 1800000000 10)
                                        #:max-age-seconds 5)))
                            #:name "max-age-seconds is measured against the given clock"))
         (test "a failure is reported on standard error"
               (assert-equal #:expect ""
                             #:got (car (decrypt-failure-streams))
                             #:name "a failing decrypt-token prints nothing on standard output")
               (assert-true (if (string-contains (cdr (decrypt-failure-streams))
                                             "error decrypting token") #t #f)
                            #:name "its diagnosis is written to standard error"))))


(define (fixed-salt length)
  "A deterministic salt for the reproducible payload checks."
  (make-bytevector length 1))

(define payload-primitives-suite
  (suite "Payload primitives"
         (test "encrypt-payload and decrypt-payload"
               (let ((sealed (encrypt-payload "mysecretdata"
                                              some-valid-encryption-key
                                              #:salt (fixed-salt 8))))
                 (assert-equal #:expect "mysecretdata"
                               #:got (decrypt-payload sealed
                                                      some-valid-encryption-key)
                               #:name "a payload round-trips under the same key")
                 (assert-equal #:expect sealed
                               #:got (encrypt-payload "mysecretdata"
                                                      some-valid-encryption-key
                                                      #:salt (fixed-salt 8))
                               #:name "a supplied salt makes the output reproducible")
                 (assert-true (raises? (lambda ()
                                         (decrypt-payload
                                          sealed some-valid-signing-key)))
                              #:name "a different key does not open the payload")))
         (test "token-payload-valid?"
               (let* ((token (generate-token
                              #:encryption-key some-valid-encryption-key
                              #:signing-key some-valid-signing-key
                              #:get-owner-details get-owner-details))
                      (payload (decrypt-token #:token token
                                              #:encryption-key
                                              some-valid-encryption-key
                                              #:signing-key
                                              some-valid-signing-key)))
                 (assert-true (token-payload-valid? payload)
                              #:name "a decrypted token payload is valid")
                 (assert-false (token-payload-valid?
                                (acons 'token-type #f payload))
                               #:name "a missing token type is invalid")
                 (assert-false (token-payload-valid? '())
                               #:name "an empty payload is invalid")))
         (test "unsafe-generate-token"
               (assert-error (lambda ()
                               (unsafe-generate-token
                                #:encryption-key some-valid-encryption-key
                                #:signing-key some-valid-signing-key
                                #:get-owner-details (lambda () '())))
                             #:name "incomplete owner details raise instead of returning #f")
               (assert-true (string? (unsafe-generate-token
                                      #:encryption-key
                                      some-valid-encryption-key
                                      #:signing-key some-valid-signing-key
                                      #:get-owner-details get-owner-details))
                            #:name "valid details produce a token string"))))

;; ====== Sealed files ======
;;
;; The on-disk form names itself in a header line and keeps the envelope on one
;; line after it.
;;
;;   bewaking-sealed 1
;;   BWK3.<key-id>.<created-at>.<expires-at>.<body>
;;
;; The reader accepts the final newline an editor adds or drops, and refuses
;; anything that is not exactly a header and one body: a bare envelope is not a
;; sealed file, and nothing is auto-detected.

(define (sealed-file-example)
  (encrypt-object #:payload '((user . "joe") (password . "hunter2"))
                  #:encryption-key some-valid-encryption-key
                  #:signing-key some-valid-signing-key))

(define (sealed-file-text-shape?)
  (let ((sealed (sealed-file-example)))
    (equal? (sealed-file-text #:sealed sealed)
            (string-append "bewaking-sealed 1\n" sealed "\n"))))

(define (sealed-file-round-trip?)
  (let* ((sealed (sealed-file-example))
         (text (sealed-file-text #:sealed sealed)))
    (string=? (sealed-file-envelope #:text text) sealed)))

(define (sealed-file-ignores-final-whitespace?)
  (let* ((sealed (sealed-file-example))
         (text (sealed-file-text #:sealed sealed))
         (without-final-newline (substring text 0 (- (string-length text) 1)))
         (with-extra-newlines (string-append text "\n\n"))
         (with-carriage-returns (string-replace-substring text "\n" "\r\n")))
    (and (string=? (sealed-file-envelope #:text without-final-newline) sealed)
         (string=? (sealed-file-envelope #:text with-extra-newlines) sealed)
         (string=? (sealed-file-envelope #:text with-carriage-returns)
                   sealed))))

(define (sealed-file-refused? text)
  (raises? (lambda () (sealed-file-envelope #:text text))))

(define (sealed-file-refusals-work?)
  (let* ((sealed (sealed-file-example))
         (text (sealed-file-text #:sealed sealed)))
    (and (sealed-file-refused? sealed)
         (sealed-file-refused? "")
         (sealed-file-refused? "bewaking-sealed 1\n")
         (sealed-file-refused? (string-append "bewaking-sealed 2\n" sealed "\n"))
         (sealed-file-refused? (string-append text "another line\n")))))

(define (sealed-file-refuses-non-envelope?)
  (raises? (lambda () (sealed-file-text #:sealed "not-an-envelope"))))

(define sealed-file-suite
  (suite "Sealed files"
         (test "the writer and the reader agree on one text form"
               (assert-equal #:expect "1" #:got sealed-file-format-version
                             #:name "the file format carries its own version")
               (assert-true (sealed-file-text-shape?)
                            #:name "a header line, the envelope on one line, one final newline")
               (assert-true (sealed-file-round-trip?)
                            #:name "the reader returns the envelope the writer wrote")
               (assert-true (sealed-file-ignores-final-whitespace?)
                            #:name "a missing, extra or carriage-returned final newline is the same file"))
         (test "anything that is not exactly a sealed file is refused"
               (assert-true (sealed-file-refusals-work?)
                            #:name "a bare envelope, an unknown version, no body, trailing junk and empty text are refused")
               (assert-true (sealed-file-refuses-non-envelope?)
                            #:name "writing a value that is not an envelope is refused"))))

;; ====== Opening resource bounds ======
;;
;; Deriving the body key happens before the tag can be checked, so the
;; recorded Argon2id cost is the sender's choice until the reader bounds it. A
;; token or an object that arrives from outside must not be able to make the
;; receiver spend minutes or gigabytes on a value it is about to refuse.

(define (argon2id-object memory-kib iterations)
  (encrypt-object #:payload '((a . 1))
                  #:encryption-key some-valid-encryption-key
                  #:signing-key some-valid-signing-key
                  #:kdf (list (cons 'kdf 'argon2id)
                              (cons 'memory-kib memory-kib)
                              (cons 'iterations iterations)
                              (cons 'parallelism 1))))

(define (object-opened-with-ceiling memory-kib iterations ceiling)
  (decrypt-object #:object (argon2id-object memory-kib iterations)
                  #:encryption-key some-valid-encryption-key
                  #:signing-key some-valid-signing-key
                  #:max-kdf-memory-kib ceiling))

(define (object-opened-with-iteration-ceiling ceiling)
  (decrypt-object #:object (argon2id-object 64 1)
                  #:encryption-key some-valid-encryption-key
                  #:signing-key some-valid-signing-key
                  #:max-kdf-iterations ceiling))

(define (token-opened-with-iteration-ceiling ceiling)
  (let ((token (generate-token #:encryption-key some-valid-encryption-key
                               #:signing-key some-valid-signing-key
                               #:get-owner-details get-owner-details
                               #:kdf 'argon2id
                               #:token-id "123e4567-e89b-12d3-a456-426655440000"
                               #:now 1800000000)))
    (decrypt-token #:token token
                   #:encryption-key some-valid-encryption-key
                   #:signing-key some-valid-signing-key
                   #:max-kdf-iterations ceiling)))

(define opening-bounds-suite
  (suite "Opening resource bounds"
         (test "the recorded cost is spent only up to the reader's ceiling"
               (assert-equal #:expect '((a . 1))
                             #:got (object-opened-with-ceiling 64 1 64)
                             #:name "a cost at the ceiling opens")
               (assert-false (object-opened-with-ceiling 64 1 32)
                             #:name "a memory cost above the ceiling is refused")
               (assert-false (object-opened-with-iteration-ceiling 0)
                             #:name "a pass count above the ceiling is refused")
               (assert-false (token-opened-with-iteration-ceiling 1)
                             #:name "a token sealed with three passes is refused at a ceiling of one")
               (assert-true (and (token-opened-with-iteration-ceiling 3) #t)
                            #:name "the same token opens once the ceiling allows its cost"))))

;; ====== Recipient-key mode ======
;;
;; The same token and object API, sealed to a BWK5-HYB recipient key instead of
;; to two shared symmetric keys. These tests hold the two promises that mode
;; makes: a token or object made with a recipient key opens only with that key
;; pair, and the two key modes do not mix.

(define-values (recipient-public recipient-secret) (bwk5-hybrid-keypair))
(define-values (other-public other-secret) (bwk5-hybrid-keypair))

(define (recipient-entry key-id public secret extra)
  "A recipient-shaped keyring entry, the shape a BWK5-HYB envelope requires."
  (cons key-id (append (list (cons 'public-key public)
                             (cons 'secret-key secret))
                       extra)))

(define (recipient-key-id-of sealed)
  (assoc-ref (envelope-metadata #:sealed sealed) 'key-id))

(define (recipient-keyring-sealed-object)
  (encrypt-object #:payload '((a . 1)) #:recipient-public-key recipient-public))

(define (recipient-keyring-opens?)
  (let* ((sealed (recipient-keyring-sealed-object))
         (keyring (list (recipient-entry (recipient-key-id-of sealed)
                                         recipient-public recipient-secret
                                         '()))))
    (equal? (decrypt-object #:object sealed #:keyring keyring) '((a . 1)))))

(define (recipient-keyring-refusal-of keyring now)
  (refusal-text
   (lambda ()
     (open-envelope #:sealed (recipient-keyring-sealed-object)
                    #:keyring keyring #:now now))))

(define recipient-token-suite
  (suite "Recipient-key tokens and objects"
         (test "a token sealed to a recipient key opens with the pair"
               (let* ((token (generate-token #:recipient-public-key
                                             recipient-public
                                             #:get-owner-details
                                             get-owner-details))
                      (payload (decrypt-token #:token token
                                              #:recipient-public-key
                                              recipient-public
                                              #:recipient-secret-key
                                              recipient-secret)))
                 (assert-true (string? token)
                              #:name "a token comes back")
                 (assert-true (string-prefix? "BWK5." token)
                              #:name "and it is a BWK5 envelope")
                 (assert-equal #:expect "someone@jointhefreeworld.org"
                               #:got (assoc-ref payload 'owner-email)
                               #:name "the payload survives the hybrid envelope")
                 (assert-equal #:expect "444959d3-7a8e-455e-b608-31e35145a2fa"
                               #:got (assoc-ref payload 'owner-id)
                               #:name "the owner is the one that was sealed in")))

         (test "the envelope metadata is readable without a key"
               (let* ((token (generate-token #:recipient-public-key
                                             recipient-public
                                             #:get-owner-details
                                             get-owner-details))
                      (metadata (envelope-metadata #:sealed token)))
                 (assert-equal #:expect "BWK5"
                               #:got (assoc-ref metadata 'version)
                               #:name "the version is reported")
                 (assert-true (string-prefix? "pq-"
                                              (assoc-ref metadata 'key-id))
                              #:name "and the key id is the readable BWK5 one")
                 (assert-false (envelope-expired? #:sealed token)
                               #:name "a token with no expiry is not expired")))

         (test "an object sealed to a recipient key opens with the pair"
               (let* ((datum '((db-password . "hunter2") (port . 5432)))
                      (sealed (encrypt-object #:payload datum
                                              #:recipient-public-key
                                              recipient-public))
                      (opened (decrypt-object #:object sealed
                                              #:recipient-public-key
                                              recipient-public
                                              #:recipient-secret-key
                                              recipient-secret)))
                 (assert-true (string-prefix? "BWK5." sealed)
                              #:name "the object is a BWK5 envelope")
                 (assert-equal #:expect datum
                               #:got opened
                               #:name "the datum comes back unchanged")))

         (test "the wrong key pair opens nothing"
               (let* ((sealed (encrypt-object #:payload '((a . 1))
                                              #:recipient-public-key
                                              recipient-public)))
                 (assert-false (decrypt-object #:object sealed
                                               #:recipient-public-key
                                               other-public
                                               #:recipient-secret-key
                                               other-secret)
                               #:name "another recipient's key is refused")
                 (assert-false (decrypt-token #:token sealed
                                              #:recipient-public-key
                                              other-public
                                              #:recipient-secret-key
                                              other-secret)
                               #:name "and so is the token surface")))

         (test "the two key modes do not mix"
               (assert-false (generate-token #:recipient-public-key
                                             recipient-public
                                             #:encryption-key "key-one"
                                             #:signing-key "key-two"
                                             #:get-owner-details
                                             get-owner-details)
                             #:name "a recipient key with symmetric keys is refused")
               (assert-false (encrypt-object #:payload '((a . 1))
                                             #:recipient-public-key
                                             recipient-public
                                             #:kdf 'argon2id)
                             #:name "a recipient key with a KDF is refused")
               (assert-false (decrypt-token #:token
                                            (generate-token
                                             #:recipient-public-key
                                             recipient-public
                                             #:get-owner-details
                                             get-owner-details)
                                             #:recipient-public-key
                                             recipient-public)
                             #:name "opening with only the public half is refused")
               (assert-false (decrypt-object #:object
                                             (encrypt-object
                                              #:payload '((a . 1))
                                              #:recipient-public-key
                                              recipient-public)
                                             #:encryption-key "key-one"
                                             #:signing-key "key-two"
                                             #:recipient-public-key
                                             recipient-public
                                             #:recipient-secret-key
                                             recipient-secret)
                             #:name "opening with both modes is refused"))

         (test "a recipient key-ring entry opens with the pair it carries"
               (assert-true (recipient-keyring-opens?)
                            #:name "a recipient-shaped entry is the one the suite requires"))

         (test "a key-ring entry of the wrong shape is refused uniformly"
               (let* ((sealed (recipient-keyring-sealed-object))
                      (id (recipient-key-id-of sealed))
                      (wrong-shape (list (list id
                                               (cons 'encryption-key "e")
                                               (cons 'signing-key "s"))))
                      (missing '())
                      (retired (list (recipient-entry id recipient-public
                                                      recipient-secret
                                                      '((not-after . 1000)))))
                      (future (list (recipient-entry
                                     id recipient-public recipient-secret
                                     '((not-before . 9999999999))))))
                 (assert-equal #:expect (recipient-keyring-refusal-of wrong-shape 1000)
                               #:got (recipient-keyring-refusal-of missing 1000)
                               #:name "a wrong-shape entry and a missing entry answer the same")
                 (assert-equal #:expect (recipient-keyring-refusal-of wrong-shape 1000)
                               #:got (recipient-keyring-refusal-of retired 2000)
                               #:name "a retired entry answers the same")
                 (assert-equal #:expect (recipient-keyring-refusal-of wrong-shape 1000)
                               #:got (recipient-keyring-refusal-of future 1)
                               #:name "a not-yet-active entry answers the same")
                 (assert-false (string-contains
                                (recipient-keyring-refusal-of wrong-shape 1000)
                                id)
                               #:name "the refusal does not name the key id")))

         (test "the suite decides which key-ring shape is required"
               (let* ((hybrid (recipient-keyring-sealed-object))
                      (id (recipient-key-id-of hybrid))
                      (symmetric-entry (list (list id
                                                   (cons 'encryption-key "e")
                                                   (cons 'signing-key "s"))))
                      (symmetric (encrypt-object
                                  #:payload '((b . 2))
                                  #:encryption-key some-valid-encryption-key
                                  #:signing-key some-valid-signing-key
                                  #:key-id "2026a"))
                      (recipient-shaped (list
                                         (recipient-entry "2026a"
                                                          recipient-public
                                                          recipient-secret
                                                          '()))))
                 (assert-true (raises? (lambda ()
                                         (open-envelope #:sealed hybrid
                                                        #:keyring symmetric-entry
                                                        #:now 1000)))
                              #:name "a symmetric entry does not open a hybrid envelope")
                 (assert-true (raises? (lambda ()
                                         (open-envelope #:sealed symmetric
                                                        #:keyring recipient-shaped
                                                        #:now 1000)))
                              #:name "a recipient entry does not open a symmetric envelope")))))

;; ====== Migration ======
;;
;; A BWK3 envelope cannot be produced by the library any more, so the fixture is
;; built here from the exported primitives: the old layout was Base16 over a
;; GCM payload with the header as associated data.

(define* (seal-bwk3-fixture plaintext #:key (key-id "2026a")
                            (created-at 1800000000) expires-at)
  (let* ((header (format #f "BWK3.~a.~a.~a" key-id created-at
                         (or expires-at "-")))
         (inner (string-garble (encrypt-payload plaintext
                                                some-valid-encryption-key)))
         (body (gcm-encrypt (string->utf8 inner) some-valid-signing-key
                            #:associated-data (string->utf8 header))))
    (format #f "~a.~a" header body)))

(define* (resealed-fixture #:key expires-at recipient-public-key)
  (let ((legacy (seal-bwk3-fixture "legacy secret"
                                   #:expires-at expires-at)))
    (reseal-envelope #:sealed legacy
                     #:encryption-key some-valid-encryption-key
                     #:signing-key some-valid-signing-key
                     #:recipient-public-key recipient-public-key)))

(define migration-suite
  (suite "BWK3 migration"
         (test "reseal-envelope turns a BWK3 envelope into BWK5"
               (let* ((legacy (seal-bwk3-fixture "legacy secret"))
                      (resealed (reseal-envelope
                                 #:sealed legacy
                                 #:encryption-key some-valid-encryption-key
                                 #:signing-key some-valid-signing-key)))
                 (assert-true (string-prefix? "BWK5." resealed)
                              #:name "the result is a BWK5 envelope")
                 (assert-equal #:expect "legacy secret"
                               #:got (open-envelope
                                      #:sealed resealed
                                      #:encryption-key
                                      some-valid-encryption-key
                                      #:signing-key some-valid-signing-key)
                               #:name "the plaintext survives the migration")
                 (assert-true (raises? (lambda ()
                                         (open-legacy-envelope
                                          #:sealed resealed
                                          #:encryption-key
                                          some-valid-encryption-key
                                          #:signing-key
                                          some-valid-signing-key)))
                              #:name "the result is not read by the legacy opener")))

         (test "a migration carries the old header forward"
               (let* ((resealed (resealed-fixture #:expires-at 1800003600))
                      (metadata (envelope-metadata #:sealed resealed)))
                 (assert-equal #:expect "2026a"
                               #:got (assoc-ref metadata 'key-id)
                               #:name "the key id is kept")
                 (assert-equal #:expect 1800000000
                               #:got (assoc-ref metadata 'created-at)
                               #:name "the creation time is kept")
                 (assert-equal #:expect 1800003600
                               #:got (assoc-ref metadata 'expires-at)
                               #:name "the expiry is kept, so expired data stays expired")))

         (test "a migration can target a recipient key"
               (let* ((resealed (resealed-fixture
                                 #:recipient-public-key recipient-public)))
                 (assert-true (string-prefix? "BWK5." resealed)
                              #:name "the result is still a BWK5 envelope")
                 (assert-equal #:expect "legacy secret"
                               #:got (open-envelope
                                      #:sealed resealed
                                      #:recipient-public-key recipient-public
                                      #:recipient-secret-key recipient-secret)
                               #:name "it opens with the recipient key pair")))

         (test "reseal-envelope refuses data that is not BWK3"
               (assert-true (raises? (lambda ()
                                       (reseal-envelope
                                        #:sealed (resealed-fixture)
                                        #:encryption-key
                                        some-valid-encryption-key
                                        #:signing-key some-valid-signing-key)))
                            #:name "a BWK5 envelope is not migrated again"))))

(define (spec)
  (veritas-run generate-token-suite decode-token-suite lossless-token-suite
               garble-ungarble-string-suite bwk5-garble-suite
               has-needed-permissions-suite
               is-token-expired-suite token-helpers-suite
               generic-object-suite sealed-envelope-suite
               envelope-metadata-suite determinism-suite
               payload-primitives-suite sealed-file-suite
               opening-bounds-suite recipient-token-suite
               migration-suite))
