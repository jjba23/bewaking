;; bewaking
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

(define-module (veritas unit cli-spec)
  #:use-module (veritas veritas)
  #:use-module (ice-9 popen)
  #:use-module (ice-9 regex)
  #:use-module (ice-9 string-fun)
  #:use-module (ice-9 textual-ports)
  #:use-module (json)
  #:use-module (bewaking cli)
  #:use-module (bewaking password))

(define encryption-key "952e0690-6c3b-4828-b191-961bf98d055c")
(define signing-key "503f5869-0a3c-4460-971f-5a88662de3fc")

;; The test bodies below consist of direct `assert-*` expressions, because
;; veritas only collects assertions that appear as direct expressions in a test
;; body. Shared, multi-step flows are therefore encapsulated in the helper
;; procedures that follow and reduced to a single boolean/value per assertion.

(define (run-cli args)
  "Run the CLI with @var{args} and return a pair of (standard output . exit code).
   Standard error is discarded. The exit code is captured through a box and read
   back only after the capturing call returns, since Guile does not guarantee the
   argument evaluation order of =values=."
  (let ((box (make-vector 1 #f)))
    (let ((output (with-output-to-string
                    (lambda ()
                      (with-error-to-string
                       (lambda () (vector-set! box 0 (run args))))))))
      (cons output (vector-ref box 0)))))

(define (cli-out result) (car result))
(define (cli-code result) (cdr result))

(define (run-cli-with-error args)
  "Run the CLI with @var{args} and return a list of (standard output, standard
   error, exit code), so a test can compare what an operator — or an attacker
   reading a response and its status — actually sees. =run-cli= discards
   standard error, which is exactly where a refusal is reported."
  (let ((code (make-vector 1 #f))
        (errors (make-vector 1 #f)))
    (let ((output (with-output-to-string
                    (lambda ()
                      (vector-set! errors 0
                                   (with-error-to-string
                                    (lambda ()
                                      (vector-set! code 0 (run args)))))))))
      (list output (vector-ref errors 0) (vector-ref code 0)))))

(define (cli-refusal-state args)
  "The standard-error-and-exit-code pair a command produces, which is the whole
   of what a failure exposes."
  (let ((result (run-cli-with-error args)))
    (list (list-ref result 1) (list-ref result 2))))

(define (cli-key-id-refusals-are-uniform?)
  ;; A token sealed under one key id, opened through a keyring that knows only
  ;; that key id: once with an edited body, once with the key id relabelled to
  ;; one that keyring has never heard of. An operator must not be able to tell
  ;; those apart, because neither may an attacker: the difference would list the
  ;; key ids the deployment configures.
  (let ((keyring-file (temp-path)))
    (call-with-output-file keyring-file
      (lambda (port)
        (write `(("2026a" (encryption-key . ,encryption-key)
                          (signing-key . ,signing-key)))
               port)))
    (let* ((generated (run-cli (list "token" "generate"
                                     "--owner-id" "o1"
                                     "--keyring" keyring-file
                                     "--key-id" "2026a")))
           (token (string-trim-right (cli-out generated)))
           (tampered (flip-hex-digit token (quotient (string-length token) 2)))
           (relabelled (string-replace-substring
                        token "BWK5.2026a." "BWK5.a-label-nobody-configured."))
           (with-edited-body
            (cli-refusal-state (list "token" "decrypt" "--token" tampered
                                     "--keyring" keyring-file)))
           (with-unknown-key-id
            (cli-refusal-state (list "token" "decrypt" "--token" relabelled
                                     "--keyring" keyring-file))))
      (delete-file keyring-file)
      (and (= 0 (cli-code generated))
           (equal? with-edited-body with-unknown-key-id)
           (= 1 (cadr with-edited-body))
           (not (string-contains (car with-edited-body)
                                 "a-label-nobody-configured"))))))

(define (temp-path)
  (string-append "/tmp/bewaking-cli-"
                 (number->string (getpid))
                 "-"
                 (number->string (random 1000000))
                 ".tmp"))

(define (token-generate)
  (run-cli (list "token" "generate"
                 "--owner-id" "owner-1"
                 "--owner-name" "Joe"
                 "--owner-email" "joe@example.com"
                 "--permissions" "read,write"
                 "--encryption-key" encryption-key
                 "--signing-key" signing-key)))

(define (token-round-trip-works?)
  (let* ((generated (token-generate))
         (token (string-trim-right (cli-out generated)))
         (decrypted (run-cli (list "token" "decrypt"
                                   "--token" token
                                   "--encryption-key" encryption-key
                                   "--signing-key" signing-key))))
    (and (= 0 (cli-code generated))
         (> (string-length token) 0)
         (and (string-contains token "BWK5.") #t)
         (= 0 (cli-code decrypted))
         (and (string-contains (cli-out decrypted) "owner-id") #t)
         (and (string-contains (cli-out decrypted) "owner-1") #t))))

(define (wrong-key-rejected?)
  (let* ((generated (token-generate))
         (token (string-trim-right (cli-out generated)))
         (wrong (run-cli (list "token" "decrypt"
                               "--token" token
                               "--encryption-key" encryption-key
                               "--signing-key" "wrong-key"))))
    (= 1 (cli-code wrong))))

(define (keyring-rotation-works?)
  (let ((keyring-file (temp-path)))
    (call-with-output-file keyring-file
      (lambda (port)
        (write `(("2026a" (encryption-key . ,encryption-key)
                          (signing-key . ,signing-key))
                 ("2025b" (encryption-key . "old-enc")
                          (signing-key . "old-sign")))
               port)))
    (let* ((generated (run-cli (list "token" "generate"
                                     "--owner-id" "o1"
                                     "--keyring" keyring-file
                                     "--key-id" "2026a")))
           (token (string-trim-right (cli-out generated)))
           (opened (run-cli (list "token" "decrypt"
                                  "--token" token
                                  "--keyring" keyring-file)))
           (wrong (run-cli (list "token" "decrypt"
                                 "--token" token
                                 "--encryption-key" encryption-key
                                 "--signing-key" "wrong"))))
      (delete-file keyring-file)
      (and (= 0 (cli-code generated))
           (and (string-contains token "BWK5.2026a.") #t)
           (= 0 (cli-code opened))
           (and (string-contains (cli-out opened) "owner-id") #t)
           (= 1 (cli-code wrong))))))

(define (token-with-expiry-at timestamp)
  (run-cli (list "token" "generate"
                 "--owner-id" "owner-1"
                 "--encryption-key" encryption-key
                 "--signing-key" signing-key
                 "--expires-at" timestamp)))

(define (expired-token-refused?)
  (let* ((generated (token-with-expiry-at "1000"))
         (token (string-trim-right (cli-out generated))))
    (and (= 0 (cli-code generated))
         (and (string-contains token "BWK5.") #t)
         (= 1 (cli-code (run-cli (list "token" "decrypt"
                                       "--token" token
                                       "--encryption-key" encryption-key
                                       "--signing-key" signing-key)))))))

(define (expired-token-opened-on-request?)
  (let* ((generated (token-with-expiry-at "1000"))
         (token (string-trim-right (cli-out generated)))
         (opened (run-cli (list "token" "decrypt"
                                "--token" token
                                "--encryption-key" encryption-key
                                "--signing-key" signing-key
                                "--allow-expired"))))
    (and (= 0 (cli-code opened))
         (and (string-contains (cli-out opened) "owner-id") #t))))

(define (live-token-passes-max-age?)
  (let* ((generated (run-cli (list "token" "generate"
                                   "--owner-id" "owner-1"
                                   "--encryption-key" encryption-key
                                   "--signing-key" signing-key
                                   "--ttl-seconds" "3600")))
         (token (string-trim-right (cli-out generated))))
    (and (= 0 (cli-code generated))
         (= 0 (cli-code (run-cli (list "token" "decrypt"
                                       "--token" token
                                       "--encryption-key" encryption-key
                                       "--signing-key" signing-key
                                       "--max-age-seconds" "100000")))))))

(define (conflicting-expiry-options-rejected?)
  (= 1 (cli-code (run-cli (list "token" "generate"
                                "--owner-id" "owner-1"
                                "--encryption-key" encryption-key
                                "--signing-key" signing-key
                                "--ttl-seconds" "60"
                                "--expires-at" "1000")))))

(define (token-inspect-reports-metadata?)
  (let* ((generated (token-generate))
         (token (string-trim-right (cli-out generated)))
         (inspected (run-cli (list "token" "inspect" "--token" token))))
    (and (= 0 (cli-code inspected))
         (and (string-contains (cli-out inspected) "version:    BWK5") #t)
         (and (string-contains (cli-out inspected) "key-id:     default") #t)
         (and (string-contains (cli-out inspected) "expires-at: never") #t)
         (and (string-contains (cli-out inspected) "expired:    no") #t))))

(define (token-inspect-flags-expiry?)
  (let* ((generated (token-with-expiry-at "1000"))
         (token (string-trim-right (cli-out generated)))
         (inspected (run-cli (list "token" "inspect" "--token" token))))
    (and (= 0 (cli-code inspected))
         (and (string-contains (cli-out inspected) "expires-at: 1000") #t)
         (and (string-contains (cli-out inspected) "expired:    yes") #t))))

(define (token-inspect-rejects-non-envelope?)
  (= 1 (cli-code (run-cli (list "token" "inspect" "--token" "not-a-token")))))

(define (expired-object-refused?)
  (let ((payload-file (temp-path))
        (sealed-file (temp-path)))
    (call-with-output-file payload-file
      (lambda (port) (write '((a . 1)) port)))
    (let* ((encrypted (run-cli (list "object" "encrypt"
                                     "--input" payload-file
                                     "--encryption-key" encryption-key
                                     "--signing-key" signing-key
                                     "--expires-at" "1000"))))
      (call-with-output-file sealed-file
        (lambda (port)
          (display (string-trim-right (cli-out encrypted)) port)))
      (let ((decrypted (run-cli (list "object" "decrypt"
                                      "--input" sealed-file
                                      "--encryption-key" encryption-key
                                      "--signing-key" signing-key))))
        (delete-file payload-file)
        (delete-file sealed-file)
        (and (= 0 (cli-code encrypted))
             (= 1 (cli-code decrypted)))))))

(define (object-round-trip-works?)
  (let ((payload-file (temp-path))
        (sealed-file (temp-path)))
    (call-with-output-file payload-file
      (lambda (port) (write '((name . Joe) (score . 7)) port)))
    (let* ((encrypted (run-cli (list "object" "encrypt"
                                     "--input" payload-file
                                     "--encryption-key" encryption-key
                                     "--signing-key" signing-key))))
      (call-with-output-file sealed-file
        (lambda (port)
          (display (string-trim-right (cli-out encrypted)) port)))
      (let ((decrypted (run-cli (list "object" "decrypt"
                                      "--input" sealed-file
                                      "--encryption-key" encryption-key
                                      "--signing-key" signing-key))))
        (delete-file payload-file)
        (delete-file sealed-file)
        (and (= 0 (cli-code encrypted))
             (and (string-contains (cli-out encrypted) "BWK5.") #t)
             (= 0 (cli-code decrypted))
             (and (string-contains (cli-out decrypted) "(name . Joe)") #t)
             (and (string-contains (cli-out decrypted) "(score . 7)") #t))))))

(define dispatch-suite
  (suite "CLI dispatch"
         (test "help and exit codes"
               (assert-equal #:expect 0
                             #:got (cli-code (run-cli '("help")))
                             #:name "help exits successfully")
               (assert-true (and (string-contains
                                  (cli-out (run-cli '("help"))) "bewaking")
                                 #t)
                            #:name "help prints the usage banner")
               (assert-true (and (string-contains
                                  (cli-out (run-cli '("help"))) "token generate")
                                 #t)
                            #:name "help lists the token generate command")
               (assert-true (and (string-contains
                                  (cli-out (run-cli '("help"))) "--keyring")
                                 #t)
                            #:name "help documents the keyring option")
               (assert-true (and (string-contains
                                  (cli-out (run-cli '("help")))
                                  "--ttl-seconds")
                                 #t)
                            #:name "help documents the rotation metadata options")
               (assert-true (and (string-contains
                                  (cli-out (run-cli '("help")))
                                  "token inspect")
                                 #t)
                            #:name "help lists the token inspect command")
               (assert-true (and (string-contains
                                  (cli-out (run-cli '("help")))
                                  "bewaking keygen")
                                 #t)
                            #:name "help lists the keygen command")
               (assert-true (and (string-contains
                                  (cli-out (run-cli '("help")))
                                  "object seal")
                                 #t)
                            #:name "help lists the object seal command")
               (assert-equal #:expect 0
                             #:got (cli-code (run-cli '("--version")))
                             #:name "version exits successfully")
               (assert-equal #:expect 1
                             #:got (cli-code (run-cli '("bogus")))
                             #:name "an unknown command exits with 1")
               (assert-equal #:expect 1
                             #:got (cli-code (run-cli '("token")))
                             #:name "a token subcommand is required")
               (assert-equal #:expect 1
                             #:got (cli-code (run-cli '("token" "decrypt")))
                             #:name "decrypting without keys fails"))))

(define token-suite
  (suite "CLI token commands"
         (test "token round-trip"
               (assert-true (token-round-trip-works?)
                            #:name "generate then decrypt preserves the payload"))
         (test "wrong keys are rejected"
               (assert-true (wrong-key-rejected?)
                            #:name "a wrong signing key exits with 1"))
         (test "key id and keyring rotation"
               (assert-true (keyring-rotation-works?)
                            #:name "a keyring round-trips and rejects the wrong key"))))

(define object-suite
  (suite "CLI object commands"
         (test "object round-trip"
               (assert-true (object-round-trip-works?)
                            #:name "object encrypt then decrypt round-trips a datum"))
         (test "object expiry policy"
               (assert-true (expired-object-refused?)
                            #:name "an object sealed with a past expiry is refused"))))

(define rotation-metadata-suite
  (suite "CLI rotation metadata"
         (test "expiry is sealed into tokens and enforced"
               (assert-true (expired-token-refused?)
                            #:name "an expired token exits with 1")
               (assert-true (expired-token-opened-on-request?)
                            #:name "--allow-expired opens it anyway")
               (assert-true (live-token-passes-max-age?)
                            #:name "--max-age-seconds accepts fresh data")
               (assert-true (conflicting-expiry-options-rejected?)
                            #:name "--ttl-seconds and --expires-at conflict"))
         (test "token inspect audits the header without keys"
               (assert-true (token-inspect-reports-metadata?)
                            #:name "inspect reports version, key id and expiry")
               (assert-true (token-inspect-flags-expiry?)
                            #:name "inspect reports an expired envelope")
               (assert-true (token-inspect-rejects-non-envelope?)
                            #:name "inspect rejects a non-envelope token"))))

(define password-suite
  (suite "CLI password commands"
         (test "password strength"
               (assert-equal #:expect 0
                             #:got (cli-code (run-cli '("password" "strength"
                                                        "123456")))
                             #:name "strength exits successfully")
               (assert-true (and (string-contains
                                  (cli-out (run-cli '("password" "strength"
                                                      "123456")))
                                  "very weak")
                                 #t)
                            #:name "a common password is reported weak"))
         (test "password generate"
               (assert-equal #:expect 0
                             #:got (cli-code (run-cli '("password" "generate"
                                                        "--length" "32")))
                             #:name "generation exits successfully")
               (assert-equal #:expect 32
                             #:got (string-length
                                    (string-trim-right
                                     (cli-out (run-cli '("password" "generate"
                                                         "--length" "32")))))
                             #:name "the requested length is honoured")
               (assert-equal #:expect '(lowercase uppercase digit)
                             #:got (password-character-classes
                                    (string-trim-right
                                     (cli-out (run-cli '("password" "generate"
                                                         "--length" "16"
                                                         "--no-symbols")))))
                             #:name "symbols are excluded on request"))))

;; ====== Key derivation, tampering and dropped formats ======

;; A BWK2 token of the right shape: version tag, key id, timestamps, body and
;; MAC. The library only reads BWK5 now, so the CLI must refuse it rather than
;; `inspect` it as a live session or `decrypt` it with the keys that sealed it.
(define legacy-bwk2-token
  "BWK2.2026a.1791715315.1791718915.3d3d774f3141672b664b4e6b77436a364939715936726c6b4e6e4d334c41476d744a37445a5831483663482b4e7a76653174626d556a2f426d4f647779384e773066495476422b4141794265312f31586b56476473463255.acb8a942c0cb195c275de2d89b4c984479437f1f6d62a097650fb395087e8ae1")

(define legacy-bwk1-token
  "BWK1.2026a.3d3d777446656270514d637a49705634384c6c4e426a7a306f6d31314f6c6749434a464456574d2b7a78334965726c306e69364f65543745716e6d4d774947323348527536564e5844523777372b31586b56476473463255.5127137487dd307f4e0a4d69c06706983944369f0200166d500e0988f466982a")

(define (flip-hex-digit s index)
  "Return @var{s} with the character at @var{index} replaced by a different
   hexadecimal digit."
  (let* ((ch (string-ref s index))
         (replacement (if (char=? ch #\0) #\1 #\0)))
    (string-append (substring s 0 index)
                   (string replacement)
                   (substring s (+ index 1) (string-length s)))))

(define (argon2id-round-trip-works?)
  (let* ((generated (run-cli (list "token" "generate"
                                   "--owner-id" "owner-1"
                                   "--encryption-key" encryption-key
                                   "--signing-key" signing-key
                                   "--kdf" "argon2id"
                                   "--kdf-memory-kib" "8192"
                                   "--kdf-iterations" "1")))
         (token (string-trim-right (cli-out generated)))
         (decrypted (run-cli (list "token" "decrypt" "--token" token
                                   "--encryption-key" encryption-key
                                   "--signing-key" signing-key))))
    (and (= 0 (cli-code generated))
         (and (string-contains token "BWK5.") #t)
         (= 0 (cli-code decrypted))
         (and (string-contains (cli-out decrypted) "owner-1") #t))))

(define (kdf-parameter-without-name-rejected?)
  (= 1 (cli-code (run-cli (list "token" "generate"
                                "--owner-id" "owner-1"
                                "--encryption-key" encryption-key
                                "--signing-key" signing-key
                                "--kdf-memory-kib" "8192")))))

(define (legacy-token-refused? token)
  ;; Neither command may treat a dropped format as a session: decrypting must
  ;; fail even though these were sealed with the keys passed in, and inspect
  ;; must not print metadata for them.
  (and (= 1 (cli-code (run-cli (list "token" "decrypt" "--token" token
                                     "--encryption-key" encryption-key
                                     "--signing-key" signing-key))))
       (= 1 (cli-code (run-cli (list "token" "inspect" "--token" token))))))

(define (tampered-token-refused?)
  (let* ((generated (token-generate))
         (token (string-trim-right (cli-out generated)))
         (tampered (flip-hex-digit token
                                   (quotient (string-length token) 2))))
    (= 1 (cli-code (run-cli (list "token" "decrypt" "--token" tampered
                                  "--encryption-key" encryption-key
                                  "--signing-key" signing-key))))))

(define (missing-owner-id-refused?)
  (= 1 (cli-code (run-cli (list "token" "generate"
                                "--encryption-key" encryption-key
                                "--signing-key" signing-key)))))

(define (object-without-keys-refused?)
  (= 1 (cli-code (run-cli '("object" "encrypt")))))

(define (bwk3-token-vector)
  "The recorded BWK3 token, and the keys that open it, from the pinned vectors."
  (let ((vectors (call-with-input-file "resources/vectors/bwk3-vectors.json"
                    json->scm)))
    (vector-ref (cdr (assoc "tokens" vectors)) 0)))

(define (legacy-token-only-with-format?)
  ;; The default reader must refuse a BWK3 token; --format bwk3 must open it.
  ;; This is the CLI half of issue #9, tied to the pinned vector rather than to
  ;; a fixture invented here.
  (let* ((vector (bwk3-token-vector))
         (token (cdr (assoc "token" vector)))
         (key-args (list "--encryption-key"
                         (cdr (assoc "encryptionKey" vector))
                         "--signing-key"
                         (cdr (assoc "signingKey" vector))))
         (default (run-cli
                   (append (list "token" "decrypt" "--token" token)
                           key-args)))
         (legacy (run-cli
                  (append (list "token" "decrypt" "--token" token
                                "--format" "bwk3")
                          key-args))))
    (and (= 1 (cli-code default))
         (= 0 (cli-code legacy))
         (and (string-contains (cli-out legacy) "owner-1") #t))))

(define (bwk5-token-not-read-as-legacy?)
  (let* ((generated (token-generate))
         (token (string-trim-right (cli-out generated))))
    (= 1 (cli-code (run-cli (list "token" "decrypt" "--token" token
                                  "--format" "bwk3"
                                  "--encryption-key" encryption-key
                                  "--signing-key" signing-key))))))

(define format-policy-suite
  (suite "CLI key derivation and dropped formats"
         (test "the key derivation is chosen when sealing and read back when opening"
               (assert-true (argon2id-round-trip-works?)
                            #:name "an Argon2id token round-trips through the CLI")
               (assert-true (kdf-parameter-without-name-rejected?)
                            #:name "a KDF parameter without --kdf is refused"))
         (test "envelopes of dropped formats are refused"
               (assert-true (legacy-token-refused? legacy-bwk1-token)
                            #:name "a BWK1 token cannot be decrypted or inspected")
               (assert-true (legacy-token-refused? legacy-bwk2-token)
                            #:name "a BWK2 token cannot be decrypted or inspected")
               (assert-true (legacy-token-refused? "")
                            #:name "an empty token is refused"))
         (test "a BWK3 token is read only with --format bwk3"
               (assert-true (legacy-token-only-with-format?)
                            #:name "the default reader refuses BWK3 and --format bwk3 opens it")
               (assert-true (bwk5-token-not-read-as-legacy?)
                            #:name "the legacy reader refuses a BWK5 token"))
         (test "tampering and missing arguments are refused"
               (assert-true (tampered-token-refused?)
                            #:name "an edited token exits with 1")
               (assert-true (missing-owner-id-refused?)
                            #:name "generating without an owner id exits with 1")
               (assert-true (object-without-keys-refused?)
                            #:name "sealing an object without keys exits with 1"))
         (test "a refusal does not reveal which key ids the keyring configures"
               (assert-true (cli-key-id-refusals-are-uniform?)
                            #:name "an unknown key id and an edited body give the same message and exit code"))))

;; The hashing commands are the scripting surface for a deployment that wants
;; to store passwords without linking Guile: the hash goes to standard output,
;; the verdict is the exit code, and a failure says nothing beside a success.
(define (cli-hash password)
  (string-trim-right (cli-out (run-cli (list "password" "hash" password)))))

(define (cli-hash-verifies?)
  (= 0 (cli-code (run-cli (list "password" "verify" (cli-hash "correct horse battery staple")
                              "correct horse battery staple")))))

(define (cli-hash-rejects?)
  (= 1 (cli-code (run-cli (list "password" "verify" (cli-hash "correct horse battery staple")
                              "wrong password")))))

(define (cli-verify-failure-output)
  (car (run-cli-with-error
        (list "password" "verify" (cli-hash "correct horse battery staple")
              "wrong password"))))

(define password-hashing-suite
  (suite "CLI password hashing"
         (test "password hash and verify"
               (assert-true (password-hash? (cli-hash "correct horse battery staple"))
                            #:name "the command prints a PHC Argon2id hash")
               (assert-true (cli-hash-verifies?)
                            #:name "the same password verifies with exit code 0")
               (assert-true (cli-hash-rejects?)
                            #:name "a wrong password exits with 1")
               (assert-equal #:expect ""
                             #:got (cli-verify-failure-output)
                             #:name "a failed verification writes nothing to standard output")
               (assert-equal #:expect 1
                             #:got (cli-code (run-cli (list "password" "verify"
                                                             "not-a-hash" "x")))
                             #:name "a malformed hash exits with 1"))))


(define (cli-help-works?)
  (let ((result (run-cli (list "--help"))))
    (and (= 0 (cli-code result))
         (if (string-contains (cli-out result) "Usage:") #t #f))))

(define (argon2id-parallelism-round-trip?)
  (let* ((generated (run-cli (list "token" "generate" "--owner-id" "o1"
                                   "--encryption-key" encryption-key
                                   "--signing-key" signing-key
                                   "--kdf" "argon2id"
                                   "--kdf-memory-kib" "64"
                                   "--kdf-iterations" "1"
                                   "--kdf-parallelism" "2")))
         (token (string-trim-right (cli-out generated)))
         (decrypted (run-cli (list "token" "decrypt" "--token" token
                                   "--encryption-key" encryption-key
                                   "--signing-key" signing-key))))
    (and (= 0 (cli-code generated))
         (= 0 (cli-code decrypted))
         (if (string-contains (cli-out decrypted) "owner-id") #t #f))))

(define (env-keys-round-trip?)
  ;; The environment fallbacks are exercised in a child process, with `env'
  ;; supplying the variables to that process alone: setenv here would change
  ;; what every concurrently running test sees, which Guile documents as
  ;; unspecified once threads are running.
  (let* ((prefix (string-append "env BEWAKING_ENCRYPTION_KEY=" encryption-key
                                " BEWAKING_SIGNING_KEY=" signing-key))
         (generate (open-input-pipe
                    (string-append
                     prefix " guile -L ./src -c "
                     "'(exit ((@ (bewaking cli) run) "
                     "(list \"token\" \"generate\" \"--owner-id\" \"o1\")))'")))
         (token (string-trim-right (get-string-all generate)))
         (generate-status (close-pipe generate)))
    (and (zero? generate-status)
         (not (string-null? token))
         (let* ((decrypt (open-input-pipe
                          (string-append
                           prefix " guile -L ./src -c "
                           "'(exit ((@ (bewaking cli) run) "
                           "(list \"token\" \"decrypt\" \"--token\" \""
                           token "\")))'")))
                (output (get-string-all decrypt))
                (decrypt-status (close-pipe decrypt)))
           (and (zero? decrypt-status)
                (if (string-contains output "owner-id") #t #f))))))

;; The launcher is the first thing a new reader runs, and the machine it runs on
;; may not have the dependencies on the load path. A fake `guile' on PATH makes
;; that deterministic: the real one's backtrace and the real load path differ by
;; machine, the launcher's decision about them does not.

(define (fake-guile-directory script)
  "Create a directory holding an executable @code{guile} that runs @var{script},
   and return the directory."
  (let ((directory (string-append "/tmp/bewaking-fake-guile-"
                                  (number->string (getpid)) "-"
                                  (number->string (random 1000000)))))
    (mkdir directory)
    (call-with-output-file (string-append directory "/guile")
      (lambda (port) (display script port)))
    (chmod (string-append directory "/guile") #o755)
    directory))

(define (run-launcher-under directory)
  "Run the launcher with @var{directory}'s fake `guile' first on PATH, and
   return (standard output and error . exit code)."
  (let* ((port (open-input-pipe
                (string-append "env PATH=\"" directory ":" (getenv "PATH")
                               "\" BEWAKING_NO_SHELL=1 ./bin/bewaking help 2>&1")))
         (output (get-string-all port))
         ;; `close-pipe' hands back the raw wait status, which is why it is
         ;; decoded: a command that exits 3 must be seen to exit 3 here.
         (status (status:exit-val (close-pipe port))))
    (cons output status)))

(define (launcher-explains-a-missing-environment?)
  ;; The dependency error is the environment's, so it is not replayed: what the
  ;; caller gets is the dependency's name and the way out.
  (let ((directory
         (fake-guile-directory
          "#!/bin/sh\n\
echo 'Backtrace: REPLAYED-BACKTRACE' >&2\n\
echo 'no code for module (gcrypt mac)' >&2\n\
exit 1\n")))
    (let ((result (run-launcher-under directory)))
      (delete-file (string-append directory "/guile"))
      (rmdir directory)
      (and (not (zero? (cdr result)))
           (if (string-contains (car result) "guile-gcrypt") #t #f)
           (if (string-contains (car result) "manifest.scm") #t #f)
           (if (string-contains (car result) "Backtrace") #f #t)))))

(define (launcher-keeps-the-commands-own-failure?)
  ;; Anything else keeps its own diagnostics and its own exit code: the
  ;; launcher is a wrapper, not an error handler.
  (let ((directory
         (fake-guile-directory
          "#!/bin/sh\n\
echo 'REPLAYED-OWN-DIAGNOSTIC' >&2\n\
exit 3\n")))
    (let ((result (run-launcher-under directory)))
      (delete-file (string-append directory "/guile"))
      (rmdir directory)
      (and (= 3 (cdr result))
           (if (string-contains (car result) "REPLAYED-OWN-DIAGNOSTIC") #t #f)
           (if (string-contains (car result) "guile-gcrypt") #f #t)))))

(define (argv-secret-warns?)
  ;; A key on the command line is already in the process list; the CLI says so
  ;; and names the file and environment forms that keep it out.
  (let ((result (run-cli-with-error
                 (list "token" "generate" "--owner-id" "o1"
                       "--encryption-key" encryption-key
                       "--signing-key" signing-key))))
    (and (= 0 (list-ref result 2))
         (if (string-contains (list-ref result 1) "process list") #t #f)
         (if (string-contains (list-ref result 1)
                             "encryption-key-file") #t #f))))

(define (file-secret-does-not-warn?)
  (let ((enc (temp-path))
        (sig (temp-path)))
    (call-with-output-file enc
      (lambda (port) (display encryption-key port)))
    (call-with-output-file sig
      (lambda (port) (display signing-key port)))
    (let ((result (run-cli-with-error
                   (list "token" "generate" "--owner-id" "o1"
                         "--encryption-key-file" enc
                         "--signing-key-file" sig))))
      (delete-file enc)
      (delete-file sig)
      (and (= 0 (list-ref result 2))
           (string-null? (list-ref result 1))))))

(define cli-surface-suite
  (suite "CLI surface"
         (test "help, parallel Argon2id and environment keys"
               (assert-true (cli-help-works?)
                            #:name "--help prints the usage text and exits 0")
               (assert-true (argon2id-parallelism-round-trip?)
                            #:name "--kdf-parallelism seals and opens an Argon2id token")
               (assert-true (env-keys-round-trip?)
                            #:name "BEWAKING_ENCRYPTION_KEY and BEWAKING_SIGNING_KEY are picked up"))
         (test "a secret on the command line is warned about"
               (assert-true (argv-secret-warns?)
                            #:name "a direct key names the process-list risk and the safer forms")
               (assert-true (file-secret-does-not-warn?)
                            #:name "a key file produces no warning"))
         (test "the launcher explains a missing environment"
               (assert-true (launcher-explains-a-missing-environment?)
                            #:name "a missing guile-gcrypt is named, with the way out, and no backtrace")
               (assert-true (launcher-keeps-the-commands-own-failure?)
                            #:name "any other failure keeps its own message and exit code"))))

;; ====== Keys ======

;; A key is the secret the whole scheme reduces to, so `keygen` has to be
;; usable in the two places a deployment actually keeps one: a terminal, and a
;; file only its owner can read. It must never end up in a log, which is a
;; redirect of standard output and therefore not a terminal.

(define (file-contents file)
  (call-with-input-file file get-string-all))

(define (file-mode file)
  (logand (stat:mode (stat file)) #o777))

(define (keygen-with-file file)
  (run-cli (list "keygen" "--out" file)))

(define (keygen-writes-a-key-file?)
  (let ((file (temp-path)))
    (let ((result (keygen-with-file file)))
      (let ((key (string-trim-right (file-contents file)))
            (mode (file-mode file))
            (stdout (cli-out result)))
        (delete-file file)
        (and (= 0 (cli-code result))
             (string-null? stdout)
             (if (string-match "^[0-9a-f]{64}$" key) #t #f)
             (= #o600 mode))))))

(define (keygen-keys-differ?)
  (let ((first (temp-path))
        (second (temp-path)))
    (keygen-with-file first)
    (keygen-with-file second)
    (let ((different? (not (string=? (file-contents first)
                                     (file-contents second)))))
      (delete-file first)
      (delete-file second)
      different?)))

(define (keygen-refuses-a-non-terminal?)
  ;; Standard output is a string port here, so it looks to the command exactly
  ;; like the `> deployment.log' redirect that must not receive a key. The
  ;; refusal has to point at --out, or an operator's next move is to grep the
  ;; usage text.
  (let ((result (run-cli-with-error '("keygen"))))
    (and (= 1 (list-ref result 2))
         (string-null? (car result))
         (if (string-contains (list-ref result 1) "--out") #t #f))))

(define (keygen-refuses-to-overwrite?)
  (let ((file (temp-path)))
    (call-with-output-file file
      (lambda (port) (display "keep-me" port)))
    (let ((result (run-cli-with-error (list "keygen" "--out" file))))
      (let ((kept? (string=? (file-contents file) "keep-me")))
        (delete-file file)
        (and (= 1 (list-ref result 2))
             kept?
             (if (string-contains (list-ref result 1) "exists") #t #f))))))

(define keygen-suite
  (suite "CLI keygen"
         (test "keygen writes a private key file"
               (assert-true (keygen-writes-a-key-file?)
                            #:name "--out FILE writes 32 random bytes as hex, mode 0600, and echoes nothing")
               (assert-true (keygen-keys-differ?)
                            #:name "two runs generate two different keys"))
         (test "keygen never writes the key where it can be logged"
               (assert-true (keygen-refuses-a-non-terminal?)
                            #:name "printing to a redirect exits with 1 and prints nothing")
               (assert-true (keygen-refuses-to-overwrite?)
                            #:name "an existing --out file is refused and left untouched"))))

;; ====== Sealed files ======

;; A sealed file is what a deployment keeps a credential in, so the commands
;; that speak it have to write the header and read it back even when a shell or
;; an editor has been at the trailing newline. They speak nothing else: a bare
;; envelope is not a sealed file here, exactly as a plaintext datum is not.

(define (write-datum-file path datum)
  (call-with-output-file path (lambda (port) (write datum port))))

(define (object-seal-open-round-trip?)
  (let ((payload (temp-path))
        (sealed (temp-path)))
    (write-datum-file payload '((user . "joe") (score . 7)))
    (let* ((sealed-result (run-cli (list "object" "seal"
                                         "--input" payload
                                         "--out" sealed
                                         "--encryption-key" encryption-key
                                         "--signing-key" signing-key)))
           (text (file-contents sealed))
           (mode (file-mode sealed))
           (opened (run-cli (list "object" "open" "--input" sealed
                                  "--encryption-key" encryption-key
                                  "--signing-key" signing-key))))
      (delete-file payload)
      (delete-file sealed)
      (and (= 0 (cli-code sealed-result))
           (string-null? (cli-out sealed-result))
           (if (string-prefix? "bewaking-sealed 1\nBWK5." text) #t #f)
           ;; A sealed file holds a credential, so it is created for its owner
           ;; alone, whatever the umask says.
           (= #o600 mode)
           (= 0 (cli-code opened))
           (if (string-contains (cli-out opened) "(user . \"joe\")") #t #f)
           (if (string-contains (cli-out opened) "(score . 7)") #t #f)))))

(define (seal-failure-keeps-the-old-file?)
  ;; A seal that cannot be made must not be allowed to reach the file: what a
  ;; deployment sealed yesterday is still what it needs tomorrow.
  (let ((payload (temp-path))
        (sealed (temp-path)))
    (write-datum-file payload '((a . 1)))
    (call-with-output-file sealed
      (lambda (port) (display "sealed yesterday\n" port)))
    (let ((failed (run-cli (list "object" "seal"
                                 "--input" payload
                                 "--out" sealed
                                 "--key-id" ""
                                 "--encryption-key" encryption-key
                                 "--signing-key" signing-key))))
      (let ((kept (file-contents sealed)))
        (delete-file payload)
        (delete-file sealed)
        (and (= 1 (cli-code failed))
             (string=? kept "sealed yesterday\n"))))))

(define (cli-bounds-the-recorded-kdf-cost?)
  ;; Sealed with 64 KiB and one pass, so a ceiling below that must refuse the
  ;; file that opens without one.
  (let ((payload (temp-path))
        (sealed (temp-path)))
    (write-datum-file payload '((a . 1)))
    (let* ((sealed-result (run-cli (list "object" "seal"
                                         "--input" payload
                                         "--out" sealed
                                         "--kdf" "argon2id"
                                         "--kdf-memory-kib" "64"
                                         "--kdf-iterations" "1"
                                         "--encryption-key" encryption-key
                                         "--signing-key" signing-key)))
           (bounded (run-cli (list "object" "open" "--input" sealed
                                   "--max-kdf-memory-kib" "32"
                                   "--encryption-key" encryption-key
                                   "--signing-key" signing-key)))
           (allowed (run-cli (list "object" "open" "--input" sealed
                                   "--max-kdf-memory-kib" "64"
                                   "--encryption-key" encryption-key
                                   "--signing-key" signing-key))))
      (delete-file payload)
      (delete-file sealed)
      (and (= 0 (cli-code sealed-result))
           (= 1 (cli-code bounded))
           (= 0 (cli-code allowed))))))

(define (object-open-refuses-a-bare-envelope?)
  (let ((payload (temp-path))
        (bare (temp-path)))
    (write-datum-file payload '((a . 1)))
    (let ((encrypted (run-cli (list "object" "encrypt" "--input" payload
                                    "--encryption-key" encryption-key
                                    "--signing-key" signing-key))))
      (call-with-output-file bare
        (lambda (port)
          (display (string-trim-right (cli-out encrypted)) port)))
      (let ((opened (run-cli-with-error (list "object" "open" "--input" bare
                                              "--encryption-key" encryption-key
                                              "--signing-key" signing-key))))
        (delete-file payload)
        (delete-file bare)
        (and (= 1 (list-ref opened 2))
             (if (string-contains (list-ref opened 1) "sealed file") #t #f))))))

(define (object-seal-requires-out?)
  (let ((result (run-cli-with-error (list "object" "seal"
                                          "--encryption-key" encryption-key
                                          "--signing-key" signing-key))))
    (and (= 1 (list-ref result 2))
         (if (string-contains (list-ref result 1) "--out") #t #f))))

(define sealed-file-cli-suite
  (suite "CLI sealed files"
         (test "object seal and object open round-trip a credential file"
               (assert-true (object-seal-open-round-trip?)
                            #:name "seal writes the header and open reads it back, owner-readable only")
               (assert-true (seal-failure-keeps-the-old-file?)
                            #:name "a seal that fails leaves the previous file untouched"))
         (test "the file format is not guessed at"
               (assert-true (object-open-refuses-a-bare-envelope?)
                            #:name "open refuses a file without the sealed-file header")
               (assert-true (object-seal-requires-out?)
                            #:name "seal without --out exits with 1"))
         (test "opening bounds the cost the file records"
               (assert-true (cli-bounds-the-recorded-kdf-cost?)
                            #:name "--max-kdf-memory-kib refuses a file above the ceiling and opens it at the ceiling"))))

;; ====== Recipient-key CLI ======
;;
;; keygen --pq, key inspect and the two recipient-key flags are the operator's
;; way into BWK5-HYB. These tests go through the CLI rather than the library,
;; because what an operator sees — the files, their modes, the refusals and
;; their exit codes — is the part that can leak a key or confuse a script.
;;
;; Veritas shuffles tests, so no test may rely on another one having generated
;; the pair first: each names its own files and makes what it needs.

(define recipient-key-directory
  (let ((directory (string-append (or (getenv "TMPDIR") "/tmp")
                                  "/bewaking-cli-"
                                  (number->string (getpid)))))
    (unless (file-exists? directory)
      (mkdir directory))
    directory))

(define (recipient-path name)
  (string-append recipient-key-directory "/" name))

(define (file-mode path)
  (logand (stat:mode (stat path)) #o777))

(define (file-lines path)
  (string-split (string-trim-right (call-with-input-file path get-string-all))
                #\newline))

(define (make-recipient-key-pair! label)
  "Generate a recipient key pair through the CLI into files named for
   @var{label}, and return (secret path . public path)."
  (let* ((key (recipient-path (string-append label ".key")))
         (public (recipient-path (string-append label ".pub")))
         (result (run-cli (list "keygen" "--pq" "--out" key
                                "--public-out" public))))
    (unless (eqv? 0 (cdr result))
      (error "keygen --pq failed:" (car result)))
    (cons key public)))

(define (recipient-token label)
  "Seal a token to the public half of the pair named @var{label}, and return
   (the token . the pair)."
  (let* ((pair (make-recipient-key-pair! label))
         (token (string-trim-right
                 (cli-out (run-cli (list "token" "generate" "--owner-id" "42"
                                         "--recipient-public-key-file"
                                         (cdr pair)))))))
    (cons token pair)))

(define recipient-cli-suite
  (suite "Recipient-key CLI"
         (test "keygen --pq writes a pair, with the secret only for its owner"
               (let ((pair (make-recipient-key-pair! "modes")))
                 (assert-equal #:expect #o600
                               #:got (file-mode (car pair))
                               #:name "the secret key file is 0600")
                 (assert-equal #:expect #o644
                               #:got (file-mode (cdr pair))
                               #:name "the public key file is 0644")
                 (assert-equal #:expect "bewaking-bwk5-key 1"
                               #:got (car (file-lines (car pair)))
                               #:name "the secret file names its format")
                 (assert-equal #:expect "bewaking-bwk5-public 1"
                               #:got (car (file-lines (cdr pair)))
                               #:name "the public file names its own")))

         (test "keygen --pq refuses to overwrite or to run without a path"
               (let* ((pair (make-recipient-key-pair! "overwrite"))
                      (again (run-cli (list "keygen" "--pq" "--out"
                                            (car pair)))))
                 (assert-equal #:expect 1 #:got (cdr again)
                               #:name "an existing key file is not overwritten"))
               (assert-equal #:expect 1
                             #:got (cdr (run-cli (list "keygen" "--pq")))
                             #:name "--pq without --out is refused")
               (assert-equal #:expect 1
                             #:got (cdr (run-cli
                                         (list "keygen" "--public-out"
                                               (recipient-path "x.pub"))))
                             #:name "--public-out without --pq is refused"))

         (test "key inspect reports the key and never the secret"
               (let* ((pair (make-recipient-key-pair! "inspect"))
                      (result (run-cli (list "key" "inspect" "--key"
                                             (car pair))))
                      (printed (car result)))
                 (assert-equal #:expect 0 #:got (cdr result)
                               #:name "inspection succeeds")
                 (assert-true (and (string-contains printed "pq-") #t)
                              #:name "the key id is printed")
                 (assert-true (and (string-contains printed
                                                    "ml-kem half: matches")
                                   #t)
                              #:name "the ML-KEM halves are cross-checked")
                 (assert-false (string-contains
                                printed
                                (string-append "secret "
                                               (substring (list-ref
                                                           (file-lines
                                                            (car pair))
                                                           3)
                                                          7)))
                               #:name "the secret hex is never printed"))
               (let* ((pair (make-recipient-key-pair! "inspect-public"))
                      (result (run-cli (list "key" "inspect" "--key"
                                             (cdr pair)))))
                 (assert-equal #:expect 0 #:got (cdr result)
                               #:name "a public key can be inspected too")
                 (assert-true (and (string-contains (car result)
                                                    "secret:      none")
                                   #t)
                              #:name "and is reported as having no secret")))

         (test "a token sealed to a recipient key opens through the CLI"
               (let* ((sealed (recipient-token "token"))
                      (token (car sealed))
                      (pair (cdr sealed))
                      (opened (run-cli (list "token" "decrypt" "--token" token
                                             "--recipient-key-file"
                                             (car pair)))))
                 (assert-true (string-prefix? "BWK5." token)
                              #:name "the token is a BWK5 envelope")
                 (assert-equal #:expect 0 #:got (cdr opened)
                               #:name "and it opens with the pair")
                 (assert-true (and (string-contains (car opened) "bewaking-token")
                                   #t)
                              #:name "the payload is the token alist")))

         (test "a sealed file round-trips with a recipient key"
               (let* ((pair (make-recipient-key-pair! "sealed-file"))
                      (datum-file (recipient-path "sealed-file.datum"))
                      (sealed-file (recipient-path "sealed-file.out")))
                 (call-with-output-file datum-file
                   (lambda (port)
                     (write '((db-password . "hunter2")) port)
                     (newline port)))
                 (assert-equal #:expect 0
                               #:got (cdr (run-cli
                                           (list "object" "seal"
                                                 "--input" datum-file
                                                 "--out" sealed-file
                                                 "--recipient-public-key-file"
                                                 (cdr pair))))
                               #:name "sealing a file to a recipient key works")
                 (let ((opened (run-cli (list "object" "open" "--input"
                                              sealed-file
                                              "--recipient-key-file"
                                              (car pair)))))
                   (assert-equal #:expect 0 #:got (cdr opened)
                                 #:name "and opening it with the pair works")
                   (assert-true (and (string-contains (car opened) "hunter2") #t)
                                #:name "the datum comes back"))))

         (test "the CLI refuses to mix the two key modes"
               (let* ((sealed (recipient-token "mixing"))
                      (token (car sealed))
                      (pair (cdr sealed)))
                 (assert-equal
                  #:expect 1
                  #:got (cdr (run-cli (list "token" "decrypt" "--token" token
                                            "--recipient-key-file" (car pair)
                                            "--encryption-key" encryption-key
                                            "--signing-key" signing-key)))
                  #:name "a recipient key with symmetric keys is refused")
                 (assert-equal
                  #:expect 1
                  #:got (cdr (run-cli (list "token" "decrypt" "--token" token
                                            "--recipient-key-file" (cdr pair))))
                  #:name "a public key cannot open a token")
                 (assert-equal
                  #:expect 1
                  #:got (cdr (run-cli (list "token" "generate" "--owner-id" "42"
                                            "--recipient-public-key-file"
                                            (cdr pair)
                                            "--kdf" "argon2id")))
                  #:name "--kdf is refused in recipient mode")
                 (assert-equal
                  #:expect 1
                  #:got (cdr (run-cli (list "token" "generate" "--owner-id" "42"
                                            "--recipient-key-file" (car pair))))
                  #:name "the pair is not a sealing input")))))

;; ====== migrate ======

(define (write-lines-file path lines)
  (call-with-output-file path
    (lambda (port)
      (for-each (lambda (line) (display line port) (newline port)) lines))))

(define (bwk3-key-args)
  (let ((vector (bwk3-token-vector)))
    (list "--encryption-key" (cdr (assoc "encryptionKey" vector))
          "--signing-key" (cdr (assoc "signingKey" vector)))))

(define (migrated-token-round-trips?)
  ;; The recorded BWK3 token is migrated to BWK5 and then opened by the default
  ;; reader, so migration is read-then-write and not a special-cased format.
  (let* ((input (temp-path))
         (token (cdr (assoc "token" (bwk3-token-vector))))
         (key-args (bwk3-key-args)))
    (write-lines-file input (list token))
    (let* ((migrated (run-cli (append (list "migrate" "--input" input)
                                      key-args)))
           (new-token (string-trim-right (cli-out migrated)))
           (decrypted (run-cli (append (list "token" "decrypt"
                                             "--token" new-token)
                                       key-args))))
      (delete-file input)
      (and (= 0 (cli-code migrated))
           (string-prefix? "BWK5." new-token)
           (= 0 (cli-code decrypted))
           (and (string-contains (cli-out decrypted) "owner-1") #t)))))

(define (migrate-reports-failures?)
  ;; One bad line and one good line: the good one is written, the bad one is
  ;; named on standard error, and the exit code says the batch was not clean.
  (let* ((input (temp-path))
         (token (cdr (assoc "token" (bwk3-token-vector))))
         (key-args (bwk3-key-args)))
    (write-lines-file input (list "not-an-envelope" token))
    (let ((result (run-cli-with-error
                   (append (list "migrate" "--input" input) key-args))))
      (delete-file input)
      (and (= 1 (list-ref result 2))
           (if (string-contains (list-ref result 1) "line 1") #t #f)
           (string-prefix? "BWK5." (string-trim-right (car result)))))))

(define migration-suite
  (suite "CLI migration"
         (test "migrate turns BWK3 data into a token the default reader opens"
               (assert-true (migrated-token-round-trips?)
                            #:name "the migrated token round-trips through token decrypt"))
         (test "migrate reports every failure and never skips one"
               (assert-true (migrate-reports-failures?)
                            #:name "the bad line is reported, the good one is written, and the exit code is 1"))))

(define (spec)
  (veritas-run dispatch-suite token-suite object-suite password-suite
               rotation-metadata-suite format-policy-suite
               password-hashing-suite cli-surface-suite keygen-suite
               sealed-file-cli-suite recipient-cli-suite migration-suite))
