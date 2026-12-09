;; bewaking
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

(define-module (bewaking cli)
  #:use-module (ice-9 format)
  #:use-module (ice-9 rdelim)
  #:use-module (ice-9 textual-ports)
  #:use-module (srfi srfi-11)
  #:use-module (rnrs bytevectors)
  #:use-module (bewaking crypto)
  #:use-module (bewaking bwk5)
  #:use-module (bewaking bewaking)
  #:use-module (bewaking password)
  #:export (run usage))

(define program-name "bewaking")

(define default-validity-seconds "604800")

;; ====== Usage text ======

(define usage
  "bewaking — encrypted tokens, sealed objects and password tools

Usage:
  bewaking keygen           [--out FILE] [--pq] [--public-out FILE]
  bewaking key inspect      --key FILE
  bewaking token generate   [options]
  bewaking token decrypt    [options]
  bewaking token inspect    [options]
  bewaking object encrypt   [options]
  bewaking object decrypt   [options]
  bewaking object seal      [options]
  bewaking object open      [options]
  bewaking migrate          [options]
  bewaking password strength [PASSWORD]
  bewaking password generate [options]
  bewaking password hash     [options] [PASSWORD]
  bewaking password verify   HASH [PASSWORD]
  bewaking help

Keys (required for token/object commands, unless --keyring is given):
  --encryption-key KEY          inner AES-256 key (1st seal); discouraged: it
                                lands in the process list and the shell history
  --encryption-key-file FILE    read the inner key from FILE (preferred)
  --signing-key KEY             outer AES-256 key (2nd seal); discouraged
  --signing-key-file FILE       read the outer key from FILE (preferred)
  --keyring FILE                Scheme alist of key-id -> keys, for rotation
  --key-id LABEL                key id embedded when sealing (default \"default\")
  Environment fallbacks: BEWAKING_ENCRYPTION_KEY, BEWAKING_SIGNING_KEY

Recipient-key mode (BWK5-HYB, post-quantum; alternative to the keys above):
  --recipient-public-key-file FILE   seal to this recipient public key
  --recipient-key-file FILE          open with this recipient key pair
  Sealing needs the public half, opening needs both halves. Giving a recipient
  key together with --encryption-key, --signing-key, --keyring or --kdf is an
  error rather than a preference: one call is one mode.

Rotation metadata (recorded in the sealed header and covered by the cipher tag):
  --ttl-seconds N               seal data that expires N seconds from now
  --expires-at TS               seal data that expires at an absolute Unix time
  --max-age-seconds N           refuse data sealed longer ago than N seconds
  --allow-expired               open expired data anyway (audit/recovery only)
  --max-kdf-memory-kib N        refuse data whose recorded Argon2id memory cost
                                is above N KiB (default 262144, i.e. 256 MiB)
  --max-kdf-iterations N        refuse data whose recorded Argon2id pass count
                                is above N (default 16)
  The derivation runs before the cipher tag can be checked, so these two bound
  what an untrusted token may cost this process. They only matter for data
  sealed with --kdf argon2id; the default PBKDF2 cost is fixed.

Key derivation (sealing only; opening reads it back from the data itself):
  --kdf NAME                    pbkdf2 (default) or argon2id
  --kdf-memory-kib N            Argon2id memory cost in KiB (default 65536)
  --kdf-iterations N            Argon2id passes (default 3)
  --kdf-parallelism N           Argon2id lanes (default 1)
  Argon2id requires libgcrypt 1.11 or newer. The cost is per AES layer and a
  token has two, so sealing and opening each derive twice: 64 MiB with 3
  passes is around 90 ms per derivation, 8 MiB with 1 pass around 3 ms.
  PBKDF2 takes no parameters, because the OpenSSL-compatible format it
  produces has nowhere to record them.

A keyring file has the shape (not-before/not-after are optional rotation
windows; using a key outside its window is refused):
  ((\"2026a\" (encryption-key . \"e1\") (signing-key . \"s1\"))
   (\"2025b\" (encryption-key . \"e0\") (signing-key . \"s0\")
            (not-after . 1790000000)))

token generate:
  --owner-details FILE          owner alist read from FILE (alternative below)
  --owner-id ID                 owner id (required unless --owner-details)
  --owner-email EMAIL           owner email
  --owner-name NAME             owner name
  --permissions a,b,c           comma-separated permission symbols
  --validity-seconds N          token lifetime (default 604800)

token decrypt:
  --token TOKEN                 token string; discouraged: it lands in the
                                process list
  --token-file FILE             read the token from FILE (preferred)
  --format bwk3                 read the legacy BWK3 format; without it the
                                reader expects BWK5 and never guesses

token inspect:
  --token TOKEN | --token-file FILE
                                print the envelope metadata (version, key id,
                                created-at, expiry) without needing any key

object encrypt / object decrypt:
  --input FILE                  read the payload/sealed string from FILE
                                (default: standard input)

object seal / object open:
  --input FILE                  seal: the payload datum (default: standard
                                input); open: the sealed file (required)
  --out FILE                    seal: where to write the sealed file (required)

  These read and write the on-disk sealed file: a 'bewaking-sealed 1' header
  line, then the envelope on the next line. A file without that header is
  refused, so `object open` never guesses at a bare envelope or a plaintext
  file. Expiry, rotation and KDF options work as they do for encrypt/decrypt.

migrate:
  --input FILE                  a file of BWK3 envelopes, one per line
                                (default: standard input)
  --out FILE                    write the migrated envelopes to FILE
                                (default: standard output)
  --recipient-public-key-file FILE
                                re-seal to this BWK5-HYB recipient key instead
                                of BWK5-SYM; the symmetric keys still open the
                                old data
  --key-id LABEL                use this key id for the new envelopes (default:
                                each envelope keeps its old id)

  Reads each BWK3 envelope with the old (symmetric) keys and writes the same
  plaintext as a BWK5 envelope. The old creation time and expiry are carried
  over unless --ttl-seconds or --expires-at replaces them. Every failure is
  reported on standard error with its line number, and the command exits 1 if
  any envelope failed; it never silently skips one.

password strength:
  PASSWORD (positional) or one line on standard input

password generate:
  --length N                    password length (default 24)
  --no-symbols                  exclude symbol characters

password hash:
  PASSWORD (positional) or one line on standard input
  --kdf-memory-kib N            Argon2id memory cost in KiB (default 65536)
  --kdf-iterations N            Argon2id passes (default 3)
  --kdf-parallelism N           Argon2id lanes (default 1)

password verify:
  HASH                          the PHC string printed by `password hash`
  PASSWORD (positional) or one line on standard input
  Exits 1 when the password does not match, so a shell can branch on it.

keygen:
  --out FILE                    write the key to FILE instead of printing it
  --pq                          generate a BWK5-HYB recipient key pair
  --public-out FILE             with --pq, write the public half to FILE

  Without --pq it prints a fresh 32-byte key, drawn from the system CSPRNG, as
  64 lowercase hexadecimal characters: one key for --encryption-key or
  --signing-key, and two different keys for a deployment. Standard output is
  only used when it is a terminal, so a redirect into a log is refused rather
  than obeyed; --out creates the file with mode 0600 and refuses a path that
  already exists.

  With --pq it writes a BWK5-HYB recipient key pair: --out holds the secret
  half (mode 0600) and --public-out the public half, which is what
  --recipient-public-key-file reads. The public half is not a secret and may be
  published; the secret half is the key.

key inspect:
  --key FILE                    a key file written by `keygen --pq'

  Prints the key id, the fingerprint, the sizes and whether the ML-KEM half of
  the secret matches the public half. It never prints the secret. The X25519
  half cannot be re-derived from its scalar here, so it is reported as
  unchecked rather than claimed.

Examples:
  bewaking keygen --out ./encryption.key
  bewaking keygen --out ./signing.key
  bewaking token generate --owner-id 42 --owner-name Joe \\
      --permissions read,write --encryption-key \"$K1\" --signing-key \"$K2\"
  bewaking token decrypt --token \"$TOKEN\" \\
      --encryption-key \"$K1\" --signing-key \"$K2\"
  echo '((name . Joe) (score . 7))' | bewaking object encrypt \\
      --encryption-key \"$K1\" --signing-key \"$K2\"
  bewaking token generate --owner-id 42 --kdf argon2id \\
      --kdf-memory-kib 8192 --encryption-key \"$K1\" --signing-key \"$K2\"
  bewaking password generate --length 32
  bewaking password hash 'correct horse battery staple'
  bewaking password verify '$argon2id$v=19$...' 'correct horse battery staple'
")

;; ====== Small helpers ======

(define (cli-error fmt . args)
  "Abort the current command with a formatted, user-facing message."
  (throw 'cli-error (apply format #f fmt args)))

(define (index-of str ch)
  "Return the index of the first occurrence of @var{ch} in @var{str}, or #f."
  (let loop ((i 0))
    (cond ((= i (string-length str)) #f)
          ((char=? (string-ref str i) ch) i)
          (else (loop (+ i 1))))))

(define (opt options name)
  "Return the value of option @var{name} in @var{options}, or #f."
  (let ((entry (assoc name options)))
    (and entry (cdr entry))))

(define (parse-options args)
  "Parse @var{args} into two values: an association list of option name strings
   to value strings, and the list of positional arguments.

   Both ~--name=value~ and ~--name value~ are accepted. A bare ~--name~ is stored
   with the value \"true\". A bare ~--~ ends option parsing."
  (let loop ((rest args) (options '()) (positionals '()))
    (cond ((null? rest) (values (reverse options) (reverse positionals)))
          ((equal? (car rest) "--")
           (values (reverse options)
                   (append (reverse positionals) (cdr rest))))
          ((string-prefix? "--" (car rest))
           (let* ((arg (substring (car rest) 2 (string-length (car rest))))
                  (eq (index-of arg #\=)))
             (if eq
                 (loop (cdr rest)
                       (acons (substring arg 0 eq)
                              (substring arg (+ eq 1) (string-length arg))
                              options)
                       positionals)
                 (if (and (pair? (cdr rest))
                          (not (string-prefix? "--" (cadr rest))))
                     (loop (cddr rest) (acons arg (cadr rest) options)
                           positionals)
                     (loop (cdr rest) (acons arg "true" options)
                           positionals)))))
          (else (loop (cdr rest) options (cons (car rest) positionals))))))

(define (read-file file)
  "Read the entire contents of @var{file} as a string."
  (call-with-error-handler
   (lambda () (call-with-input-file file get-string-all))
   (lambda (key args)
     (cli-error "cannot read file '~a'" file))))

(define (write-file file text)
  "Write @var{text} to @var{file}, replacing what was there.

   The text goes to a temporary file beside the destination, created with
   O_EXCL and mode 0600, and is renamed into place: a write that fails cannot
   leave a half-written file where a credential used to be, a stale temporary
   cannot be redirected through, and the result is not readable by anyone but
   its owner whatever the umask says."
  (let ((temporary (format #f "~a.new-~a" file (getpid))))
    (call-with-error-handler
     (lambda ()
       (let ((port (open temporary
                         (logior O_WRONLY O_CREAT O_EXCL O_TRUNC)
                         #o600)))
         (display text port)
         (close-port port))
       (rename-file temporary file))
     (lambda (key args)
       (when (file-exists? temporary)
         (delete-file temporary))
       (cli-error "cannot write file '~a'" file)))))

(define (read-file-datum file)
  "Read a single Scheme datum from @var{file}."
  (call-with-error-handler
   (lambda () (call-with-input-file file read))
   (lambda (key args)
     (cli-error "cannot read Scheme datum from '~a'" file))))

(define (read-stdin-string)
  "Read all of standard input as a string."
  (get-string-all (current-input-port)))

(define (warn-argv-secret option safer)
  "Warn that @var{option} carries a secret on the command line.

   The process list and the shell history keep a command line, so a secret that
   arrives as an argument is a secret that has already leaked. The direct
   options stay for compatibility; the warning points at the file and
   environment forms that do not leave it there."
  (format (current-error-port)
          "bewaking: warning: --~a exposes the secret to the process list; prefer ~a.~%"
          option safer))

(define (resolve-secret options direct-opt file-opt env-var label)
  "Resolve a secret from, in order: the direct option, a file, an environment
   variable. Returns #f when none is provided.

   A direct option is accepted for compatibility and warns: see
   `warn-argv-secret'."
  (let ((direct (opt options direct-opt))
        (file (opt options file-opt))
        (env (getenv env-var)))
    (cond (direct
           (warn-argv-secret direct-opt
                             (format #f "--~a or ~a" file-opt env-var))
           direct)
          (file (string-trim-right (read-file file)))
          (env env)
          (else #f))))

(define (keyring-option options)
  "Read the --keyring FILE, a Scheme alist of key-id -> key entry, if given."
  (let ((file (opt options "keyring")))
    (if file
        (let ((datum (read-file-datum file)))
          (unless (list? datum)
            (cli-error "--keyring FILE must contain a Scheme alist"))
          datum)
        #f)))

(define (key-id-option options)
  "Return the key id to embed when sealing, defaulting to the library default."
  (or (opt options "key-id") default-key-id))

(define (symmetric-arguments-given? options)
  "Return #t when any symmetric key, keyring or its environment fallback was
   given, so a call that also names a recipient key can be refused instead of
   silently preferring one mode."
  (or (opt options "encryption-key") (opt options "encryption-key-file")
      (opt options "signing-key") (opt options "signing-key-file")
      (opt options "keyring")
      (getenv "BEWAKING_ENCRYPTION_KEY") (getenv "BEWAKING_SIGNING_KEY")))

(define (read-bwk5-key-file-here options name)
  "Read the BWK5 key file named by option @var{name}, aborting when it is
   missing."
  (let ((file (opt options name)))
    (unless file
      (cli-error "--~a FILE is required" name))
    (read-bwk5-key-file file)))

(define (require-seal-keys options)
  "Resolve the sealing mode.

   Returns five values: the encryption key, the signing key, the keyring, the
   key id, and the BWK5-HYB recipient public key (#f when the symmetric mode is
   in use). A recipient key together with the symmetric keys is refused here,
   before any work is done, and so is a --kdf: there is no passphrase to derive
   from in recipient mode."
  (cond
   ((opt options "recipient-public-key-file")
    (when (symmetric-arguments-given? options)
      (cli-error
       "give either --recipient-public-key-file or the symmetric keys, not both"))
    (when (opt options "kdf")
      (cli-error "--kdf does not apply when sealing to a recipient key"))
    (let ((parsed (read-bwk5-key-file-here options
                                            "recipient-public-key-file")))
      (values #f #f #f (key-id-option options)
              (assoc-ref parsed 'public-key))))
   ((opt options "recipient-key-file")
    (cli-error
     "--recipient-key-file opens data; sealing needs --recipient-public-key-file"))
   (else
    (let-values (((encryption-key signing-key keyring key-id)
                  (require-keys options)))
      (values encryption-key signing-key keyring key-id #f)))))

(define (require-open-keys options)
  "Resolve the opening mode.

   Returns five values: the encryption key, the signing key, the keyring, the
   recipient public key and the recipient secret key (all #f except the last
   two in recipient mode). Opening needs both halves of the pair, because the
   fingerprint in the body is what proves the pair is the one the envelope
   names."
  (cond
   ((opt options "recipient-key-file")
    (when (symmetric-arguments-given? options)
      (cli-error
       "give either --recipient-key-file or the symmetric keys, not both"))
    (let ((parsed (read-bwk5-key-file-here options "recipient-key-file")))
      (unless (assoc-ref parsed 'secret-key)
        (cli-error
         "~a holds a public key only; opening needs the key pair"
         (opt options "recipient-key-file")))
      (values #f #f #f (assoc-ref parsed 'public-key)
              (assoc-ref parsed 'secret-key))))
   ((opt options "recipient-public-key-file")
    (cli-error
     "--recipient-public-key-file seals data; opening needs --recipient-key-file"))
   (else
    (let-values (((encryption-key signing-key keyring key-id)
                  (require-keys options)))
      (values encryption-key signing-key keyring #f #f)))))

(define (require-keys options)
  "Return four values: the encryption key, signing key, keyring and key id.

   Aborts with a helpful message when neither explicit keys nor a keyring are
   available."
  (let ((encryption-key (resolve-secret options "encryption-key"
                                        "encryption-key-file"
                                        "BEWAKING_ENCRYPTION_KEY"
                                        "encryption key"))
        (signing-key (resolve-secret options "signing-key" "signing-key-file"
                                     "BEWAKING_SIGNING_KEY" "signing key"))
        (keyring (keyring-option options)))
    (unless (or keyring encryption-key)
      (cli-error
       "missing encryption key (use --encryption-key, --encryption-key-file, --keyring or BEWAKING_ENCRYPTION_KEY)"))
    (unless (or keyring signing-key)
      (cli-error
       "missing signing key (use --signing-key, --signing-key-file, --keyring or BEWAKING_SIGNING_KEY)"))
    (values encryption-key signing-key keyring (key-id-option options))))

(define (parse-integer-option value name)
  "Parse @var{value} as an integer option value, aborting with a helpful message
   when it is not an integer."
  (let ((number (string->number value)))
    (unless (and number (integer? number))
      (cli-error "~a must be an integer" name))
    number))

(define (expiry-args options)
  "Return two values for sealing: the envelope TTL in seconds and the explicit
   expiry timestamp, both #f when the corresponding option is absent."
  (let ((ttl (opt options "ttl-seconds"))
        (expires (opt options "expires-at")))
    (when (and ttl expires)
      (cli-error
       "--ttl-seconds and --expires-at are mutually exclusive"))
    (values (if ttl (parse-integer-option ttl "--ttl-seconds") #f)
            (if expires
                (parse-integer-option expires "--expires-at")
                #f))))

(define (seal-format-option options)
  "Return the format an opening command reads: 'bwk5 by default, 'bwk3 when
   --format bwk3 is given. Any other value is refused, so a typo never silently
   reads the other format. There is no auto-detection."
  (let ((value (opt options "format")))
    (cond ((not value) 'bwk5)
          ((string=? value "bwk5") 'bwk5)
          ((string=? value "bwk3") 'bwk3)
          (else (cli-error "--format must be bwk5 or bwk3")))))

(define (open-policy-args options)
  "Return four values for opening: whether to enforce expiry (the default, turned
   off by --allow-expired), the optional --max-age-seconds rotation policy, and
   the ceiling on the Argon2id cost the sealed data may record. The last two are
   the only thing standing between a crafted body and the work it can ask this
   process to do before the tag is checked, so a caller that passes nothing gets
   the library's defaults rather than no bound at all."
  (let ((max-age (opt options "max-age-seconds"))
        (max-memory (opt options "max-kdf-memory-kib"))
        (max-iterations (opt options "max-kdf-iterations")))
    (values (not (opt options "allow-expired"))
            (if max-age
                (parse-integer-option max-age "--max-age-seconds")
                #f)
            (if max-memory
                (parse-integer-option max-memory "--max-kdf-memory-kib")
                default-open-max-memory-kib)
            (if max-iterations
                (parse-integer-option max-iterations "--max-kdf-iterations")
                default-open-max-iterations))))

(define (kdf-option options)
  "Return the key-derivation specification selected by the --kdf options.

   --kdf names the function and the three parameter options are optional
   overrides. Without --kdf the library default is used, and the parameter
   options are then refused rather than silently ignored. The library itself
   validates names and ranges, so a typo is reported with its own message."
  (let ((name (opt options "kdf"))
        (memory (opt options "kdf-memory-kib"))
        (iterations (opt options "kdf-iterations"))
        (parallelism (opt options "kdf-parallelism")))
    (cond
     ((not name)
      (when (or memory iterations parallelism)
        (cli-error
         "--kdf-memory-kib, --kdf-iterations and --kdf-parallelism require --kdf argon2id"))
      default-kdf)
     (else
      (append (list (cons 'kdf (string->symbol name)))
              (if memory
                  (list (cons 'memory-kib
                              (parse-integer-option memory "--kdf-memory-kib")))
                  '())
              (if iterations
                  (list (cons 'iterations
                              (parse-integer-option iterations "--kdf-iterations")))
                  '())
              (if parallelism
                  (list (cons 'parallelism
                              (parse-integer-option parallelism "--kdf-parallelism")))
                  '()))))))

(define (parse-permissions value)
  "Split a comma-separated permission string into a list of symbols."
  (if (or (not value) (string-null? value))
      '()
      (map string->symbol (string-split value #\,))))

(define (exception-message key args)
  "Best-effort human-readable message from an exception caught as
   @var{key} and @var{args}. The library's own diagnostics use the same
   extraction, so a refusal reads the same in a log and in the CLI."
  (condition-message key args))

(define last-attempt-error #f)

(define (attempt thunk)
  "Run @var{thunk} and return its value, or #f if it raises. The library's own
   message is remembered in `last-attempt-error` so the CLI can explain a
   failure (for example a retired key or an expired envelope) rather than only
   reporting that something went wrong."
  (set! last-attempt-error #f)
  (call-with-error-handler
   thunk
   (lambda (key args)
     (set! last-attempt-error (exception-message key args))
     #f)))

(define (failure-detail fallback)
  "Return a parenthesised explanation for the last failed `attempt`, or
   @var{fallback} when there is none."
  (if last-attempt-error
      (format #f "(~a)" last-attempt-error)
      fallback))

;; ====== keygen command ======

(define* (write-key-file file text #:key (mode #o600))
  "Write @var{text} to a new @var{file} with @var{mode}.

   O_EXCL refuses a path that already exists, so a key is never written over
   the one it replaces and a symlink is not followed. The mode is 0600 for a
   secret key, and a umask can only take bits away from it."
  (when (file-exists? file)
    (cli-error "~a already exists; refusing to overwrite a key file" file))
  (let ((port (catch 'system-error
                (lambda ()
                  (open file (logior O_WRONLY O_CREAT O_EXCL) mode))
                (lambda (key . args)
                  (cli-error "cannot create '~a': ~a" file
                             (strerror (car (list-ref args 3))))))))
    (display text port)
    (unless (string-suffix? "\n" text)
      (newline port))
    (close-port port)))

(define (keygen-command options positionals)
  "Generate a key, or a BWK5-HYB recipient key pair with --pq.

   Standard output is used only when it is a terminal. A redirect is what a log
   or a captured command line looks like from here, and a key that reaches one
   is a key leaked, so the command refuses and names the option that keeps it.
   A recipient key pair is always written to files: the secret half is 4864
   characters and no terminal is a place to keep it."
  (when (pair? positionals)
    (cli-error "keygen: unexpected argument '~a'" (car positionals)))
  (let ((file (opt options "out"))
        (public-file (opt options "public-out")))
    (if (opt options "pq")
        (begin
          (unless file
            (cli-error
             "keygen --pq: --out FILE is required, for the secret half of the pair"))
          (when (and public-file (string=? public-file file))
            (cli-error
             "keygen --pq: --out and --public-out must be different files"))
          (let-values (((public-key secret-key) (bwk5-hybrid-keypair)))
            ;; The secret goes first: a run that fails on the public file must
            ;; not leave a public key whose pair was never written.
            (write-key-file file (bwk5-key-text #:public-key public-key
                                                #:secret-key secret-key))
            (when public-file
              (write-key-file public-file
                              (bwk5-public-key-text #:public-key public-key)
                              #:mode #o644))
            (display (string-append "wrote a BWK5-HYB key pair"
                                    (if public-file
                                        (format #f " (~a and ~a)" file
                                                public-file)
                                        (format #f " (~a)" file)))
                     (if (isatty? (current-output-port))
                         (current-output-port)
                         (current-error-port)))
            (newline (if (isatty? (current-output-port))
                         (current-output-port)
                         (current-error-port)))))
        (begin
          (when public-file
            (cli-error
             "keygen: --public-out needs --pq; a symmetric key has no public half"))
          (unless (or file (isatty? (current-output-port)))
            (cli-error
             "keygen: standard output is not a terminal, so the key would land in a log or a file; use --out FILE"))
          (let ((key (bytes->base16 (random-bytes 32))))
            (if file
                (write-key-file file key)
                (begin (display key) (newline))))))))

;; ====== key command ======

(define (read-bwk5-key-file file)
  "Read and parse the BWK5 key file @var{file}, or abort with a message naming
   the file rather than only the line that went wrong."
  (unless (file-exists? file)
    (cli-error "cannot read key file '~a'" file))
  (catch #t
    (lambda () (bwk5-parse-key-text (read-file file)))
    (lambda (key . args)
      (cli-error "~a is not a usable key file: ~a" file
                 (exception-message key args)))))

(define (key-inspect-command options)
  "Print what a recipient key file says about itself, without the secret."
  (let ((file (opt options "key")))
    (unless file
      (cli-error "key inspect: --key FILE is required"))
    (let* ((parsed (read-bwk5-key-file file))
           (public-key (assoc-ref parsed 'public-key))
           (secret-key (assoc-ref parsed 'secret-key))
           (fingerprint (bwk5-fingerprint public-key)))
      (format #t "file:        ~a~%" file)
      (format #t "key-id:      ~a~%" (assoc-ref parsed 'key-id))
      (format #t "fingerprint: ~a~%" (bytes->base16 fingerprint))
      (format #t "public:      ~a bytes~%" (bytevector-length public-key))
      (format #t "secret:      ~a~%"
              (if secret-key (format #f "~a bytes" (bytevector-length
                                                      secret-key))
                  "none (public key)"))
      (format #t "ml-kem half: ~a~%"
              (if secret-key
                  (if (bwk5-ml-kem-half-matches? public-key secret-key)
                      "matches the secret"
                      "DOES NOT match the secret")
                  "n/a"))
      (format #t "x25519 half: unverified (cannot be re-derived here)~%"))))

(define (dispatch-key args)
  (when (null? args)
    (cli-error "key: missing subcommand (inspect)"))
  (let-values (((options positionals) (parse-options (cdr args))))
    (when (pair? positionals)
      (cli-error "key ~a: unexpected argument '~a'" (car args)
                 (car positionals)))
    (case (string->symbol (car args))
      ((inspect) (key-inspect-command options))
      (else (cli-error "key: unknown subcommand '~a'" (car args))))))

;; ====== token command ======

(define (owner-details options)
  "Build the owner-details alist from either --owner-details FILE or the
   individual --owner-* flags."
  (if (opt options "owner-details")
      (let ((datum (read-file-datum (opt options "owner-details"))))
        (unless (and (pair? datum) (list? datum))
          (cli-error "--owner-details must contain a Scheme alist"))
        datum)
      (let ((id (opt options "owner-id")))
        (unless id
          (cli-error
           "token generate: --owner-id (or --owner-details FILE) is required"))
        `((id . ,id)
          (email . ,(or (opt options "owner-email") ""))
          (name . ,(or (opt options "owner-name") ""))
          (permissions ,@(parse-permissions (opt options "permissions")))))))

(define (token-generate options)
  (let-values (((encryption-key signing-key keyring key-id recipient-public-key)
                (require-seal-keys options)))
    (let-values (((ttl-seconds expires-at) (expiry-args options)))
      (let* ((validity-string (or (opt options "validity-seconds")
                                  default-validity-seconds))
             (validity (string->number validity-string))
             (details (owner-details options))
             (token (and validity
                         (> validity 0)
                         (attempt
                          (lambda ()
                            (unsafe-generate-token #:encryption-key
                                                   encryption-key
                                                   #:signing-key signing-key
                                                   #:keyring keyring
                                                   #:key-id key-id
                                                   #:get-owner-details
                                                   (lambda () details)
                                                   #:token-validity-seconds
                                                   validity
                                                   #:ttl-seconds ttl-seconds
                                                   #:expires-at expires-at
                                                   #:kdf (kdf-option
                                                          options)
                                                   #:recipient-public-key
                                                   recipient-public-key))))))
        (unless (and validity (> validity 0))
          (cli-error "--validity-seconds must be a positive integer"))
        (if token
            (begin (display token) (newline))
            (cli-error "failed to generate token ~a"
                       (failure-detail "(check the keys and key id)")))))))

(define (token-input options)
  (let ((token (opt options "token")))
    (when token
      (warn-argv-secret "token" "--token-file"))
    (or token
        (and (opt options "token-file")
             (string-trim-right (read-file (opt options "token-file"))))
        (cli-error "token decrypt: provide --token or --token-file"))))

(define (token-decrypt options)
  (let-values (((encryption-key signing-key keyring recipient-public-key
                   recipient-secret-key)
                (require-open-keys options)))
    (let-values (((enforce-expiry? max-age-seconds max-kdf-memory-kib
                    max-kdf-iterations)
                  (open-policy-args options)))
      (let ((payload (attempt
                      (lambda ()
                        (unsafe-decrypt-token #:token (token-input options)
                                              #:encryption-key encryption-key
                                              #:signing-key signing-key
                                              #:keyring keyring
                                              #:seal-format
                                              (seal-format-option options)
                                              #:enforce-expiry? enforce-expiry?
                                              #:max-age-seconds
                                              max-age-seconds
                                              #:max-kdf-memory-kib
                                              max-kdf-memory-kib
                                              #:max-kdf-iterations
                                              max-kdf-iterations
                                              #:recipient-public-key
                                              recipient-public-key
                                              #:recipient-secret-key
                                              recipient-secret-key)))))
        (if payload
            (begin (write payload) (newline))
            (cli-error "failed to decrypt token ~a"
                       (failure-detail
                        "(wrong keys, tampered, expired, or corrupt token?)")))))))

(define (token-inspect options)
  (let* ((token (token-input options))
         (metadata (envelope-metadata #:sealed token)))
    (unless metadata
      (cli-error
       "token inspect: not a sealed envelope, so it carries no metadata"))
    (let ((number-or (lambda (value fallback)
                       (if value (number->string value) fallback))))
      (format #t "version:    ~a~%" (assoc-ref metadata 'version))
      (format #t "key-id:     ~a~%" (assoc-ref metadata 'key-id))
      (format #t "created-at: ~a~%"
              (number-or (assoc-ref metadata 'created-at) "n/a"))
      (format #t "expires-at: ~a~%"
              (number-or (assoc-ref metadata 'expires-at) "never"))
      (format #t "expired:    ~a~%"
              (if (envelope-expired? #:sealed token) "yes" "no")))))

(define (dispatch-token args)
  (when (null? args)
    (cli-error "token: missing subcommand (generate or decrypt)"))
  (let-values (((options positionals) (parse-options (cdr args))))
    (case (string->symbol (car args))
      ((generate) (token-generate options))
      ((decrypt) (token-decrypt options))
      ((inspect) (token-inspect options))
      (else (cli-error "token: unknown subcommand '~a'" (car args))))))

;; ====== object command ======

(define (input-string options)
  "The sealed/plaintext string, from --input FILE or standard input."
  (string-trim-right
   (if (opt options "input")
       (read-file (opt options "input"))
       (read-stdin-string))))

(define (object-encrypt options)
  (let-values (((encryption-key signing-key keyring key-id recipient-public-key)
                (require-seal-keys options)))
    (let-values (((ttl-seconds expires-at) (expiry-args options)))
      (let* ((datum (if (opt options "input")
                        (read-file-datum (opt options "input"))
                        (read (current-input-port))))
             (_ (when (eof-object? datum)
                  (cli-error "object encrypt: no Scheme datum to encrypt")))
             (sealed (attempt
                      (lambda ()
                        (unsafe-encrypt-object #:payload datum
                                               #:encryption-key
                                               encryption-key
                                               #:signing-key signing-key
                                               #:keyring keyring
                                               #:key-id key-id
                                               #:ttl-seconds ttl-seconds
                                               #:expires-at expires-at
                                               #:kdf (kdf-option
                                                      options)
                                               #:recipient-public-key
                                               recipient-public-key)))))
        (if sealed
            (begin (display sealed) (newline))
            (cli-error "failed to encrypt object ~a"
                       (failure-detail "(check the keys and key id)")))))))

(define (object-decrypt options)
  (let-values (((encryption-key signing-key keyring recipient-public-key
                   recipient-secret-key)
                (require-open-keys options)))
    (let-values (((enforce-expiry? max-age-seconds max-kdf-memory-kib
                    max-kdf-iterations)
                  (open-policy-args options)))
      (let ((datum (attempt
                    (lambda ()
                      (unsafe-decrypt-object #:object (input-string options)
                                             #:encryption-key encryption-key
                                             #:signing-key signing-key
                                             #:keyring keyring
                                             #:seal-format
                                             (seal-format-option options)
                                             #:enforce-expiry?
                                             enforce-expiry?
                                             #:max-age-seconds
                                             max-age-seconds
                                             #:max-kdf-memory-kib
                                             max-kdf-memory-kib
                                             #:max-kdf-iterations
                                             max-kdf-iterations
                                             #:recipient-public-key
                                             recipient-public-key
                                             #:recipient-secret-key
                                             recipient-secret-key)))))
        (if datum
            (begin (write datum) (newline))
            (cli-error "failed to decrypt object ~a"
                       (failure-detail
                        "(wrong keys, tampered, expired, or corrupt input?)")))))))

(define (object-seal options)
  (let ((out (opt options "out")))
    (unless out
      (cli-error "object seal: --out FILE is required"))
    (let-values (((encryption-key signing-key keyring key-id recipient-public-key)
                  (require-seal-keys options)))
      (let-values (((ttl-seconds expires-at) (expiry-args options)))
        (let* ((datum (if (opt options "input")
                          (read-file-datum (opt options "input"))
                          (read (current-input-port))))
               (_ (when (eof-object? datum)
                    (cli-error "object seal: no Scheme datum to seal")))
               (sealed (attempt
                        (lambda ()
                          (unsafe-encrypt-object #:payload datum
                                                 #:encryption-key
                                                 encryption-key
                                                 #:signing-key signing-key
                                                 #:keyring keyring
                                                 #:key-id key-id
                                                 #:ttl-seconds ttl-seconds
                                                 #:expires-at expires-at
                                                 #:kdf (kdf-option
                                                        options)
                                                 #:recipient-public-key
                                                 recipient-public-key)))))
          (if sealed
              (write-file out (sealed-file-text #:sealed sealed))
              (cli-error "failed to seal object ~a"
                         (failure-detail "(check the keys and key id)"))))))))

(define (object-open options)
  (let ((file (opt options "input")))
    (unless file
      (cli-error "object open: --input FILE is required"))
    (let-values (((encryption-key signing-key keyring recipient-public-key
                   recipient-secret-key)
                  (require-open-keys options)))
          (let-values (((enforce-expiry? max-age-seconds max-kdf-memory-kib
                          max-kdf-iterations)
                        (open-policy-args options)))
              (let* ((text (read-file file))
                     (datum (attempt
                             (lambda ()
                               (unsafe-decrypt-object
                                #:object (sealed-file-envelope #:text text)
                                #:encryption-key encryption-key
                                #:signing-key signing-key
                                #:keyring keyring
                                #:seal-format
                                (seal-format-option options)
                                #:recipient-public-key recipient-public-key
                                #:recipient-secret-key recipient-secret-key
                                #:enforce-expiry? enforce-expiry?
                                #:max-age-seconds max-age-seconds
                                #:max-kdf-memory-kib max-kdf-memory-kib
                                #:max-kdf-iterations max-kdf-iterations)))))
          (if datum
              (begin (write datum) (newline))
              (cli-error "failed to open object ~a"
                         (failure-detail
                          "(wrong keys, tampered, expired, or not a sealed file?)"))))))))

(define (dispatch-object args)
  (when (null? args)
    (cli-error
     "object: missing subcommand (encrypt, decrypt, seal or open)"))
  (let-values (((options positionals) (parse-options (cdr args))))
    (case (string->symbol (car args))
      ((encrypt) (object-encrypt options))
      ((decrypt) (object-decrypt options))
      ((seal) (object-seal options))
      ((open) (object-open options))
      (else (cli-error "object: unknown subcommand '~a'" (car args))))))

;; ====== migrate command ======
;;
;; Migration is a read-then-write over stored data: the old envelope is opened
;; with the BWK3 keys, its plaintext is sealed again as BWK5, and every failure
;; is reported with the line that caused it. There is no detection and no
;; fallback: the operator says "these are BWK3", and an envelope that is not
;; BWK3 fails as loudly as one whose keys are wrong.

(define (migrate-command options)
  (let-values (((encryption-key signing-key keyring _key-id)
                (require-keys options)))
    (let-values (((ttl-seconds expires-at) (expiry-args options)))
      (let* ((recipient-public-key
              (and (opt options "recipient-public-key-file")
                   (assoc-ref (read-bwk5-key-file-here
                               options "recipient-public-key-file")
                              'public-key)))
             (text (if (opt options "input")
                       (read-file (opt options "input"))
                       (read-stdin-string)))
             (lines (string-split text #\newline)))
        (let loop ((rest lines) (number 1) (migrated '()) (failures 0))
          (if (null? rest)
              (let ((output (string-join (reverse migrated) "\n")))
                (if (opt options "out")
                    (write-file (opt options "out")
                                (if (string-null? output)
                                    ""
                                    (string-append output "\n")))
                    (unless (string-null? output)
                      (display output)
                      (newline)))
                ;; A partial batch is still written, but the exit code says the
                ;; run was not clean, so a script cannot mistake it for one.
                (when (> failures 0)
                  (cli-error "~a envelope(s) could not be migrated"
                             failures)))
              (let ((line (string-trim-both (car rest))))
                (if (string-null? line)
                    (loop (cdr rest) (+ number 1) migrated failures)
                    (let ((result
                           (attempt
                            (lambda ()
                              (reseal-envelope
                               #:sealed line
                               #:encryption-key encryption-key
                               #:signing-key signing-key
                               #:keyring keyring
                               #:recipient-public-key recipient-public-key
                               #:key-id (opt options "key-id")
                               #:ttl-seconds ttl-seconds
                               #:expires-at expires-at
                               #:kdf (kdf-option options))))))
                      (if result
                          (loop (cdr rest) (+ number 1)
                                (cons result migrated) failures)
                          (begin
                            (format (current-error-port)
                                    "line ~a: ~a~%"
                                    number
                                    (failure-detail "could not migrate"))
                            (loop (cdr rest) (+ number 1) migrated
                                  (+ failures 1)))))))))))))

;; ====== password command ======

(define (password-strength-command options positionals)
  (let ((password (if (pair? positionals)
                      (car positionals)
                      (let ((line (read-line (current-input-port))))
                        (if (eof-object? line)
                            (cli-error "password strength: no password provided")
                            line)))))
    (let ((report (password-strength #:password password)))
      (format #t "score:   ~a (~a)~%"
              (assoc-ref report 'score) (assoc-ref report 'label))
      (format #t "entropy: ~a bits~%" (assoc-ref report 'entropy))
      (format #t "length:  ~a~%" (assoc-ref report 'length))
      (format #t "classes: ~a~%" (assoc-ref report 'classes))
      (let ((feedback (assoc-ref report 'feedback)))
        (when (pair? feedback)
          (format #t "suggestions:~%")
          (for-each (lambda (suggestion)
                      (format #t "  - ~a~%" suggestion))
                    feedback))))))

(define (password-generate-command options)
  (let* ((length-string (or (opt options "length") "24"))
         (length (string->number length-string))
         (include-symbols (not (opt options "no-symbols"))))
    (unless (and length (integer? length) (> length 0))
      (cli-error "--length must be a positive integer"))
    (display (generate-strong-password #:length length
                                       #:include-symbols include-symbols))
    (newline)))

(define (password-text positionals label)
  "The password from the first positional argument, or one line of standard
   input. Reading it from a pipe keeps it out of the process list."
  (if (pair? positionals)
      (car positionals)
      (let ((line (read-line (current-input-port))))
        (if (eof-object? line)
            (cli-error "~a: no password provided" label)
            line))))

(define (kdf-cost-option options name default)
  "Return the integer value of @var{name} in @var{options}, or @var{default}."
  (let ((value (opt options name)))
    (if value
        (parse-integer-option value (string-append "--" name))
        default)))

(define (password-hash-command options positionals)
  (let* ((password (password-text positionals "password hash"))
         (hash (attempt
               (lambda ()
                 (hash-password
                  #:password password
                  #:memory-kib (kdf-cost-option options "kdf-memory-kib"
                                               default-argon2id-memory-kib)
                  #:iterations (kdf-cost-option options "kdf-iterations"
                                                default-argon2id-iterations)
                   #:parallelism (kdf-cost-option options "kdf-parallelism"
                                                  default-argon2id-parallelism))))))
    (if hash
        (begin (display hash) (newline))
        (cli-error "failed to hash password ~a" (failure-detail "")))))

(define (password-verify-command options positionals)
  (unless (pair? positionals)
    (cli-error "password verify: the hash to check against is required"))
  (let ((hash (car positionals))
        (password (password-text (cdr positionals) "password verify")))
    (if (attempt (lambda () (verify-password #:password password #:hash hash)))
        (begin (display "password matches") (newline))
        (cli-error
         "password does not match the hash ~a"
         (failure-detail
          "(a wrong password, a malformed hash, or no Argon2 support)")))))

(define (dispatch-password args)
  (when (null? args)
    (cli-error "password: missing subcommand (strength, generate, hash or verify)"))
  (let-values (((options positionals) (parse-options (cdr args))))
    (case (string->symbol (car args))
      ((strength) (password-strength-command options positionals))
      ((generate) (password-generate-command options))
      ((hash) (password-hash-command options positionals))
      ((verify) (password-verify-command options positionals))
      (else (cli-error "password: unknown subcommand '~a'" (car args))))))

;; ====== entry point ======

(define (dispatch args)
  (cond ((null? args)
         (display usage)
         (cli-error "no command given; see 'bewaking help'"))
        ((member (car args) '("help" "-h" "--help"))
         (display usage))
        ((member (car args) '("--version" "-v"))
         (format #t "~a command-line interface~%" program-name))
        ((equal? (car args) "keygen")
         (let-values (((options positionals) (parse-options (cdr args))))
           (keygen-command options positionals)))
        ((equal? (car args) "key") (dispatch-key (cdr args)))
        ((equal? (car args) "token") (dispatch-token (cdr args)))
        ((equal? (car args) "object") (dispatch-object (cdr args)))
        ((equal? (car args) "migrate")
         (let-values (((options positionals) (parse-options (cdr args))))
           (when (pair? positionals)
             (cli-error "migrate: unexpected argument '~a'" (car positionals)))
           (migrate-command options)))
        ((equal? (car args) "password") (dispatch-password (cdr args)))
        (else (cli-error "unknown command '~a'; see 'bewaking help'"
                         (car args)))))

(define (run args)
  "Run the bewaking command-line interface with @var{args} (a list of strings,
   without the program name). Returns the process exit code: 0 on success and
   1 on any error or usage problem."
  (call-with-error-handler
   (lambda ()
     (catch 'cli-error
       (lambda ()
         (dispatch args)
         0)
       (lambda (key message)
         (format (current-error-port) "~a: ~a~%" program-name message)
         1)))
   (lambda (key args)
     ;; A failure the command did not anticipate still gets the CLI's own
     ;; one-line diagnosis rather than a Guile backtrace, and still exits 1.
     (format (current-error-port) "~a: unexpected error: ~a~%"
             program-name (exception-message key args))
     1)))
