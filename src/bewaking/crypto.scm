;; bewaking
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

(define-module (bewaking crypto)
  #:use-module (ice-9 format)
  #:use-module (rnrs bytevectors)
  #:use-module (system foreign)
  #:use-module (srfi srfi-11)
  #:use-module (gcrypt mac)
  #:use-module (gcrypt package-config)
  #:use-module (gcrypt random)
  #:export (bytes->base16
            bytes->base64
            bytes->base64url
            base64->bytes
            base64url->bytes
            base16-encode
            base16-decode
            base64-encode
            base64-decode
            string-garble
            string-ungarble
            string-garble-2
            string-ungarble-2
            string-garble-3
            string-ungarble-3
            bytes-concatenate
            bytevector-slice
            hmac-sha256-hex
            hmac-sha256-bytes
            sha256-bytes
            hkdf-sha256
            hkdf-sha256-extract
            hkdf-sha256-expand
            pbkdf2-sha256
            argon2id-derive
            argon2id-available?
            random-bytes
            base16->bytes
            kdf-spec
            kdf-name
            default-kdf
            default-argon2id-kdf
            derive-key-material
            clear-kdf-cache!
            kdf-cache-statistics
            kdf-encrypt
            kdf-decrypt
            gcm-encrypt
            gcm-decrypt
            gcm-seal-raw
            gcm-open-raw
            pkcs7-pad
            pkcs7-unpad
            aes-256-cbc-encrypt
            aes-256-cbc-decrypt
            aes-256-gcm-encrypt
            aes-256-gcm-decrypt
            openssl-encrypt
            openssl-decrypt
            gcm-salt-length
            gcm-nonce-length
            gcm-tag-length
            iv-length
            kdf-salt-length
            default-argon2id-memory-kib
            default-argon2id-iterations
            default-argon2id-parallelism
            default-open-max-memory-kib
            default-open-max-iterations
            constant-time-equal?
            bwk5-available?
            libgcrypt-version
            ml-kem-768-keypair
            ml-kem-768-keypair-from-seed
            ml-kem-768-encapsulate
            ml-kem-768-decapsulate
            x25519-keypair
            x25519-encapsulate
            x25519-decapsulate
            bwk5-hybrid-keypair
            bwk5-hybrid-encapsulate
            bwk5-hybrid-decapsulate
            ml-kem-768-public-key-length
            ml-kem-768-secret-key-length
            ml-kem-768-ciphertext-length
            ml-kem-768-shared-secret-length
            ml-kem-768-seed-length
            x25519-public-key-length
            x25519-secret-key-length
            x25519-ciphertext-length
            x25519-shared-secret-length
            bwk5-hybrid-public-key-length
            bwk5-hybrid-secret-key-length
            bwk5-hybrid-ciphertext-length
            bwk5-hybrid-shared-secret-length
            call-with-error-handler
            condition-message))

;; ====== Overview ======
;;
;; This module implements, in Guile and inside this process, everything bewaking
;; used to shell out for:
;;
;;   - Base16 (hexadecimal) and Base64 encoding, which were done with `xxd' and
;;     `base64';
;;   - HMAC-SHA256, which was done with `openssl dgst';
;;   - AES-256-CBC with a PBKDF2-HMAC-SHA256 key derivation, which was done with
;;     `openssl enc -aes256 -pbkdf2'.
;;
;; No subprocess is spawned, nothing is interpolated into a shell, and payloads
;; are never passed through a command line (which could not carry NUL bytes
;; anyway).
;;
;; The AES, PBKDF2 and Argon2id primitives come from libgcrypt, the library
;; Guile already links against through guile-gcrypt, but which publishes no
;; Scheme bindings for ciphers or key derivation; they are bound here with
;; (system foreign). The encodings are plain Scheme.

;; ====== libgcrypt bindings ======

(define libgcrypt
  (dynamic-link %libgcrypt))

(define (libgcrypt-function name)
  "Return the libgcrypt symbol called @var{name}."
  (dynamic-func name libgcrypt))

(define (libgcrypt-procedure return-type name argument-types)
  "Return the libgcrypt function @var{name} as a Scheme procedure taking
   @var{argument-types} and returning @var{return-type}."
  (pointer->procedure return-type (libgcrypt-function name) argument-types))

(define (libgcrypt-procedure-or-#f return-type name argument-types)
  "Like `libgcrypt-procedure', but return #f when this libgcrypt has no such
   function, so that newer entry points can be used when available and reported
   as missing when not."
  (let ((function (catch #t
                           (lambda () (dynamic-func name libgcrypt))
                           (lambda (key . args) #f))))
    (and function (pointer->procedure return-type function argument-types))))

;; libgcrypt writes the handle it opens through a pointer to a `void *'. That
;; cell has to keep its address and its contents for as long as the handle is
;; open. Garbage-collected storage cannot promise that: once a cell is
;; reclaimed, the next call can allocate the same bytes, write its own handle
;; there, and then two open handles share one context. One of them closes the
;; other's handle, and libgcrypt reports either an unknown algorithm or a
;; closed handle. The cell therefore comes from malloc and is released with
;; free after the handle is closed.
(define libc
  (dynamic-link))

(define (libc-procedure return-type name argument-types)
  "Return the C library function @var{name} as a Scheme procedure taking
   @var{argument-types} and returning @var{return-type}."
  (pointer->procedure return-type (dynamic-func name libc) argument-types))

(define allocate-handle-cell
  (libc-procedure '* "malloc" (list size_t)))

(define release-handle-cell
  (libc-procedure void "free" (list '*)))

(define (take-handle-cell)
  "Return a pointer-sized cell libgcrypt can write a handle into. Release the
   cell with `release-handle-cell' once the handle it holds is closed."
  (allocate-handle-cell (sizeof '*)))

;; Algorithm and mode identifiers from <gcrypt.h>.
(define gcry-cipher-aes256 9)
(define gcry-cipher-mode-cbc 3)
(define gcry-cipher-mode-gcm 9)
;; GCRYCTL_FINALIZE, the command `gcry_cipher_final' is a macro for. Only the
;; documented recipes for GCM use it, so it is called explicitly for that mode.
(define gcry-ctl-finalize 5)
(define gcry-kdf-pbkdf2 34)
(define gcry-kdf-argon2 64)
(define gcry-kdf-argon2id 2)
(define gcry-md-sha256 8)

;; Parameters of the wire format produced by
;; `openssl enc -aes256 -pbkdf2 -a -A -k KEY'. OpenSSL stores an 8-byte salt in
;; a `Salted__' header, derives 32 key bytes and a 16-byte IV with
;; PBKDF2-HMAC-SHA256 over 10000 iterations, and encrypts the padded plaintext
;; with AES-256-CBC.
(define salt-length 8)
(define key-length 32)
(define iv-length 16)
(define block-length 16)
(define pbkdf2-iterations 10000)
(define openssl-header "Salted__")

(define gcry-kdf-derive
  (libgcrypt-procedure int "gcry_kdf_derive"
                       (list '* size_t int int '* size_t unsigned-long
                             size_t '*)))

(define gcry-cipher-open
  (libgcrypt-procedure int "gcry_cipher_open"
                       (list '* int int unsigned-int)))

(define gcry-cipher-setkey
  (libgcrypt-procedure int "gcry_cipher_setkey" (list '* '* size_t)))

(define gcry-cipher-setiv
  (libgcrypt-procedure int "gcry_cipher_setiv" (list '* '* size_t)))

(define gcry-cipher-encrypt
  (libgcrypt-procedure int "gcry_cipher_encrypt"
                       (list '* '* size_t '* size_t)))

(define gcry-cipher-decrypt
  (libgcrypt-procedure int "gcry_cipher_decrypt"
                       (list '* '* size_t '* size_t)))

(define gcry-cipher-close
  (libgcrypt-procedure void "gcry_cipher_close" (list '*)))

;; The AEAD entry points of the same cipher API: associated data in, tag out,
;; and a tag check that fails with GPG_ERR_CHECKSUM when the data or the
;; associated data was altered. `gcry_cipher_ctl' is the real function behind
;; the `gcry_cipher_final' macro, which GCM needs before the tag is read.
(define gcry-cipher-ctl
  (libgcrypt-procedure int "gcry_cipher_ctl" (list '* int '* size_t)))

(define gcry-cipher-authenticate
  (libgcrypt-procedure int "gcry_cipher_authenticate" (list '* '* size_t)))

(define gcry-cipher-gettag
  (libgcrypt-procedure int "gcry_cipher_gettag" (list '* '* size_t)))

(define gcry-cipher-checktag
  (libgcrypt-procedure int "gcry_cipher_checktag" (list '* '* size_t)))

;; Argon2 arrived in libgcrypt 1.11. It is *not* reachable through
;; gcry_kdf_derive, whose switch only dispatches to PBKDF2 and scrypt: the
;; stateful gcry_kdf_open / gcry_kdf_compute / gcry_kdf_final API is the one
;; that takes Argon2's memory, time and lane parameters. These bindings are
;; therefore resolved optionally: on an older libgcrypt they are #f and asking
;; for Argon2id reports that clearly instead of misbehaving.
(define gcry-kdf-open
  (libgcrypt-procedure-or-#f int "gcry_kdf_open"
                             (list '* int int '* unsigned-int '* size_t '*
                                   size_t '* size_t '* size_t)))

(define gcry-kdf-compute
  (libgcrypt-procedure-or-#f int "gcry_kdf_compute" (list '* '*)))

(define gcry-kdf-final
  (libgcrypt-procedure-or-#f int "gcry_kdf_final" (list '* size_t '*)))

(define gcry-kdf-close
  (libgcrypt-procedure-or-#f void "gcry_kdf_close" (list '*)))

(define gcry-strerror
  (libgcrypt-procedure '* "gcry_strerror" (list int)))

(define (call-with-error-handler thunk handler)
  "Call @var{thunk}, passing an ordinary error to @var{handler} as a
   @var{key} and @var{args} list.

   An asynchronous interrupt is not an ordinary error: a SIGINT arrives as
   ~(throw 'signal ...)~, and a ~(quit)~ or ~(exit)~ as ~'quit~. Those are
   rethrown untouched, so wrapping a long derivation in this helper does not
   make Ctrl-C stop working. Everything else — what ~error~ raises — is handed
   to @var{handler}, which is why the safe ~decrypt-token~-style wrappers can
   turn any failure into a value without swallowing the operator's interrupt."
  (catch #t
         thunk
         (lambda (key . args)
           (if (memq key '(signal quit))
               (apply throw key args)
               (handler key args)))))

(define (condition-message key args)
  "Best-effort human-readable text for an exception caught as @var{key} with
   @var{args}, for diagnostics that a person has to read.

   Guile reports an ~error~ through a formatting list whose leading element is
   the report port, and versions differ on whether that list arrives flat in
   @var{args} or nested inside it, so both shapes are accepted. Falls back to a
   plain string argument, then to the exception key, so a diagnostic is never
   lost."
  (define (first-string rest)
    (cond ((null? rest) #f)
          ((string? (car rest)) (car rest))
          (else (first-string (cdr rest)))))
  (define (formatting-data)
    (cond ((and (pair? args) (string? (car args))) args)
          ((and (pair? args) (eq? #f (car args))
                (pair? (cdr args)) (string? (cadr args)))
           (cdr args))
          (else
           (let loop ((rest args))
             (cond ((null? rest) #f)
                   ((and (pair? (car rest)) (string? (caar rest)))
                    (car rest))
                   (else (loop (cdr rest))))))))
  (let ((data (formatting-data)))
    (if data
        (call-with-error-handler
         (lambda ()
           (let ((template (car data)))
             (if (and (pair? (cdr data)) (list? (cadr data)))
                 (apply format #f template (cadr data))
                 (apply format #f data))))
         (lambda (key args) (first-string data)))
        (or (first-string args)
            (format #f "~a" key)))))

(define (check-libgcrypt error-code what)
  "Raise an error unless @var{error-code} reports success, describing @var{what}
   and libgcrypt's own message for the failure."
  (unless (= error-code 0)
    (error (format #f "bewaking: ~a failed: ~a"
                   what
                   (pointer->string (gcry-strerror error-code))))))

(define (call-with-libgcrypt-handle what open close body)
  "Open a libgcrypt handle and call @var{body} with it.

   @var{open} is called with the cell libgcrypt writes the handle into and
   returns libgcrypt's error code; @var{what} names the call in the error
   raised when it fails. @var{close} closes the handle, and may be #f when the
   loaded libgcrypt lacks that function.

   The handle is closed, and the cell released, exactly once: when @var{body}
   returns, and when it raises. `dynamic-wind' is the obvious way to spell
   that and is the wrong one here, because its winders run every time the
   fiber is suspended and its before thunks every time it is resumed. Under
   Fibers -- which bewaking's own test runner uses, and which any application
   that bounds work with a timeout also ends up inside -- a suspension inside
   @var{body} therefore closes the handle, and the rest of @var{body} goes on
   using a freed one. That reads as a crash, or as libgcrypt reporting an
   unknown algorithm for a handle it has already destroyed. The suspension
   need not be @var{body}'s own doing: an interrupted async, or a timeout
   watchdog marking the kernel thread, lands on the safe point at the end of
   a long libgcrypt call, which is enough. A `catch' around the body has none
   of that behaviour: it runs on the two exits that matter, and on nothing
   else.

   Abandoning a fiber mid-call is not one of those exits, so the handle and
   its cell leak; that is the price of not being able to tell a suspension
   from an exit, and it is bounded by one handle per abandoned call."
  (let ((cell (take-handle-cell)))
    (let ((error-code (open cell)))
      (unless (zero? error-code)
        (release-handle-cell cell)
        (check-libgcrypt error-code what)))
    (let ((handle (dereference-pointer cell))
          (closed? #f))
      (define (close!)
        (unless closed?
          (set! closed? #t)
          (when close (close handle))
          (release-handle-cell cell)))
      (catch #t
             (lambda ()
               (let ((result (body handle)))
                 (close!)
                 result))
             (lambda (key . args)
               (close!)
               (apply throw key args))))))

;; ====== Randomness ======

(define (bytevector-slice bytes start end)
  "Return a fresh bytevector holding the bytes of @var{bytes} from @var{start}
   up to (but not including) @var{end}."
  (let ((out (make-bytevector (- end start) 0)))
    (bytevector-copy! bytes start out 0 (- end start))
    out))

(define (bytes-concatenate . parts)
  "Return a fresh bytevector holding @var{parts} one after another."
  (let ((out (make-bytevector (apply + (map bytevector-length parts)) 0)))
    (let loop ((parts parts) (offset 0))
      (if (null? parts)
          out
          (let ((part (car parts)))
            (bytevector-copy! part 0 out offset (bytevector-length part))
            (loop (cdr parts) (+ offset (bytevector-length part))))))))

(define* (random-bytes #:optional (length salt-length))
  "Return a bytevector of @var{length} cryptographically strong random bytes."
  (gen-random-bv length))

;; ====== Base16 (hexadecimal) ======

;; Two 256-entry vectors of characters, one per nibble. A byte then costs two
;; `vector-ref's and two `string-set!'s, with no per-byte string allocation and
;; no second lookup into a two-character string; the `format'-built table this
;; replaces spent most of its time in `format' once per byte of output.
(define hex-high-digits
  (let ((table (make-vector 256 #\0)))
    (do ((i 0 (+ i 1))) ((= i 256) table)
      (vector-set! table i (string-ref "0123456789abcdef" (quotient i 16))))))

(define hex-low-digits
  (let ((table (make-vector 256 #\0)))
    (do ((i 0 (+ i 1))) ((= i 256) table)
      (vector-set! table i (string-ref "0123456789abcdef" (modulo i 16))))))

(define (bytes->base16 bytes)
  "Return the lowercase hexadecimal encoding of @var{bytes}, one byte per two
   digits."
  (let* ((length (bytevector-length bytes))
         (out (make-string (* 2 length) #\0)))
    (do ((i 0 (+ i 1))) ((= i length) out)
      (let ((byte (bytevector-u8-ref bytes i)))
        (string-set! out (* 2 i) (vector-ref hex-high-digits byte))
        (string-set! out (+ (* 2 i) 1) (vector-ref hex-low-digits byte))))))

(define (base16-encode value)
  "Return the lowercase hexadecimal encoding of the string @var{value}, one
   byte per two digits."
  (bytes->base16 (string->utf8 value)))

;; One 256-entry table from character code to digit value, built once instead of
;; the four range tests the comparison chain used to run for every digit.
(define hex-values
  (let ((table (make-vector 256 #f)))
    (do ((i 0 (+ i 1))) ((= i 10) table)
      (vector-set! table (+ 48 i) i))
    (do ((i 0 (+ i 1))) ((= i 6) table)
      (vector-set! table (+ 97 i) (+ 10 i))
      (vector-set! table (+ 65 i) (+ 10 i)))
    table))

(define (hex-digit-value character)
  "Return the value of the hexadecimal digit @var{character}, accepting both
   cases, or #f when it is not a hexadecimal digit."
  (let ((code (char->integer character)))
    (and (< code 256) (vector-ref hex-values code))))

(define (base16->bytes value)
  "Decode the hexadecimal string @var{value} into a bytevector. Upper and lower
   case digits are both accepted. Raises an error when the input has an odd
   number of digits or contains a non-hexadecimal character.

   Unlike `base16-decode` this returns the raw bytes, so it can read hexadecimal
   that stands for binary data rather than for text."
  (unless (string? value)
    (error "bewaking: base16->bytes expects a string."))
  (let ((digits (string-length value)))
    (when (odd? digits)
      (error "bewaking: malformed hexadecimal input (odd number of digits)."))
    (let* ((length (quotient digits 2))
           (bytes (make-bytevector length 0)))
      (do ((i 0 (+ i 1))) ((= i length))
        (let ((high (hex-digit-value (string-ref value (* 2 i))))
              (low (hex-digit-value (string-ref value (+ (* 2 i) 1)))))
          (unless (and high low)
            (error "bewaking: malformed hexadecimal input."))
          (bytevector-u8-set! bytes i (+ (* 16 high) low))))
      bytes)))

(define (base16-decode value)
  "Decode the hexadecimal string @var{value} into a string. Upper and lower
   case digits are both accepted. Raises an error when the input has an odd
   number of digits or contains a non-hexadecimal character."
  (utf8->string (base16->bytes value)))

;; ====== Base64 and Base64url ======
;;
;; The two encodings differ in their alphabet and in their padding, and in
;; nothing else: both take three bytes into four six-bit groups. `bytes->base64'
;; writes the standard alphabet with `+' and `/', padded with `=' to a multiple
;; of four characters, because that is what `openssl enc -a' and RFC 4648
;; Section 4 produce. `bytes->base64url' writes the URL-safe alphabet of
;; Section 5, `-' and `_' in their place, with no padding.
;;
;; BWK5's envelope body uses Base64url: four characters per three bytes is two
;; thirds of the Base16 size, and every character is an RFC 3986 unreserved
;; character and a cookie-octet, so a body never needs escaping. See
;; docs/bwk5.org, Body encoding.

(define base64-alphabet
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")

(define base64url-alphabet
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")

(define (alphabet-values alphabet)
  "Return a 256-element vector mapping the character codes of @var{alphabet} to
   their six-bit values, and every other character code to #f."
  (let ((table (make-vector 256 #f)))
    (do ((i 0 (+ i 1))) ((= i (string-length alphabet)) table)
      (vector-set! table (char->integer (string-ref alphabet i)) i))))

(define (alphabet-characters alphabet)
  "Return @var{alphabet} as a vector of characters, so encoding is a
   `vector-ref' rather than a `string-ref' into a literal string per byte."
  (let ((table (make-vector (string-length alphabet) #\A)))
    (do ((i 0 (+ i 1))) ((= i (string-length alphabet)) table)
      (vector-set! table i (string-ref alphabet i)))))

(define base64-values (alphabet-values base64-alphabet))

(define base64-characters (alphabet-characters base64-alphabet))

(define base64url-values (alphabet-values base64url-alphabet))

(define base64url-characters (alphabet-characters base64url-alphabet))

(define (bytes->six-bit-text bytes characters padding?)
  "Return @var{bytes} encoded four characters per three bytes, each drawn from
   the character vector @var{characters}. When @var{padding?} is true the last
   group is filled up to four characters with `='; when it is false that group
   is written as the two or three characters it needs."
  (let* ((length (bytevector-length bytes))
         (full (quotient length 3))
         (rest (modulo length 3))
         (tail (case rest ((0) 0) ((1) 2) (else 3)))
         (out (make-string (+ (* 4 full)
                              (if padding? (if (zero? rest) 0 4) tail))
                           #\=)))
    (do ((i 0 (+ i 1))) ((= i full))
      (let ((triple (+ (* 65536 (bytevector-u8-ref bytes (* 3 i)))
                       (* 256 (bytevector-u8-ref bytes (+ (* 3 i) 1)))
                       (bytevector-u8-ref bytes (+ (* 3 i) 2)))))
        (do ((j 0 (+ j 1))) ((= j 4))
          (string-set! out (+ (* 4 i) j)
                       (vector-ref characters
                                   (logand (ash triple (- (* 6 (- 3 j))))
                                           63))))))
    (unless (zero? rest)
      (let* ((base (* 4 full))
             (a (bytevector-u8-ref bytes (* 3 full)))
             (b (if (= rest 2) (bytevector-u8-ref bytes (+ (* 3 full) 1)) 0))
             (triple (+ (* 65536 a) (* 256 b))))
        (string-set! out base
                     (vector-ref characters
                                 (logand (ash triple -18) 63)))
        (string-set! out (+ base 1)
                     (vector-ref characters
                                 (logand (ash triple -12) 63)))
        (when (= rest 2)
          (string-set! out (+ base 2)
                       (vector-ref characters
                                   (logand (ash triple -6) 63))))))
    out))

(define (bytes->base64 bytes)
  "Return the standard, padded, single-line Base64 encoding of @var{bytes}."
  (bytes->six-bit-text bytes base64-characters #t))

(define (bytes->base64url bytes)
  "Return the unpadded Base64url encoding of @var{bytes}: RFC 4648, Section 5's
   alphabet, which is Base64's with `-' and `_' in place of `+' and `/'."
  (bytes->six-bit-text bytes base64url-characters #f))

(define (base64->bytes value)
  "Decode the Base64 string @var{value} into a bytevector. Whitespace is
   ignored, up to two trailing padding characters are accepted, and anything
   else raises an error."
  (unless (string? value)
    (error "bewaking: base64-decode expects a string."))
  (let* ((length (string-length value))
         (symbols (make-vector (+ length 4) 0))
         (padding 0)
         (saw-padding? #f)
         (count 0))
    (do ((i 0 (+ i 1))) ((= i length))
      (let ((character (string-ref value i)))
        (cond ((char-set-contains? char-set:whitespace character))
              ((char=? character #\=)
               (set! saw-padding? #t)
               (set! padding (+ padding 1)))
              (saw-padding?
               (error "bewaking: malformed base64 input (data after padding)."))
              (else
               (let ((six (vector-ref base64-values (char->integer character))))
                 (unless six
                   (error "bewaking: malformed base64 input."))
                 (vector-set! symbols count six)
                 (set! count (+ count 1)))))))
    (let ((tail (modulo count 4)))
      (unless (and (= 0 (modulo (+ count padding) 4))
                   (or (= padding 0) (= padding 1) (= padding 2))
                   (or (and (= padding 0) (= tail 0))
                       (and (= padding 1) (= tail 3))
                       (and (= padding 2) (= tail 2))))
        (error "bewaking: malformed base64 input (bad length or padding).")))
    (let* ((groups (quotient count 4))
           (tail (modulo count 4))
           (length (+ (* groups 3)
                      (cond ((= tail 3) 2)
                            ((= tail 2) 1)
                            (else 0))))
           (bytes (make-bytevector length 0)))
      (do ((g 0 (+ g 1))) ((= g groups))
        (let ((triple (+ (* 262144 (vector-ref symbols (* 4 g)))
                         (* 4096 (vector-ref symbols (+ (* 4 g) 1)))
                         (* 64 (vector-ref symbols (+ (* 4 g) 2)))
                         (vector-ref symbols (+ (* 4 g) 3)))))
          (bytevector-u8-set! bytes (* 3 g) (logand (ash triple -16) 255))
          (bytevector-u8-set! bytes (+ (* 3 g) 1) (logand (ash triple -8) 255))
          (bytevector-u8-set! bytes (+ (* 3 g) 2) (logand triple 255))))
      (when (= tail 3)
        (let ((base (* 3 groups))
              (last (vector-ref symbols (+ (* 4 groups) 2)))
              (triple (+ (* 262144 (vector-ref symbols (* 4 groups)))
                         (* 4096 (vector-ref symbols (+ (* 4 groups) 1)))
                         (* 64 (vector-ref symbols (+ (* 4 groups) 2))))))
          ;; Two output bytes use 16 of the 18 bits three symbols carry; the
          ;; two low bits of the last symbol have nowhere to go.
          (unless (zero? (logand last 3))
            (error
             "bewaking: malformed base64 input (non-zero padding bits)."))
          (bytevector-u8-set! bytes base (logand (ash triple -16) 255))
          (bytevector-u8-set! bytes (+ base 1) (logand (ash triple -8) 255))))
      (when (= tail 2)
        (let ((base (* 3 groups))
              (last (vector-ref symbols (+ (* 4 groups) 1)))
              (triple (+ (* 262144 (vector-ref symbols (* 4 groups)))
                         (* 4096 (vector-ref symbols (+ (* 4 groups) 1))))))
          ;; One output byte uses 12 of the 18 bits; the second symbol's four
          ;; low bits must be zero for the encoding to be the canonical one.
          (unless (zero? (logand last 15))
            (error
             "bewaking: malformed base64 input (non-zero padding bits)."))
          (bytevector-u8-set! bytes base (logand (ash triple -16) 255))))
      bytes)))

(define (base64-encode value)
  "Return the standard, padded, single-line Base64 encoding of the string
   @var{value}."
  (bytes->base64 (string->utf8 value)))

(define (base64-decode value)
  "Decode the Base64 string @var{value} into a string. Whitespace is ignored
   and anything that is not Base64 raises an error."
  (utf8->string (base64->bytes value)))

;; ====== Base64url ======
;;
;; The decoder below is deliberately not `base64->bytes' with flags. The
;; tolerant decoder exists because an OpenSSL blob is pasted by hand: it may
;; arrive wrapped across lines and padded. The envelope body is written by this
;; library and by nobody else, so exactly one spelling of a byte string may
;; decode. A padded body, a `+' or a `/', an embedded space and a trailing
;; character whose unused bits are not zero are all errors, which is what makes
;; a comparison of two envelopes - and the published vectors - mean something.

(define (base64url-value value index)
  "Return the six-bit value of the character of @var{value} at @var{index}, or
   raise an error when that character is not in the Base64url alphabet."
  (let ((code (char->integer (string-ref value index))))
    (or (and (< code 256) (vector-ref base64url-values code))
        (error "bewaking: malformed base64url input."))))

(define (base64url->bytes value)
  "Decode the unpadded Base64url string @var{value} into a bytevector.

   Only the canonical spelling is accepted: every character must be one of
   =A= to =Z=, =a= to =z=, =0= to =9=, =-= and =_=, there is no padding and no
   whitespace, the length must not be 1 modulo 4, and the bits a trailing
   character leaves unused must be zero. Anything else raises an error."
  (unless (string? value)
    (error "bewaking: base64url->bytes expects a string."))
  (let ((length (string-length value)))
    (when (= 1 (modulo length 4))
      (error
       "bewaking: malformed base64url input (a length of 1 modulo 4)."))
    (let* ((groups (quotient length 4))
           (tail (modulo length 4))
           (bytes (make-bytevector (+ (* 3 groups)
                                      (case tail ((0) 0) ((2) 1) (else 2)))
                                   0)))
      (do ((group 0 (+ group 1))) ((= group groups))
        (let ((triple (+ (* 262144 (base64url-value value (* 4 group)))
                         (* 4096 (base64url-value value (+ (* 4 group) 1)))
                         (* 64 (base64url-value value (+ (* 4 group) 2)))
                         (base64url-value value (+ (* 4 group) 3)))))
          (bytevector-u8-set! bytes (* 3 group) (logand (ash triple -16) 255))
          (bytevector-u8-set! bytes (+ (* 3 group) 1)
                              (logand (ash triple -8) 255))
          (bytevector-u8-set! bytes (+ (* 3 group) 2) (logand triple 255))))
      (when (= tail 3)
        (let* ((base (* 3 groups))
               (last (base64url-value value (+ (* 4 groups) 2)))
               (triple (+ (* 262144 (base64url-value value (* 4 groups)))
                          (* 4096 (base64url-value value (+ (* 4 groups) 1)))
                          (* 64 last))))
          ;; Two output bytes use 16 of the 18 bits three symbols carry; the
          ;; two low bits of the last symbol have nowhere to go.
          (unless (zero? (logand last 3))
            (error
             "bewaking: malformed base64url input (non-zero trailing bits)."))
          (bytevector-u8-set! bytes base (logand (ash triple -16) 255))
          (bytevector-u8-set! bytes (+ base 1) (logand (ash triple -8) 255))))
      (when (= tail 2)
        (let* ((base (* 3 groups))
               (last (base64url-value value (+ (* 4 groups) 1)))
               (triple (+ (* 262144 (base64url-value value (* 4 groups)))
                          (* 4096 last))))
          ;; One output byte uses 12 of the 18 bits; the second symbol's four
          ;; low bits must be zero for the encoding to be the canonical one.
          (unless (zero? (logand last 15))
            (error
             "bewaking: malformed base64url input (non-zero trailing bits)."))
          (bytevector-u8-set! bytes base (logand (ash triple -16) 255))))
      bytes)))

;; ====== Garbling ======
;;
;; Three reversible permutations the envelope pipeline composes: g1 on the
;; payload, g2 on the inner Base64 seal and g3 on the envelope body. They
;; preserve length and characters, so a stage changes how a string looks without
;; changing what fits in a cookie, a URL or a dot-separated field. They are
;; obfuscation and nothing more: the permutations are public, they add no key,
;; and the cipher is the security boundary.
;;
;; They live here, beside the encodings, because both envelope versions compose
;; them and neither may depend on the other.

(define (string-garble s)
  "Garbles a string by splitting it into two halves, reversing each half,
   and then concatenating the reversed second half with the reversed first half.
   If the string has an odd length, the first half will be shorter by one character.

   #:args
     s: The input string to garble.

   #:return
     A new string that is the garbled version of the input string.

   Example:
   (string-garble \"abcdefg\") ; Returns \"gfedcba\"
   (string-garble \"hello world\")   ; Returns \"dlrow olleh\""
  (let* ((len (string-length s))
         (mid-point (floor (/ len 2)))
         (first-half-original (substring s 0 mid-point))
         (second-half-original (substring s mid-point len))
         (first-half-reversed (string-reverse first-half-original))
         (second-half-reversed (string-reverse second-half-original)))
    (string-append second-half-reversed first-half-reversed)))

(define (string-ungarble s)
  "Ungarbeles a string that was previously garbled by the `string-garble` function.
   It reconstructs the original string by reversing the process of `string-garble`.

   Args:
     s: The garbled string to ungarble.

   Returns:
     The original string before it was garbled.

   Example:
   (string-ungarble \"gfedcba\") ; Returns \"abcdefg\"
   (string-ungarble \"dlrow olleh\")   ; Returns \"hello world\""
  (let* ((len (string-length s))
         (len-original-first-half (floor (/ len 2)))
         (len-original-second-half (- len len-original-first-half))
         (reversed-original-second-half (substring s 0
                                                   len-original-second-half))
         (reversed-original-first-half (substring s len-original-second-half
                                                  len))
         (original-second-half (string-reverse reversed-original-second-half))
         (original-first-half (string-reverse reversed-original-first-half)))
    (string-append original-first-half original-second-half)))

(define (string-garble-2 s)
  "Garbles a string in three parts: it reverses the third, first and second
   parts and concatenates them in that order. This is obfuscation, not
   encryption; it preserves length.

   #:args
     s: The input string to garble.

   #:return
     A new string with the three parts reversed and reordered."
  (let* ((n (string-length s))
         (n1 (quotient n 3))
         (n2 (quotient (- n n1) 2))
         (p1 (substring s 0 n1))
         (p2 (substring s n1 (+ n1 n2)))
         (p3 (substring s (+ n1 n2) n)))
    (string-append (string-reverse p3)
                   (string-reverse p1)
                   (string-reverse p2))))

(define (string-ungarble-2 s)
  "Reverses `string-garble-2`, restoring the three parts to their original
   order."
  (let* ((n (string-length s))
         (n1 (quotient n 3))
         (n2 (quotient (- n n1) 2))
         (n3 (- n n1 n2))
         (q1 (substring s 0 n3))
         (q2 (substring s n3 (+ n3 n1)))
         (q3 (substring s (+ n3 n1) n)))
    (string-append (string-reverse q2)
                   (string-reverse q3)
                   (string-reverse q1))))

(define (string-garble-3 s)
  "Garbles a string in four parts: it reverses the fourth, second, first and
   third parts and concatenates them in that order. This is obfuscation, not
   encryption; it preserves length.

   #:args
     s: The input string to garble.

   #:return
     A new string with the four parts reversed and reordered."
  (let* ((n (string-length s))
         (n1 (quotient n 4))
         (n2 (quotient (- n n1) 3))
         (n3 (quotient (- n n1 n2) 2))
         (p1 (substring s 0 n1))
         (p2 (substring s n1 (+ n1 n2)))
         (p3 (substring s (+ n1 n2) (+ n1 n2 n3)))
         (p4 (substring s (+ n1 n2 n3) n)))
    (string-append (string-reverse p4)
                   (string-reverse p2)
                   (string-reverse p1)
                   (string-reverse p3))))

(define (string-ungarble-3 s)
  "Reverses `string-garble-3`, restoring the four parts to their original
   order."
  (let* ((n (string-length s))
         (n1 (quotient n 4))
         (n2 (quotient (- n n1) 3))
         (n3 (quotient (- n n1 n2) 2))
         (n4 (- n n1 n2 n3))
         (q1 (substring s 0 n4))
         (q2 (substring s n4 (+ n4 n2)))
         (q3 (substring s (+ n4 n2) (+ n4 n2 n1)))
         (q4 (substring s (+ n4 n2 n1) n)))
    (string-append (string-reverse q3)
                   (string-reverse q2)
                   (string-reverse q4)
                   (string-reverse q1))))

;; ====== SHA-256 ======
;;
;; libgcrypt's one-shot digest, bound the same way as the ciphers above. A bare
;; digest has no Scheme binding in the guile-gcrypt versions this project can
;; rely on, and BWK5 needs it twice: for the recipient key fingerprint, and for
;; the HKDF salt that mixes the two KEM ciphertexts.

(define sha256-length 32)

(define gcry-md-hash-buffer
  (libgcrypt-procedure void "gcry_md_hash_buffer"
                       (list int '* '* size_t)))

(define (sha256-bytes bytes)
  "Return the 32-byte SHA-256 digest of the bytevector @var{bytes}."
  (unless (bytevector? bytes)
    (error "bewaking: sha256-bytes expects a bytevector."))
  (let ((digest (make-bytevector sha256-length 0)))
    (gcry-md-hash-buffer gcry-md-sha256
                         (bytevector->pointer digest)
                         (bytevector->pointer bytes)
                         (bytevector-length bytes))
    digest))

;; ====== HMAC-SHA256 ======

(define (constant-time-equal? left right)
  "Return #t when the string or bytevector @var{left} holds the same bytes as
   the string or bytevector @var{right}.

   Every byte of the shorter-length comparison is examined, and the differences
   are accumulated before the answer is decided, so the running time depends on
   the length only: an attacker who can time the check learns nothing about how
   many leading bytes were right. Lengths that differ answer #f at once, which
   is the one thing this cannot hide — compare fixed-length material, such as a
   PBKDF2/Argon2 digest, rather than a variable-length password."
  (let ((left-bytes (if (string? left) (string->utf8 left) left))
        (right-bytes (if (string? right) (string->utf8 right) right)))
    (unless (and (bytevector? left-bytes) (bytevector? right-bytes))
      (error
       "bewaking: constant-time-equal? compares two strings or two bytevectors."))
    (let ((length (bytevector-length left-bytes)))
      (if (not (= length (bytevector-length right-bytes)))
          #f
          (let loop ((index 0) (difference 0))
            (if (= index length)
                (zero? difference)
                (loop (+ index 1)
                      (logior difference
                              (logxor (bytevector-u8-ref left-bytes index)
                                      (bytevector-u8-ref right-bytes index))))))))))

(define (hmac-sha256-bytes key message)
  "Return the HMAC-SHA256 of the bytevector @var{message} under the bytevector
   @var{key}, as a 32-byte bytevector."
  (unless (bytevector? key)
    (error "bewaking: hmac-sha256-bytes expects a bytevector key."))
  (unless (bytevector? message)
    (error "bewaking: hmac-sha256-bytes expects a bytevector message."))
  (sign-data key message #:algorithm (mac-algorithm hmac-sha256)))

(define (hmac-sha256-digest key message)
  "Return the HMAC-SHA256 of the string @var{message} under the string
   @var{key}, as a bytevector. A #f key is treated as the empty key."
  (hmac-sha256-bytes (string->utf8 (or key ""))
                     (string->utf8 message)))

(define (hmac-sha256-hex key message)
  "Return the HMAC-SHA256 of the string @var{message} under the string
   @var{key}, as a lowercase hexadecimal string."
  (bytes->base16 (hmac-sha256-digest key message)))

;; ====== BWK5 post-quantum primitives ======
;;
;; BWK5 needs ML-KEM-768, X25519 and HKDF-SHA256. libgcrypt 1.12.4 provides
;; the KEM API; HKDF is built on the HMAC-SHA256 above, so it adds no
;; dependency. The KEM entry points are resolved optionally because an older
;; libgcrypt has no KEM symbols at all; `bwk5-available?' is the one question a
;; caller asks, and it is false before 1.12.4.
;;
;; ML-KEM and X25519 use the FIPS 203 and RFC 7748 byte strings directly. The
;; hybrid helpers concatenate ML-KEM first, as RFC 10024's X25519MLKEM768 does.

;; KEM algorithm identifiers from <gcrypt.h>.
(define gcry-kem-mlkem768 4)
(define gcry-kem-raw-x25519 31)

;; FIPS 203, ML-KEM-768.
(define ml-kem-768-public-key-length 1184)
(define ml-kem-768-secret-key-length 2400)
(define ml-kem-768-ciphertext-length 1088)
(define ml-kem-768-shared-secret-length 32)
(define ml-kem-768-seed-length 64)
;; FIPS 203's modulus q and the 1152-byte coefficient part of an
;; encapsulation key (the last 32 bytes are rho).
(define ml-kem-768-modulus 3329)
(define ml-kem-768-encapsulation-key-coefficient-bytes
  (- ml-kem-768-public-key-length ml-kem-768-shared-secret-length))

;; RFC 7748, X25519. The KEM API calls the ephemeral public key the
;; ciphertext, because that is what the recipient needs to derive the secret.
(define x25519-public-key-length 32)
(define x25519-secret-key-length 32)
(define x25519-ciphertext-length 32)
(define x25519-shared-secret-length 32)

;; BWK5-HYB's recipient public key, secret key and ciphertext are the two
;; component strings one after the other, ML-KEM first.
(define bwk5-hybrid-public-key-length
  (+ ml-kem-768-public-key-length x25519-public-key-length))
(define bwk5-hybrid-secret-key-length
  (+ ml-kem-768-secret-key-length x25519-secret-key-length))
(define bwk5-hybrid-ciphertext-length
  (+ ml-kem-768-ciphertext-length x25519-ciphertext-length))
(define bwk5-hybrid-shared-secret-length
  (+ ml-kem-768-shared-secret-length x25519-shared-secret-length))

(define gcry-kem-keypair
  (libgcrypt-procedure-or-#f int "gcry_kem_keypair"
                             (list int '* size_t '* size_t)))

(define gcry-kem-genkey
  (libgcrypt-procedure-or-#f int "gcry_kem_genkey"
                             (list int '* size_t '* size_t '* size_t)))

(define gcry-kem-encap
  (libgcrypt-procedure-or-#f int "gcry_kem_encap"
                             (list int '* size_t '* size_t '* size_t '* size_t)))

(define gcry-kem-decap
  (libgcrypt-procedure-or-#f int "gcry_kem_decap"
                             (list int '* size_t '* size_t '* size_t '* size_t)))

(define gcry-check-version
  (libgcrypt-procedure '* "gcry_check_version" (list '*)))

(define libgcrypt-version-string
  (pointer->string (gcry-check-version %null-pointer)))

(define (libgcrypt-version)
  "Return the version string of the loaded libgcrypt."
  libgcrypt-version-string)

(define (version-parts version)
  "Return the numeric components of the release @var{version}, or #f when it
   carries a pre-release suffix after a hyphen."
  (let ((parts (string-split version #\-)))
    (and (null? (cdr parts))
         (map (lambda (part) (or (string->number part) 0))
              (string-split (car parts) #\.)))))

(define (version-at-least? version minimum)
  "Return #t when @var{version} is a release at least @var{minimum}."
  (let ((left (version-parts version))
        (right (version-parts minimum)))
    (and left right
         (let loop ((left left) (right right))
           (cond ((null? right) #t)
                 ((null? left) #f)
                 ((= (car left) (car right)) (loop (cdr left) (cdr right)))
                 (else (> (car left) (car right))))))))

(define (bwk5-available?)
  "Return #t when the loaded libgcrypt provides the KEM API and is at least
   version 1.12.4, the first version with the final ML-KEM-768."
  (and gcry-kem-keypair gcry-kem-encap gcry-kem-decap
       (version-at-least? libgcrypt-version-string "1.12.4")))

(define (require-bwk5 what)
  "Raise a clear error unless BWK5's libgcrypt requirements are met."
  (unless (bwk5-available?)
    (error
     (format #f
             "bewaking: ~a needs libgcrypt 1.12.4 or newer with ML-KEM-768 and X25519 KEM support (this is ~a)."
             what libgcrypt-version-string))))

(define (check-kem-length what bytes expected)
  "Raise an error unless @var{bytes} is a bytevector of @var{expected} bytes."
  (unless (bytevector? bytes)
    (error (format #f "bewaking: ~a must be a bytevector." what)))
  (unless (= (bytevector-length bytes) expected)
    (error (format #f "bewaking: ~a must be ~a bytes, not ~a."
                   what expected (bytevector-length bytes)))))

(define (ml-kem-768-encapsulation-key-canonical? public-key)
  "Return #t when the coefficient bytes of @var{public-key} decode to 12-bit
   values below the ML-KEM modulus. FIPS 203, Section 7.2 requires this check
   before encapsulation; libgcrypt's KEM entry point does not reject a
   non-canonical key by itself."
  (let loop ((index 0))
    (if (= index ml-kem-768-encapsulation-key-coefficient-bytes)
        #t
        (let* ((b0 (bytevector-u8-ref public-key index))
               (b1 (bytevector-u8-ref public-key (+ index 1)))
               (b2 (bytevector-u8-ref public-key (+ index 2)))
               (c0 (+ b0 (* 256 (modulo b1 16))))
               (c1 (+ (quotient b1 16) (* 16 b2))))
          (and (< c0 ml-kem-768-modulus)
               (< c1 ml-kem-768-modulus)
               (loop (+ index 3)))))))

(define (all-zero-bytes? bytes)
  "Return #t when every byte of @var{bytes} is zero, without an early exit."
  (constant-time-equal? bytes
                        (make-bytevector (bytevector-length bytes) 0)))

(define (check-x25519-shared-secret shared-secret)
  "Raise an error when @var{shared-secret} is all zero."
  (when (all-zero-bytes? shared-secret)
    (error "bewaking: X25519 produced an all-zero shared secret; the public key is low order.")))

(define (ml-kem-768-keypair)
  "Return two values: a fresh ML-KEM-768 encapsulation key (1184 bytes) and
   decapsulation key (2400 bytes)."
  (require-bwk5 "ML-KEM-768 key generation")
  (let ((public-key (make-bytevector ml-kem-768-public-key-length 0))
        (secret-key (make-bytevector ml-kem-768-secret-key-length 0)))
    (check-libgcrypt
     (gcry-kem-keypair gcry-kem-mlkem768
                       (bytevector->pointer public-key)
                       ml-kem-768-public-key-length
                       (bytevector->pointer secret-key)
                       ml-kem-768-secret-key-length)
     "gcry_kem_keypair (ML-KEM-768)")
    (values public-key secret-key)))

(define (ml-kem-768-keypair-from-seed seed)
  "Return two values: the ML-KEM-768 key pair derived from the 64-byte
   @var{seed}, which is FIPS 203's @code{d || z}. This is the deterministic
   form the ACVP vectors use."
  (require-bwk5 "ML-KEM-768 key generation from a seed")
  (unless gcry-kem-genkey
    (error "bewaking: this libgcrypt has no gcry_kem_genkey; use libgcrypt 1.12.4 or newer."))
  (check-kem-length "the ML-KEM-768 seed" seed ml-kem-768-seed-length)
  (let ((public-key (make-bytevector ml-kem-768-public-key-length 0))
        (secret-key (make-bytevector ml-kem-768-secret-key-length 0)))
    (check-libgcrypt
     (gcry-kem-genkey gcry-kem-mlkem768
                      (bytevector->pointer public-key)
                      ml-kem-768-public-key-length
                      (bytevector->pointer secret-key)
                      ml-kem-768-secret-key-length
                      (bytevector->pointer seed)
                      ml-kem-768-seed-length)
     "gcry_kem_genkey (ML-KEM-768)")
    (values public-key secret-key)))

(define* (ml-kem-768-encapsulate public-key #:key random)
  "Return two values: an ML-KEM-768 ciphertext (1088 bytes) and the 32-byte
   shared secret. @var{public-key} is 1184 bytes. When @var{random} is given,
   it must be the 32-byte FIPS 203 encapsulation randomness @code{m}; this is
   what the ACVP vectors pin. Without it, libgcrypt draws fresh randomness."
  (require-bwk5 "ML-KEM-768 encapsulation")
  (check-kem-length "an ML-KEM-768 public key" public-key
                    ml-kem-768-public-key-length)
  (unless (ml-kem-768-encapsulation-key-canonical? public-key)
    (error (format #f "bewaking: the ML-KEM-768 public key is not canonical; a coefficient is not below ~a."
                   ml-kem-768-modulus)))
  (when random
    (check-kem-length "the ML-KEM-768 encapsulation randomness" random
                      ml-kem-768-shared-secret-length))
  (let ((ciphertext (make-bytevector ml-kem-768-ciphertext-length 0))
        (shared-secret (make-bytevector ml-kem-768-shared-secret-length 0)))
    (check-libgcrypt
     (gcry-kem-encap gcry-kem-mlkem768
                     (bytevector->pointer public-key)
                     ml-kem-768-public-key-length
                     (bytevector->pointer ciphertext)
                     ml-kem-768-ciphertext-length
                     (bytevector->pointer shared-secret)
                     ml-kem-768-shared-secret-length
                     (if random (bytevector->pointer random) %null-pointer)
                     (if random (bytevector-length random) 0))
     "gcry_kem_encap (ML-KEM-768)")
    (values ciphertext shared-secret)))

(define (ml-kem-768-decapsulate secret-key ciphertext)
  "Return the 32-byte ML-KEM-768 shared secret for @var{ciphertext} under
   @var{secret-key}. Both are the FIPS 203 byte strings: 2400 and 1088 bytes."
  (require-bwk5 "ML-KEM-768 decapsulation")
  (check-kem-length "an ML-KEM-768 secret key" secret-key
                    ml-kem-768-secret-key-length)
  (check-kem-length "an ML-KEM-768 ciphertext" ciphertext
                    ml-kem-768-ciphertext-length)
  (let ((shared-secret (make-bytevector ml-kem-768-shared-secret-length 0)))
    (check-libgcrypt
     (gcry-kem-decap gcry-kem-mlkem768
                     (bytevector->pointer secret-key)
                     ml-kem-768-secret-key-length
                     (bytevector->pointer ciphertext)
                     ml-kem-768-ciphertext-length
                     (bytevector->pointer shared-secret)
                     ml-kem-768-shared-secret-length
                     %null-pointer 0)
     "gcry_kem_decap (ML-KEM-768)")
    shared-secret))

(define (x25519-keypair)
  "Return two values: a fresh X25519 public key and secret key, 32 bytes each."
  (require-bwk5 "X25519 key generation")
  (let ((public-key (make-bytevector x25519-public-key-length 0))
        (secret-key (make-bytevector x25519-secret-key-length 0)))
    (check-libgcrypt
     (gcry-kem-keypair gcry-kem-raw-x25519
                       (bytevector->pointer public-key)
                       x25519-public-key-length
                       (bytevector->pointer secret-key)
                       x25519-secret-key-length)
     "gcry_kem_keypair (X25519)")
    (values public-key secret-key)))

(define (x25519-encapsulate public-key)
  "Return two values: a fresh X25519 ephemeral public key (32 bytes) and the
   32-byte shared secret. libgcrypt draws the ephemeral secret itself; its KEM
   API does not accept a caller-supplied X25519 scalar, so the RFC 7748 vector
   is checked through `x25519-decapsulate' instead."
  (require-bwk5 "X25519 encapsulation")
  (check-kem-length "an X25519 public key" public-key x25519-public-key-length)
  (let ((ciphertext (make-bytevector x25519-ciphertext-length 0))
        (shared-secret (make-bytevector x25519-shared-secret-length 0)))
    (check-libgcrypt
     (gcry-kem-encap gcry-kem-raw-x25519
                     (bytevector->pointer public-key)
                     x25519-public-key-length
                     (bytevector->pointer ciphertext)
                     x25519-ciphertext-length
                     (bytevector->pointer shared-secret)
                     x25519-shared-secret-length
                     %null-pointer 0)
     "gcry_kem_encap (X25519)")
    (check-x25519-shared-secret shared-secret)
    (values ciphertext shared-secret)))

(define (x25519-decapsulate secret-key ciphertext)
  "Return the 32-byte X25519 shared secret for the ephemeral public key
   @var{ciphertext} under @var{secret-key}."
  (require-bwk5 "X25519 decapsulation")
  (check-kem-length "an X25519 secret key" secret-key x25519-secret-key-length)
  (check-kem-length "an X25519 ephemeral public key" ciphertext
                    x25519-ciphertext-length)
  (let ((shared-secret (make-bytevector x25519-shared-secret-length 0)))
    (check-libgcrypt
     (gcry-kem-decap gcry-kem-raw-x25519
                     (bytevector->pointer secret-key)
                     x25519-secret-key-length
                     (bytevector->pointer ciphertext)
                     x25519-ciphertext-length
                     (bytevector->pointer shared-secret)
                     x25519-shared-secret-length
                     %null-pointer 0)
     "gcry_kem_decap (X25519)")
    (check-x25519-shared-secret shared-secret)
    shared-secret))

(define (bwk5-hybrid-keypair)
  "Return two values: the BWK5-HYB recipient public key (ML-KEM-768 public key
   followed by the X25519 public key) and the matching secret key."
  (let-values (((mlkem-public mlkem-secret) (ml-kem-768-keypair))
               ((x-public x-secret) (x25519-keypair)))
    (values (bytes-concatenate mlkem-public x-public)
            (bytes-concatenate mlkem-secret x-secret))))

(define* (bwk5-hybrid-encapsulate recipient-public-key #:key ml-kem-random)
  "Return two values: the BWK5-HYB ciphertext (ML-KEM-768 ciphertext followed
   by the X25519 ephemeral public key) and the 64-byte shared secret
   @code{ML-KEM || X25519}. @var{recipient-public-key} is 1216 bytes."
  (check-kem-length "a BWK5-HYB public key" recipient-public-key
                    bwk5-hybrid-public-key-length)
  (let ((mlkem-public (bytevector-slice recipient-public-key 0
                                        ml-kem-768-public-key-length))
        (x-public (bytevector-slice recipient-public-key
                                    ml-kem-768-public-key-length
                                    bwk5-hybrid-public-key-length)))
    (let-values (((mlkem-ciphertext mlkem-secret)
                  (ml-kem-768-encapsulate mlkem-public #:random ml-kem-random))
                 ((x-ciphertext x-secret) (x25519-encapsulate x-public)))
      (values (bytes-concatenate mlkem-ciphertext x-ciphertext)
              (bytes-concatenate mlkem-secret x-secret)))))

(define (bwk5-hybrid-decapsulate recipient-secret-key ciphertext)
  "Return the 64-byte BWK5-HYB shared secret @code{ML-KEM || X25519} for
   @var{ciphertext} under @var{recipient-secret-key}. The keys are 2432 and
   1120 bytes."
  (check-kem-length "a BWK5-HYB secret key" recipient-secret-key
                    bwk5-hybrid-secret-key-length)
  (check-kem-length "a BWK5-HYB ciphertext" ciphertext
                    bwk5-hybrid-ciphertext-length)
  (let* ((mlkem-secret (bytevector-slice recipient-secret-key 0
                                         ml-kem-768-secret-key-length))
         (x-secret (bytevector-slice recipient-secret-key
                                     ml-kem-768-secret-key-length
                                     bwk5-hybrid-secret-key-length))
         (mlkem-ciphertext (bytevector-slice ciphertext 0
                                             ml-kem-768-ciphertext-length))
         (x-ciphertext (bytevector-slice ciphertext
                                         ml-kem-768-ciphertext-length
                                         bwk5-hybrid-ciphertext-length)))
    (bytes-concatenate (ml-kem-768-decapsulate mlkem-secret mlkem-ciphertext)
                       (x25519-decapsulate x-secret x-ciphertext))))

;; ====== HKDF-SHA256 ======

;; `sha256-length' is defined once, above, in the SHA-256 section.
(define hkdf-max-length (* 255 sha256-length))

(define (hkdf-sha256-extract salt ikm)
  "Return the 32-byte pseudorandom key from HKDF-Extract with SHA-256.
   @var{salt} and @var{ikm} are bytevectors; an empty salt becomes 32 zero
   bytes, as RFC 5869 specifies."
  (unless (bytevector? salt)
    (error "bewaking: hkdf-sha256-extract expects a bytevector salt."))
  (unless (bytevector? ikm)
    (error "bewaking: hkdf-sha256-extract expects a bytevector input key."))
  (hmac-sha256-bytes (if (zero? (bytevector-length salt))
                         (make-bytevector sha256-length 0)
                         salt)
                     ikm))

(define (hkdf-sha256-expand prk info length)
  "Return @var{length} bytes from HKDF-Expand with SHA-256. @var{prk} is the
   32-byte key from `hkdf-sha256-extract'; @var{info} is a bytevector or #f;
   @var{length} is at most 255 * 32 bytes."
  (check-kem-length "an HKDF-SHA256 pseudorandom key" prk sha256-length)
  (when info
    (unless (bytevector? info)
      (error "bewaking: hkdf-sha256-expand expects a bytevector info or #f.")))
  (unless (and (integer? length) (>= length 0) (<= length hkdf-max-length))
    (error
     (format #f
             "bewaking: HKDF-SHA256 can produce between 0 and ~a bytes, not ~a."
             hkdf-max-length length)))
  (let ((info (or info (make-bytevector 0 0))))
    (let loop ((previous (make-bytevector 0 0))
               (counter 1)
               (remaining length)
               (parts '()))
      (if (zero? remaining)
          (apply bytes-concatenate (reverse parts))
          (let* ((counter-byte (make-bytevector 1 0))
                 (block (begin
                          (bytevector-u8-set! counter-byte 0 counter)
                          (hmac-sha256-bytes
                           prk
                           (bytes-concatenate previous info counter-byte))))
                 (take (min sha256-length remaining)))
            (loop block
                  (+ counter 1)
                  (- remaining take)
                  (cons (bytevector-slice block 0 take) parts)))))))

(define (hkdf-sha256 ikm salt info length)
  "Derive @var{length} bytes from @var{ikm} with HKDF-SHA256 (RFC 5869).
   @var{salt} is a bytevector; @var{info} is a bytevector or #f."
  (unless (bytevector? ikm)
    (error "bewaking: hkdf-sha256 expects a bytevector input key."))
  (unless (bytevector? salt)
    (error "bewaking: hkdf-sha256 expects a bytevector salt."))
  (hkdf-sha256-expand (hkdf-sha256-extract salt ikm) info length))

;; ====== AES-256-CBC ======

(define (pkcs7-pad bytes)
  "Return @var{bytes} padded to a multiple of the AES block size with PKCS#7
   padding (always at least one byte)."
  (let* ((length (bytevector-length bytes))
         (padding (- block-length (modulo length block-length)))
         (out (make-bytevector (+ length padding) padding)))
    (bytevector-copy! bytes 0 out 0 length)
    out))

(define (pkcs7-unpad bytes)
  "Return @var{bytes} with its PKCS#7 padding removed. Raises an error when the
   length or the padding itself is invalid, which is how a wrong key is
   reported."
  (let* ((length (bytevector-length bytes))
         (padding (if (zero? length) 0 (bytevector-u8-ref bytes (- length 1)))))
    (unless (and (> length 0)
                 (= 0 (modulo length block-length))
                 (> padding 0)
                 (<= padding block-length)
                 (<= padding length))
      (error "bewaking: decryption failed (malformed padding)."))
    (do ((i (- length padding) (+ i 1))) ((= i length))
      (unless (= (bytevector-u8-ref bytes i) padding)
        (error "bewaking: decryption failed (malformed padding).")))
    (bytevector-slice bytes 0 (- length padding))))

(define (call-with-aes-256-cbc key iv proc)
  "Call @var{proc} with an AES-256-CBC cipher handle keyed by @var{key} and
   initialised with @var{iv}, always closing the handle afterwards."
  (let ((key-bytes key)
        (iv-bytes iv))
    (call-with-libgcrypt-handle
     "gcry_cipher_open"
     (lambda (cell)
       (gcry-cipher-open cell gcry-cipher-aes256 gcry-cipher-mode-cbc 0))
     gcry-cipher-close
     (lambda (handle)
       (check-libgcrypt
        (gcry-cipher-setkey handle (bytevector->pointer key-bytes)
                            (bytevector-length key-bytes))
        "gcry_cipher_setkey")
       (check-libgcrypt
        (gcry-cipher-setiv handle (bytevector->pointer iv-bytes)
                           (bytevector-length iv-bytes))
        "gcry_cipher_setiv")
       (proc handle)))))

(define (aes-256-cbc-encrypt key iv plaintext)
  "Encrypt the bytevector @var{plaintext} under @var{key} (32 bytes) and
   @var{iv} (16 bytes), returning a bytevector whose length is a multiple of
   the AES block size. @var{plaintext} must already be padded."
  (let* ((length (bytevector-length plaintext))
         (out (make-bytevector length 0)))
    (unless (= 0 (modulo length block-length))
      (error "bewaking: AES input must be a multiple of the block size."))
    (call-with-aes-256-cbc
     key iv
     (lambda (handle)
       (check-libgcrypt (gcry-cipher-encrypt handle (bytevector->pointer out)
                                             length
                                             (bytevector->pointer plaintext)
                                             length)
                        "gcry_cipher_encrypt")
       out))))

(define (aes-256-cbc-decrypt key iv ciphertext)
  "Decrypt the bytevector @var{ciphertext} under @var{key} (32 bytes) and
   @var{iv} (16 bytes), returning the still-padded plaintext bytevector."
  (let* ((length (bytevector-length ciphertext))
         (out (make-bytevector length 0)))
    (unless (= 0 (modulo length block-length))
      (error "bewaking: AES input must be a multiple of the block size."))
    (call-with-aes-256-cbc
     key iv
     (lambda (handle)
       (check-libgcrypt (gcry-cipher-decrypt handle (bytevector->pointer out)
                                             length
                                             (bytevector->pointer ciphertext)
                                             length)
                        "gcry_cipher_decrypt")
       out))))

;; ====== AES-256-GCM ======
;;
;; GCM is a stream mode with a built-in authentication tag: the ciphertext
;; cannot be altered without the tag failing, and associated data is covered by
;; the tag while travelling in the clear. That makes it a better fit for a
;; sealed envelope than CBC plus a separate HMAC, because there is one key, one
;; operation, and no way to forget the integrity check.

(define gcm-nonce-length
  12)

(define gcm-tag-length
  16)

;; A GCM nonce must be the same length when opening as when sealing, and 12
;; random bytes is the one size the BWK5 format defines. libgcrypt will accept
;; other IV lengths and derive J0 for them, so a short nonce is a legal cipher
;; call with a much smaller space: the length is checked here, before the cipher
;; opens, rather than left to the caller's discipline.
(define (check-gcm-nonce nonce)
  "Raise an error unless @var{nonce} is a @code{gcm-nonce-length}-byte
   bytevector."
  (unless (and (bytevector? nonce)
               (= (bytevector-length nonce) gcm-nonce-length))
    (error
     (format #f
             "bewaking: a GCM nonce must be ~a bytes, not ~a."
             gcm-nonce-length
             (if (bytevector? nonce)
                 (bytevector-length nonce)
                 "a non-bytevector")))))

(define (call-with-aes-256-gcm key nonce proc)
  "Call @var{proc} with an AES-256-GCM cipher handle keyed by @var{key} and
   initialised with the 12-byte @var{nonce}, always closing the handle
   afterwards."
  (check-gcm-nonce nonce)
  (let ((key-bytes key)
        (nonce-bytes nonce))
    (call-with-libgcrypt-handle
     "gcry_cipher_open (GCM)"
     (lambda (cell)
       (gcry-cipher-open cell gcry-cipher-aes256 gcry-cipher-mode-gcm 0))
     gcry-cipher-close
     (lambda (handle)
       (check-libgcrypt
        (gcry-cipher-setkey handle (bytevector->pointer key-bytes)
                            (bytevector-length key-bytes))
        "gcry_cipher_setkey (GCM)")
       (check-libgcrypt
        (gcry-cipher-setiv handle (bytevector->pointer nonce-bytes)
                           (bytevector-length nonce-bytes))
        "gcry_cipher_setiv (GCM)")
       (proc handle)))))

(define (gcm-authenticate! handle associated-data)
  "Feed @var{associated-data} to an open GCM @var{handle} as data that is
   authenticated but not encrypted. A #f or empty bytevector authenticates
   nothing."
  (let ((length (if associated-data
                    (bytevector-length associated-data)
                    0)))
    (when (> length 0)
      (check-libgcrypt (gcry-cipher-authenticate
                        handle (bytevector->pointer associated-data) length)
                       "gcry_cipher_authenticate"))))

(define (gcm-finalize! handle)
  "Tell an open GCM @var{handle} that no more data will be supplied, which is
   required before its tag can be read or checked."
  (check-libgcrypt (gcry-cipher-ctl handle gcry-ctl-finalize %null-pointer 0)
                   "gcry_cipher_ctl (GCM finalize)"))

(define (aes-256-gcm-encrypt key nonce plaintext associated-data)
  "Encrypt the bytevector @var{plaintext} under the 32-byte @var{key} and the
   12-byte @var{nonce}, returning @var{plaintext}'s length in ciphertext
   followed by the 16-byte authentication tag. @var{associated-data} is
   authenticated by that tag but not encrypted; it may be #f."
  (let* ((length (bytevector-length plaintext))
         (out (make-bytevector length 0))
         (tag (make-bytevector gcm-tag-length 0)))
    (call-with-aes-256-gcm
     key nonce
     (lambda (handle)
       (gcm-authenticate! handle associated-data)
       (when (> length 0)
         (check-libgcrypt (gcry-cipher-encrypt handle (bytevector->pointer out)
                                               length
                                               (bytevector->pointer plaintext)
                                               length)
                          "gcry_cipher_encrypt (GCM)"))
       (gcm-finalize! handle)
       (check-libgcrypt (gcry-cipher-gettag handle (bytevector->pointer tag)
                                            gcm-tag-length)
                        "gcry_cipher_gettag")))
    (bytes-concatenate out tag)))

(define (aes-256-gcm-decrypt key nonce ciphertext associated-data)
  "Decrypt @var{ciphertext} (ciphertext followed by its 16-byte tag, as
   `aes-256-gcm-encrypt' returns it) under the 32-byte @var{key} and the 12-byte
   @var{nonce}, returning the plaintext bytevector. @var{associated-data} must
   be the same data that was authenticated when encrypting.

   Raises an error when the tag does not match, which is what a wrong key, a
   wrong nonce, altered ciphertext or altered associated data all look like."
  (let* ((length (bytevector-length ciphertext))
         (body-length (- length gcm-tag-length)))
    (unless (>= body-length 0)
      (error
       (format #f
               "bewaking: a GCM ciphertext carries a ~a-byte tag, so it is at least that long."
               gcm-tag-length)))
    (let* ((out (make-bytevector body-length 0))
           (tag (bytevector-slice ciphertext body-length length)))
      (call-with-aes-256-gcm
       key nonce
       (lambda (handle)
         (gcm-authenticate! handle associated-data)
         (when (> body-length 0)
           (check-libgcrypt (gcry-cipher-decrypt
                             handle (bytevector->pointer out) body-length
                             (bytevector->pointer ciphertext) body-length)
                            "gcry_cipher_decrypt (GCM)"))
         (gcm-finalize! handle)
         (unless (= 0 (gcry-cipher-checktag handle (bytevector->pointer tag)
                                            gcm-tag-length))
           (error
            "bewaking: GCM authentication failed. The data was tampered with or the wrong key was used."))))
      out)))

;; ====== Key derivation ======
;;
;; Two key-derivation functions can turn a passphrase into AES key material:
;;
;;   - PBKDF2-HMAC-SHA256 over 10000 iterations, which is exactly what
;;     `openssl enc -aes256 -pbkdf2' uses. It is the default, and the only one
;;     the OpenSSL-compatible format can express, because that format records
;;     no derivation parameters;
;;   - Argon2id, which is memory-hard. libgcrypt 1.11 and newer provide it, and
;;     the parameters used are recorded inside the sealed payload itself.
;;
;; Either way the derivation produces 32 key bytes followed by the 16-byte CBC
;; IV, and the sealed payload is self-describing: `kdf-decrypt' reads the KDF
;; and its parameters back from the bytes it was given, so opening never needs
;; to be told what sealing used, and existing PBKDF2 payloads keep opening.
;;
;; A KDF is described by a symbol or by an alist, so callers can pick parameters
;; without a keyword per parameter:
;;
;;   'pbkdf2                     ; the default
;;   'argon2id                   ; Argon2id with the defaults below
;;   '((kdf . argon2id)
;;     (memory-kib . 262144)     ; 256 MiB
;;     (iterations . 4)          ; passes
;;     (parallelism . 1))        ; lanes

(define default-kdf
  'pbkdf2)

(define default-argon2id-memory-kib
  65536)

(define default-argon2id-iterations
  3)

(define default-argon2id-parallelism
  1)

(define default-argon2id-kdf
  (list (cons 'kdf 'argon2id)
        (cons 'memory-kib default-argon2id-memory-kib)
        (cons 'iterations default-argon2id-iterations)
        (cons 'parallelism default-argon2id-parallelism)))

;; The cost a *reader* will pay for a derivation it did not choose.
;;
;; The Argon2id parameters travel inside the sealed body, and the body's key is
;; derived from them *before* the authentication tag can be checked. Whoever
;; writes the body therefore picks the receiver's work, and a body that is about
;; to be refused still costs what it asks for. Without a ceiling of its own, a
;; reader would be honouring values up to `max-argon2id-memory-kib' (4 GiB) and
;; `max-argon2id-iterations' (four billion passes) on demand.
;;
;; These two bounds are what opening accepts by default, and callers that need
;; more pass `#:max-memory-kib' / `#:max-iterations' explicitly. The memory
;; bound is the 64 MiB bewaking itself seals with by default: a reader pays a
;; body's recorded cost before the tag can prove the body genuine, so an
;; untrusted body is never allowed more memory than one of ours. A deployment
;; that seals a stronger cost raises the reader's ceiling to match.
(define default-open-max-memory-kib
  65536)

(define default-open-max-iterations
  16)

;; 4 GiB is far past any interactive cost, so this bound only catches a
;; mistyped parameter before it tries to allocate the machine's memory.
(define max-argon2id-memory-kib
  4194304)

;; RFC 9106 caps the lane count at 2^24 - 1, as does libgcrypt.
(define max-argon2id-parallelism
  16777215)

(define max-argon2id-iterations
  4294967295)

(define argon2id-salt-length
  16)

;; libgcrypt's KDF parameter array holds `unsigned long' values. Guile's FFI
;; marshals that type but cannot report its width, so it is taken from the
;; pointer width, which matches `long' on every platform Guile targets (ILP32
;; and LP64); `argon2id-derive' refuses to run where they disagree.
(define unsigned-long-bytes
  (sizeof '*))

(define (unsigned-integer->u32-bytes value)
  "Return the four big-endian bytes of @var{value}, which must fit in 32 bits."
  (let ((bytes (make-bytevector 4 0)))
    (bytevector-uint-set! bytes 0 value (endianness big) 4)
    bytes))

(define (u32-bytes->unsigned-integer bytes offset)
  "Return the 32-bit big-endian integer stored at @var{offset} in @var{bytes}."
  (bytevector-uint-ref bytes offset (endianness big) 4))

(define (argon2id-available?)
  "Return #t when the loaded libgcrypt provides Argon2 (1.11 or newer)."
  (and gcry-kdf-open gcry-kdf-compute gcry-kdf-final #t))

(define (validate-argon2id-parameters memory-kib iterations parallelism)
  "Raise an error unless the Argon2id parameters are usable: a memory cost of
   at least 8 KiB per lane (RFC 9106), at least one pass, at least one lane, and
   values that fit the four bytes each parameter occupies in a sealed payload."
  (unless (and (integer? parallelism)
               (>= parallelism 1)
               (<= parallelism max-argon2id-parallelism))
    (error
     (format #f
             "bewaking: the Argon2id 'parallelism' must be an integer between 1 and ~a."
             max-argon2id-parallelism)))
  (unless (and (integer? memory-kib)
               (>= memory-kib (* 8 parallelism))
               (<= memory-kib max-argon2id-memory-kib))
    (error
     (format #f
             "bewaking: the Argon2id 'memory-kib' must be an integer between ~a (8 KiB per lane) and ~a."
             (* 8 parallelism) max-argon2id-memory-kib)))
  (unless (and (integer? iterations)
               (>= iterations 1)
               (<= iterations max-argon2id-iterations))
    (error
     (format #f
             "bewaking: the Argon2id 'iterations' must be an integer between 1 and ~a."
             max-argon2id-iterations))))

(define (check-open-cost memory-kib iterations max-memory-kib max-iterations)
  "Raise an error when a recorded Argon2id cost is above what this reader will
   pay.

   The body says how expensive its own key derivation is, and the tag that would
   prove the body genuine can only be checked once that derivation has run. So
   the cost is checked first, against the reader's ceiling, and refused rather
   than spent."
  (unless (and (integer? memory-kib) (<= memory-kib max-memory-kib)
               (integer? iterations) (<= iterations max-iterations))
    (error
     (format #f
             "bewaking: the sealed data records an Argon2id cost of ~a KiB and ~a passes, above the ~a KiB and ~a passes this reader accepts."
             memory-kib iterations max-memory-kib max-iterations))))

(define* (argon2id-derive password salt length
                          #:key (memory-kib default-argon2id-memory-kib)
                                (iterations default-argon2id-iterations)
                                (parallelism default-argon2id-parallelism)
                                secret associated-data)
  "Derive @var{length} bytes from the string @var{password} and bytevector
   @var{salt} with Argon2id, version 1.3 (19), as specified by RFC 9106.

   #:key memory-kib:  memory cost, in kibibytes (default 65536, i.e. 64 MiB).
   #:key iterations:  time cost, i.e. number of passes (default 3).
   #:key parallelism: number of lanes (default 1).
   #:key secret:      optional bytevector used as Argon2's secret value, called
                      K in RFC 9106. Bewaking's own sealing does not use it, so
                      that the sealed data can be opened with the passphrase
                      alone; it is accepted because a caller with a second key
                      may want it.
   #:key associated-data: optional bytevector used as Argon2's associated data,
                      called X in RFC 9106.

   Raises an error when libgcrypt has no Argon2 support, when the parameters are
   out of range, or when the platform's `unsigned long' does not match the
   pointer width the parameter array is built from.

   #:example
     ;; The Argon2id vector of RFC 9106, Section 5.3.
     (argon2id-derive (make-string 32 (integer->char 1))
                      (make-bytevector 16 2) 32
                      #:memory-kib 32 #:iterations 3 #:parallelism 4
                      #:secret (make-bytevector 8 3)
                      #:associated-data (make-bytevector 12 4))"
  (unless (argon2id-available?)
    (error
     "bewaking: this libgcrypt has no Argon2 support (1.11 or newer is required)."))
  (unless (memv unsigned-long-bytes '(4 8))
    (error
     "bewaking: cannot lay out libgcrypt's Argon2 parameter array on this platform."))
  (for-each (lambda (entry)
              (let ((name (car entry))
                    (value (cdr entry)))
                (unless (or (not value) (bytevector? value))
                  (error
                   (format #f "bewaking: '~a' must be a bytevector." name)))))
            (list (cons 'secret secret)
                  (cons 'associated-data associated-data)))
  (validate-argon2id-parameters memory-kib iterations parallelism)
  (let* ((password-bytes (string->utf8 password))
         (parameters (list length iterations memory-kib parallelism))
         (param-bytes (make-bytevector (* 4 unsigned-long-bytes) 0))
         (out (make-bytevector length 0)))
    (do ((i 0 (+ i 1))) ((= i 4))
      (bytevector-uint-set! param-bytes (* i unsigned-long-bytes)
                            (list-ref parameters i)
                            (native-endianness) unsigned-long-bytes))
    (call-with-libgcrypt-handle
     "gcry_kdf_open (Argon2id)"
     (lambda (cell)
       (gcry-kdf-open cell gcry-kdf-argon2 gcry-kdf-argon2id
                      (bytevector->pointer param-bytes) 4
                      (bytevector->pointer password-bytes)
                      (bytevector-length password-bytes)
                      (bytevector->pointer salt) (bytevector-length salt)
                      (if secret (bytevector->pointer secret) %null-pointer)
                      (if secret (bytevector-length secret) 0)
                      (if associated-data
                          (bytevector->pointer associated-data)
                          %null-pointer)
                      (if associated-data
                          (bytevector-length associated-data)
                          0)))
     gcry-kdf-close
     (lambda (handle)
       (check-libgcrypt (gcry-kdf-compute handle %null-pointer)
                        "gcry_kdf_compute (Argon2id)")
       (check-libgcrypt (gcry-kdf-final handle length
                                        (bytevector->pointer out))
                        "gcry_kdf_final (Argon2id)")))
    out))

(define (kdf-spec kdf)
  "Normalize a key-derivation specification into a complete alist.

   @var{kdf} may be the symbol ~pbkdf2~ (the default), the symbol ~argon2id~,
   or an alist whose ~kdf~ entry names the function and whose remaining entries
   are its parameters, as in ~'((kdf . argon2id) (memory-kib . 262144))~.
   Missing parameters are filled in with the defaults, so the result can be
   handed straight to `kdf-encrypt'. Raises an error for an unknown KDF or an
   out-of-range parameter."
  (let ((alist (cond ((symbol? kdf) (list (cons 'kdf kdf)))
                     ((and (list? kdf) (assoc-ref kdf 'kdf)) kdf)
                     (else (error
                            "bewaking: a KDF must be a symbol or an alist with a 'kdf' entry.")))))
    (let ((name (assoc-ref alist 'kdf)))
      (case name
        ((pbkdf2)
         (let ((iterations (or (assoc-ref alist 'iterations) pbkdf2-iterations)))
           ;; The OpenSSL wire format records no parameters, so an iteration
           ;; count other than the standard one could not be read back.
           (unless (equal? iterations pbkdf2-iterations)
             (error
              (format #f
                      "bewaking: pbkdf2 has a fixed cost of ~a iterations; the OpenSSL format cannot record another."
                      pbkdf2-iterations)))
           (list (cons 'kdf 'pbkdf2) (cons 'iterations pbkdf2-iterations))))
        ((argon2id)
         (let* ((spec (list (cons 'kdf 'argon2id)
                            (cons 'memory-kib
                                  (or (assoc-ref alist 'memory-kib)
                                      default-argon2id-memory-kib))
                            (cons 'iterations
                                  (or (assoc-ref alist 'iterations)
                                      default-argon2id-iterations))
                            (cons 'parallelism
                                  (or (assoc-ref alist 'parallelism)
                                      default-argon2id-parallelism)))))
           (validate-argon2id-parameters (assoc-ref spec 'memory-kib)
                                         (assoc-ref spec 'iterations)
                                         (assoc-ref spec 'parallelism))
           spec))
        (else
         (error
          (format #f
                  "bewaking: unknown key-derivation function '~a' (use pbkdf2 or argon2id)."
                  name)))))))

(define (kdf-name kdf)
  "Return the name of the key-derivation function named by @var{kdf}."
  (assoc-ref (kdf-spec kdf) 'kdf))

(define (kdf-salt-length kdf)
  "Return the salt length, in bytes, that the derivation named by @var{kdf} uses
   inside a sealed payload: 8 for the OpenSSL-compatible PBKDF2 layout, 16 for
   Argon2id. Callers that supply their own salt need this to size it."
  (case (kdf-name kdf)
    ((argon2id) argon2id-salt-length)
    (else salt-length)))

(define* (pbkdf2-sha256 password salt length #:key (iterations pbkdf2-iterations))
  "Derive @var{length} bytes from the string @var{password} and bytevector
   @var{salt} using PBKDF2-HMAC-SHA256 over @var{iterations} iterations."
  (let* ((password-bytes (string->utf8 password))
         (out (make-bytevector length 0)))
    (check-libgcrypt
     (gcry-kdf-derive (bytevector->pointer password-bytes)
                      (bytevector-length password-bytes)
                      gcry-kdf-pbkdf2 gcry-md-sha256
                      (bytevector->pointer salt) (bytevector-length salt)
                      iterations length (bytevector->pointer out))
     "gcry_kdf_derive")
    out))

;; ====== Derived-key cache ======
;;
;; Both envelope layers derive an AES key with a deliberately expensive KDF,
;; and a session token is opened on every request: the same token, the same
;; salt, the same 10 000 PBKDF2 iterations, again and again. `derive-key-and-iv'
;; and `derive-key-material' therefore keep their last results in a small
;; fixed-size cache, keyed on the derivation's inputs: a SHA-256 over the KDF,
;; its parameters, the requested length, the key's length, the key and the salt.
;; The key's length is part of the index so that bytes cannot be moved across
;; the key/salt boundary to make two derivations share one entry.
;;
;; The cache is bounded, so an attacker cannot grow it; an evicted entry is
;; zeroed, so old key material does not linger; and `clear-kdf-cache!' drops
;; everything when a key is retired. It is not locked: a lock held across the
;; derivation would serialise every fiber and Guile's mutexes are not
;; fiber-aware. The only race it admits is an entry evicted between lookup and
;; copy, which shows up as a failed open or an envelope nothing opens — loud,
;; never a silent acceptance.
;;
;; Password hashing does not use this cache. `(bewaking password)' calls
;; `argon2id-derive' directly, because a stored hash is verified once and
;; keeping a password-derived key in a process-wide table is not a trade worth
;; making.

(define kdf-cache-capacity
  128)

(define kdf-cache
  (make-vector kdf-cache-capacity #f))

(define kdf-cache-hits
  0)

(define kdf-cache-misses
  0)

(define pbkdf2-cache-spec
  (list (cons 'kdf 'pbkdf2) (cons 'iterations pbkdf2-iterations)))

(define (zeroize-bytevector! bytes)
  "Overwrite every byte of @var{bytes} with zero, and return @var{bytes}."
  (do ((index 0 (+ index 1))) ((= index (bytevector-length bytes)) bytes)
    (bytevector-u8-set! bytes index 0)))

(define (kdf-cache-tag spec)
  "Return the byte string that names the derivation in @var{spec}, so two
   entries that would derive different key material cannot collide."
  (case (assoc-ref spec 'kdf)
    ((pbkdf2)
     (bytes-concatenate
      (string->utf8 "bewaking/kdf/pbkdf2/v1")
      (unsigned-integer->u32-bytes (assoc-ref spec 'iterations))))
    ((argon2id)
     (bytes-concatenate
      (string->utf8 "bewaking/kdf/argon2id/v1")
      (unsigned-integer->u32-bytes (assoc-ref spec 'memory-kib))
      (unsigned-integer->u32-bytes (assoc-ref spec 'iterations))
      (unsigned-integer->u32-bytes (assoc-ref spec 'parallelism))))
    (else
     (error "bewaking: cannot cache a derivation that has no tag."))))

(define (kdf-cache-digest spec key salt length)
  "Return the 32-byte cache index for deriving @var{length} bytes from
   @var{key} and @var{salt} under @var{spec}.

   The key's length is part of the index. The derivations do not all use one
   salt length -- PBKDF2 has an 8-byte salt in the inner seal and a 16-byte one
   outside -- so without it, bytes moved across the key/salt boundary would
   name one entry for two different derivations."
  (let ((key-bytes (string->utf8 key)))
    (sha256-bytes
     (bytes-concatenate (kdf-cache-tag spec)
                        (unsigned-integer->u32-bytes length)
                        (unsigned-integer->u32-bytes
                         (bytevector-length key-bytes))
                        key-bytes
                        salt))))

(define (kdf-cache-slot cache digest)
  "Return the slot of @var{cache} that @var{digest} belongs in."
  (modulo (bytevector-u32-ref digest 0 (endianness big))
          (vector-length cache)))

(define (kdf-cache-entry cache digest)
  "Return the material @var{cache} holds for @var{digest}, or #f."
  (let ((entry (vector-ref cache (kdf-cache-slot cache digest))))
    (and entry
         (constant-time-equal? (car entry) digest)
         (cdr entry))))

(define (kdf-cache-store! cache digest material)
  "Keep a copy of @var{material} in @var{cache} under @var{digest}, zeroing
   whatever it replaces."
  (let* ((slot (kdf-cache-slot cache digest))
         (entry (vector-ref cache slot)))
    (when entry
      (zeroize-bytevector! (cdr entry)))
    (vector-set! cache slot (cons digest (bytevector-copy material)))))

(define (cached-derivation-with cache spec key salt length derive)
  "Return the derivation for @var{spec}, @var{key}, @var{salt} and
   @var{length} from @var{cache}, calling the thunk @var{derive} only on a miss.

   The answer is always a fresh bytevector, so a caller cannot alter the entry
   the next caller will receive. The cache is a parameter only so the tests can
   hand in one of their own; callers use `derive-key-material'."
  (let* ((digest (kdf-cache-digest spec key salt length))
         (material (kdf-cache-entry cache digest)))
    (if material
        (begin
          (set! kdf-cache-hits (+ kdf-cache-hits 1))
          (bytevector-copy material))
        (let ((derived (derive)))
          (set! kdf-cache-misses (+ kdf-cache-misses 1))
          (kdf-cache-store! cache digest derived)
          (bytevector-copy derived)))))

(define (cached-derivation spec key salt length derive)
  "Return the derivation for @var{spec}, @var{key}, @var{salt} and
   @var{length}, from the process-wide derived-key cache."
  (cached-derivation-with kdf-cache spec key salt length derive))

(define (clear-kdf-cache!)
  "Drop every cached derivation and reset its counters.

   Call this when a key is retired. An entry is keyed on the key and the salt,
   so a rotated key never reuses an old entry, but zeroing material that is no
   longer needed is still the right habit."
  (do ((slot 0 (+ slot 1))) ((= slot kdf-cache-capacity))
    (let ((entry (vector-ref kdf-cache slot)))
      (when entry
        (zeroize-bytevector! (cdr entry)))))
  (vector-fill! kdf-cache #f)
  (set! kdf-cache-hits 0)
  (set! kdf-cache-misses 0))

(define (kdf-cache-statistics)
  "Return an alist describing the derived-key cache: @code{capacity},
   @code{entries}, @code{hits} and @code{misses}.

   A hit is a derivation answered from the cache. Watching the counts is how a
   deployment sees that its request path reuses one token's key, and the tests
   use them to pin the cache's bounds. The counters are process-wide and not
   locked, so under concurrent derivations they are approximate; the material
   is not, because an entry is only used when its full 32-byte index matches and
   every answer is a copy."
  (let ((entries 0))
    (do ((slot 0 (+ slot 1))) ((= slot kdf-cache-capacity))
      (when (vector-ref kdf-cache slot)
        (set! entries (+ entries 1))))
    (list (cons 'capacity kdf-cache-capacity)
          (cons 'entries entries)
          (cons 'hits kdf-cache-hits)
          (cons 'misses kdf-cache-misses))))

(define (derive-key-and-iv password salt)
  "Return two values: the 32-byte AES-256 key and the 16-byte CBC IV derived
   from the string @var{password} and bytevector @var{salt}, exactly as OpenSSL
   does for `openssl enc -aes256 -pbkdf2'."
  (let ((material
         (cached-derivation
          pbkdf2-cache-spec password salt (+ key-length iv-length)
          (lambda ()
            (pbkdf2-sha256 password salt (+ key-length iv-length))))))
    (values (bytevector-slice material 0 key-length)
            (bytevector-slice material key-length (+ key-length iv-length)))))

(define (derive-key-material kdf password salt length)
  "Derive @var{length} bytes from the string @var{password} and the bytevector
   @var{salt}, with the key-derivation function described by @var{kdf} (see
   `kdf-spec'). Raises an error for an unknown derivation or for parameters the
   chosen derivation cannot use.

   The result is cached; see the derived-key cache above."
  (unless (bytevector? salt)
    (error "bewaking: derive-key-material expects a bytevector salt."))
  (let* ((spec (kdf-spec kdf))
         (name (assoc-ref spec 'kdf)))
    (cached-derivation
     spec password salt length
     (lambda ()
       (case name
         ((pbkdf2)
          (pbkdf2-sha256 password salt length
                         #:iterations (assoc-ref spec 'iterations)))
         ((argon2id)
          (argon2id-derive password salt length
                           #:memory-kib (assoc-ref spec 'memory-kib)
                           #:iterations (assoc-ref spec 'iterations)
                           #:parallelism (assoc-ref spec 'parallelism)))
         (else
          (error
           (format #f "bewaking: cannot derive key material with the '~a' key derivation."
                   name))))))))

;; ====== Sealed payloads (salt, key derivation, AES-256-CBC) ======
;;
;; A sealed payload is Base64 over a header, the salt, and the AES-256-CBC
;; ciphertext of the padded plaintext:
;;
;;   PBKDF2   : "Salted__"  salt(8)                     ciphertext
;;   Argon2id : "Argon2id"  salt(16)  m(4)  t(4)  p(4)  ciphertext
;;
;; The PBKDF2 layout is byte-for-byte what
;; `openssl enc -aes256 -pbkdf2 -a -A -k KEY' produces, which is why it cannot
;; carry parameters: there is nowhere in the format to put them. The Argon2id
;; layout adds the memory cost (m, in KiB), the pass count (t) and the lane
;; count (p) as big-endian 32-bit integers, so `kdf-decrypt' can derive the key
;; again from the payload alone, whatever the sealer was configured with.

(define argon2id-header
  "Argon2id")

(define (sealed-argon2id-header-length)
  "The number of bytes a sealed payload spends on the Argon2id header: the
   magic, the salt, and the three 32-bit parameters."
  (+ (string-length argon2id-header) argon2id-salt-length 12))

(define (sealed-payload-header? raw header)
  "Return #t when @var{raw} begins with the eight-byte @var{header}."
  (let ((header-length (string-length header)))
    (and (>= (bytevector-length raw) header-length)
         (string=? (utf8->string (bytevector-slice raw 0 header-length))
                   header))))

(define* (kdf-encrypt plaintext key #:key (kdf default-kdf) salt)
  "Encrypt the string @var{plaintext} under the string @var{key}, deriving the
   AES-256 key and IV with @var{kdf}, and return a Base64 string that records
   which derivation was used.

   #:key kdf:  the key-derivation specification; see `kdf-spec'. Defaults to
               PBKDF2, which produces the OpenSSL-compatible layout.
   #:key salt: the salt bytes to use, 8 for PBKDF2 and 16 for Argon2id;
               defaults to fresh random bytes."
  (let* ((spec (kdf-spec kdf))
         (name (assoc-ref spec 'kdf))
         (plaintext-bytes (string->utf8 plaintext)))
    (case name
      ((pbkdf2)
       (let ((salt (or salt (random-bytes salt-length))))
         (unless (= (bytevector-length salt) salt-length)
           (error "bewaking: a PBKDF2 salt must be 8 bytes long."))
         (let-values (((derived-key derived-iv) (derive-key-and-iv key salt)))
           (bytes->base64
            (bytes-concatenate (string->utf8 openssl-header) salt
                               (aes-256-cbc-encrypt
                                derived-key derived-iv
                                (pkcs7-pad plaintext-bytes)))))))
      ((argon2id)
       (let* ((memory-kib (assoc-ref spec 'memory-kib))
              (iterations (assoc-ref spec 'iterations))
              (parallelism (assoc-ref spec 'parallelism))
              (salt (or salt (random-bytes argon2id-salt-length))))
         (unless (= (bytevector-length salt) argon2id-salt-length)
           (error "bewaking: an Argon2id salt must be 16 bytes long."))
         (let* ((material (derive-key-material spec key salt
                                               (+ key-length iv-length)))
                (derived-key (bytevector-slice material 0 key-length))
                (derived-iv (bytevector-slice material key-length
                                              (+ key-length iv-length))))
           (bytes->base64
            (bytes-concatenate
             (string->utf8 argon2id-header) salt
             (unsigned-integer->u32-bytes memory-kib)
             (unsigned-integer->u32-bytes iterations)
             (unsigned-integer->u32-bytes parallelism)
             (aes-256-cbc-encrypt derived-key derived-iv
                                  (pkcs7-pad plaintext-bytes)))))))
      (else
       (error
        (format #f "bewaking: cannot seal with the '~a' key derivation."
                name))))))

(define* (kdf-decrypt sealed key #:key
                      (max-memory-kib default-open-max-memory-kib)
                      (max-iterations default-open-max-iterations))
  "Decrypt a Base64 string produced by `kdf-encrypt' (or, for the PBKDF2
   layout, by @code{openssl enc -aes256 -pbkdf2 -a -A}) under the string
   @var{key}, returning the original plaintext string.

   Which key derivation to use, and with which parameters, is read from the
   sealed payload itself, so nothing has to be configured to open old data.
   Raises an error when the payload is not sealed, when its parameters are out
   of range, or when the padding is invalid — as happens with a wrong key.

   An Argon2id payload records its own cost, and that cost is paid before the
   padding can be checked. @var{max-memory-kib} and @var{max-iterations} bound
   what an inbound payload may make this process spend; a payload above them is
   refused before the derivation starts."
  (let* ((raw (base64->bytes sealed))
         (length (bytevector-length raw)))
    (cond
     ((sealed-payload-header? raw openssl-header)
      (unless (>= length (+ (string-length openssl-header) salt-length))
        (error "bewaking: truncated OpenSSL-compatible sealed payload."))
      (let* ((salt (bytevector-slice raw (string-length openssl-header)
                                     (+ (string-length openssl-header)
                                        salt-length)))
             (body (bytevector-slice raw (+ (string-length openssl-header)
                                            salt-length)
                                     length)))
        (let-values (((derived-key derived-iv) (derive-key-and-iv key salt)))
          (utf8->string
           (pkcs7-unpad (aes-256-cbc-decrypt derived-key derived-iv body))))))
     ((sealed-payload-header? raw argon2id-header)
      (unless (>= length (sealed-argon2id-header-length))
        (error "bewaking: truncated Argon2id sealed payload."))
      (let* ((m-offset (+ (string-length argon2id-header) argon2id-salt-length))
             (salt (bytevector-slice raw (string-length argon2id-header)
                                     m-offset))
             (memory-kib (u32-bytes->unsigned-integer raw m-offset))
             (iterations (u32-bytes->unsigned-integer raw (+ m-offset 4)))
             (parallelism (u32-bytes->unsigned-integer raw (+ m-offset 8)))
             (body (bytevector-slice raw (+ m-offset 12) length)))
        (check-open-cost memory-kib iterations max-memory-kib max-iterations)
        (validate-argon2id-parameters memory-kib iterations parallelism)
        (let* ((material (derive-key-material
                          (list (cons 'kdf 'argon2id)
                                (cons 'memory-kib memory-kib)
                                (cons 'iterations iterations)
                                (cons 'parallelism parallelism))
                          key salt (+ key-length iv-length)))
               (derived-key (bytevector-slice material 0 key-length))
               (derived-iv (bytevector-slice material key-length
                                             (+ key-length iv-length))))
          (utf8->string
           (pkcs7-unpad (aes-256-cbc-decrypt derived-key derived-iv body))))))
     (else
      (error "bewaking: not a sealed payload.")))))

;; ====== Authenticated sealed payloads (AES-256-GCM) ======
;;
;; An authenticated sealed payload is Base16 over a self-describing header and
;; the GCM output:
;;
;;   PBKDF2   : id(1)=1                  salt(16)  nonce(12)  ciphertext tag(16)
;;   Argon2id : id(1)=2  m(4) t(4) p(4)  salt(16)  nonce(12)  ciphertext tag(16)
;;
;; The plaintext needs no padding, because GCM is a stream mode. The tag covers
;; the ciphertext *and* whatever associated data the caller supplies, so a
;; caller can put its own public header under the same seal: alter the header
;; and the tag fails, exactly as altering the ciphertext does.

(define gcm-pbkdf2-id
  1)

(define gcm-argon2id-id
  2)

;; A fresh 16-byte salt per payload, on top of the random nonce: the nonce alone
;; keeps each payload unique, the salt keeps the derived key unique as well.
(define gcm-salt-length
  16)

(define (gcm-kdf-id spec)
  "Return the one-byte identifier recorded for the derivation in @var{spec}."
  (case (assoc-ref spec 'kdf)
    ((pbkdf2) gcm-pbkdf2-id)
    ((argon2id) gcm-argon2id-id)
    (else
     (error
      (format #f "bewaking: cannot seal with the '~a' key derivation."
              (assoc-ref spec 'kdf))))))

(define (gcm-argon2id-parameters spec)
  "Return the three 32-bit big-endian parameter words recorded for the Argon2id
   derivation in @var{spec}, in the order they are read back."
  (bytes-concatenate
   (unsigned-integer->u32-bytes (assoc-ref spec 'memory-kib))
   (unsigned-integer->u32-bytes (assoc-ref spec 'iterations))
   (unsigned-integer->u32-bytes (assoc-ref spec 'parallelism))))

(define (gcm-prefix spec salt nonce)
  "Return the derivation prefix a sealed payload records before its ciphertext:
   the KDF identifier, the Argon2id parameters when there are any, the salt and
   the nonce, in that order."
  (bytes-concatenate (make-bytevector 1 (gcm-kdf-id spec))
                     (if (eq? (assoc-ref spec 'kdf) 'argon2id)
                         (gcm-argon2id-parameters spec)
                         (make-bytevector 0 0))
                     salt
                     nonce))

(define* (gcm-parse-prefix raw offset
                           #:key
                           (max-memory-kib default-open-max-memory-kib)
                           (max-iterations default-open-max-iterations))
  "Read the derivation prefix of the sealed payload that starts at @var{offset}
   in @var{raw}, returning four values: the derivation spec, the salt, the
   nonce and the offset where the ciphertext begins.

   The recorded parameters are checked before a key is derived from them, so a
   body that claims an Argon2id cost above @var{max-memory-kib} or
   @var{max-iterations} is refused rather than paid."
  (let ((length (bytevector-length raw)))
    (unless (> length offset)
      (error "bewaking: truncated GCM sealed payload."))
    (case (bytevector-u8-ref raw offset)
      ((1)
       (let* ((salt-offset (+ offset 1))
              (nonce-offset (+ salt-offset gcm-salt-length))
              (body-offset (+ nonce-offset gcm-nonce-length)))
         (unless (>= length (+ body-offset gcm-tag-length))
           (error "bewaking: truncated GCM sealed payload."))
         (values (list (cons 'kdf 'pbkdf2))
                 (bytevector-slice raw salt-offset nonce-offset)
                 (bytevector-slice raw nonce-offset body-offset)
                 body-offset)))
      ((2)
       (let* ((parameters-offset (+ offset 1))
              (salt-offset (+ parameters-offset 12))
              (nonce-offset (+ salt-offset gcm-salt-length))
              (body-offset (+ nonce-offset gcm-nonce-length)))
         (unless (>= length (+ body-offset gcm-tag-length))
           (error "bewaking: truncated Argon2id sealed payload."))
         (let ((memory-kib (u32-bytes->unsigned-integer raw parameters-offset))
               (iterations (u32-bytes->unsigned-integer raw
                                                        (+ parameters-offset 4)))
               (parallelism (u32-bytes->unsigned-integer raw
                                                         (+ parameters-offset
                                                            8))))
           (check-open-cost memory-kib iterations max-memory-kib max-iterations)
           (validate-argon2id-parameters memory-kib iterations parallelism)
           (values (list (cons 'kdf 'argon2id)
                         (cons 'memory-kib memory-kib)
                         (cons 'iterations iterations)
                         (cons 'parallelism parallelism))
                   (bytevector-slice raw salt-offset nonce-offset)
                   (bytevector-slice raw nonce-offset body-offset)
                   body-offset))))
      (else
       (error
        (format #f
                "bewaking: unknown key-derivation id ~a in a sealed payload."
                (bytevector-u8-ref raw offset)))))))

(define* (gcm-seal-raw plaintext key #:key (kdf default-kdf) salt nonce
                       associated-data (authenticate-prefix? #f))
  "Seal the bytevector @var{plaintext} under the string @var{key} and return the
   raw sealed payload: the derivation prefix (the KDF identifier, its
   parameters, the salt and the nonce) followed by the GCM ciphertext and tag.

   #:key salt:            the 16 salt bytes to use; defaults to fresh random
                          bytes.
   #:key nonce:           the 12 nonce bytes to use; defaults to fresh random
                          bytes. It must never repeat under the same key.
   #:key associated-data: optional bytevector authenticated with the ciphertext
                          but stored by the caller; #f authenticates nothing.
   #:key authenticate-prefix?: when #t the derivation prefix is authenticated
                          too, after @var{associated-data}. That is what binds
                          a BWK5 body's KDF identifier and parameters, which
                          BWK3 left outside the tag."
  (let* ((spec (kdf-spec kdf))
         (salt (or salt (random-bytes gcm-salt-length)))
         (nonce (or nonce (random-bytes gcm-nonce-length))))
    (unless (= (bytevector-length salt) gcm-salt-length)
      (error
       (format #f "bewaking: a GCM salt must be ~a bytes long."
               gcm-salt-length)))
    (unless (= (bytevector-length nonce) gcm-nonce-length)
      (error
       (format #f "bewaking: a GCM nonce must be ~a bytes long."
               gcm-nonce-length)))
    (let* ((prefix (gcm-prefix spec salt nonce))
           (authenticated
            (if authenticate-prefix?
                (bytes-concatenate (or associated-data (make-bytevector 0 0))
                                   prefix)
                associated-data))
           (derived-key (derive-key-material spec key salt key-length))
           (sealed (aes-256-gcm-encrypt derived-key nonce plaintext
                                        authenticated)))
      (bytes-concatenate prefix sealed))))

(define* (gcm-open-raw raw key #:key (offset 0) associated-data
                       (authenticate-prefix? #f)
                       (max-memory-kib default-open-max-memory-kib)
                       (max-iterations default-open-max-iterations))
  "Open the raw sealed payload that starts at @var{offset} in @var{raw} under
   the string @var{key}, returning the plaintext bytevector.

   The derivation prefix is read from the bytes, and its recorded cost is
   bounded before a key is derived, exactly as `gcm-decrypt' does.
   @var{associated-data} and @var{authenticate-prefix?} must match what the
   sealer passed."
  (call-with-values
      (lambda ()
        (gcm-parse-prefix raw offset
                          #:max-memory-kib max-memory-kib
                          #:max-iterations max-iterations))
    (lambda (spec salt nonce body-offset)
      (let* ((prefix (bytevector-slice raw offset body-offset))
             (authenticated
              (if authenticate-prefix?
                  (bytes-concatenate (or associated-data (make-bytevector 0 0))
                                     prefix)
                  associated-data))
             (sealed (bytevector-slice raw body-offset (bytevector-length raw)))
             (derived-key (derive-key-material spec key salt key-length)))
        (aes-256-gcm-decrypt derived-key nonce sealed authenticated)))))

(define* (gcm-encrypt plaintext key #:key (kdf default-kdf) salt nonce
                      associated-data)
  "Seal the bytevector @var{plaintext} under the string @var{key}, deriving the
   32-byte AES-256-GCM key with @var{kdf}, and return a Base16 string that
   records which derivation was used and with which parameters.

   #:key kdf:             the key-derivation specification; see `kdf-spec'.
   #:key salt:            the 16 salt bytes to use; defaults to fresh random bytes.
   #:key nonce:           the 12 nonce bytes to use; defaults to fresh random bytes.
                          It must never repeat under the same key, which is why
                          it defaults to a fresh random value.
   #:key associated-data: optional bytevector that is authenticated together
                          with the ciphertext but stored by the caller. Opening
                          requires the identical bytes."
  (bytes->base16 (gcm-seal-raw plaintext key
                               #:kdf kdf #:salt salt #:nonce nonce
                               #:associated-data associated-data)))

(define* (gcm-decrypt sealed key #:key associated-data
                       (max-memory-kib default-open-max-memory-kib)
                       (max-iterations default-open-max-iterations))
  "Open a Base16 string produced by `gcm-encrypt' under the string @var{key}, and
   return the plaintext bytevector.

   Which key derivation to use, and with which parameters, is read from the
   sealed payload itself, so nothing has to be configured to open it. The
   recorded parameters are checked before a key is derived from them, and an
   Argon2id cost above @var{max-memory-kib} or @var{max-iterations} is refused
   rather than paid: the parameters are the sender's choice, and the tag that
   would prove them genuine can only be checked after the derivation. The
   defaults (`default-open-max-memory-kib', `default-open-max-iterations') are
   what an untrusted token is allowed to cost. Raises an error when the payload
   is malformed or truncated, when its key derivation is unknown, or when the
   authentication tag does not match — as happens with a wrong key, altered
   ciphertext, or associated data that is not the same as when the payload was
   sealed."
  (gcm-open-raw (base16->bytes sealed) key
                #:associated-data associated-data
                #:max-memory-kib max-memory-kib
                #:max-iterations max-iterations))

;; ====== OpenSSL-compatible sealing ======
;;
;; These two keep the OpenSSL interoperability contract exactly: they always
;; use the PBKDF2 layout, and the reader refuses anything else, so a payload
;; that `openssl-decrypt' accepts is always one the OpenSSL CLI can decrypt too.

(define* (openssl-encrypt plaintext key #:key (salt (random-bytes)))
  "Encrypt the string @var{plaintext} under the string @var{key} and return the
   result as a Base64 string, in the exact format produced by
   @code{openssl enc -aes256 -pbkdf2 -a -A -k KEY}: an 8-byte random salt in a
   @code{Salted__} header followed by the AES-256-CBC ciphertext.

   #:key salt: the 8 salt bytes to use; defaults to fresh random bytes."
  (kdf-encrypt plaintext key #:kdf 'pbkdf2 #:salt salt))

(define (openssl-decrypt ciphertext key)
  "Decrypt a Base64 string produced by `openssl-encrypt' (or by
   @code{openssl enc -aes256 -pbkdf2 -a -A}) under the string @var{key}, and
   return the original plaintext string. Raises an error when the input is not
   in that format or when the padding is invalid, as happens with a wrong key."
  (let ((raw (base64->bytes ciphertext)))
    (unless (sealed-payload-header? raw openssl-header)
      (error "bewaking: not an OpenSSL-compatible sealed payload.")))
  (kdf-decrypt ciphertext key))
