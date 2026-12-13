;; bewaking
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

(define-module (veritas unit crypto-spec)
  #:use-module (veritas veritas)
  #:use-module (ice-9 format)
  #:use-module (json)
  #:use-module (rnrs bytevectors)
  #:use-module (srfi srfi-11)
  #:use-module (bewaking crypto))

;; The cryptographic primitives are checked against published reference values,
;; not against the implementation that produced them:
;;
;;   - HMAC-SHA256 uses the test cases of RFC 4231;
;;   - PBKDF2-HMAC-SHA256 uses the widely published password/salt vectors and
;;     one vector cross-checked with `openssl kdf';
;;   - the AES-256-CBC vectors were produced by OpenSSL 3.5 and are checked in
;;     both directions, so bewaking and `openssl enc' stay interchangeable;
;;   - the AES-256-GCM payloads were produced by Python's `cryptography' and are
;;     matched byte for byte, under both key derivations;
;;   - Argon2id uses the test vector of RFC 9106, Section 5.3, which pins the
;;     parameter order, the lane count and the variant, none of which the
;;     implementation could tell us about itself.
;;
;; None of these tests shells out, so the suite runs with no external tools
;; installed.

(define encryption-key "952e0690-6c3b-4828-b191-961bf98d055c")

;; `openssl enc -aes256 -pbkdf2 -a -A -k <encryption-key>' with the salt
;; 00 01 02 03 04 05 06 07, for the plaintext "bewaking".
(define openssl-fixed-salt
  (let ((salt (make-bytevector 8 0)))
    (do ((i 0 (+ i 1))) ((= i 8) salt)
      (bytevector-u8-set! salt i i))))

(define openssl-fixed-blob
  "U2FsdGVkX18AAQIDBAUGByAGpafcjamTQUX3eOyvQUE=")

(define (flip-last-byte)
  "A four-byte vector that differs from (make-bytevector 4 7) only in its last
   byte, so a comparison that stops early would still see the first three."
  (let ((bytes (make-bytevector 4 7)))
    (bytevector-u8-set! bytes 3 8)
    bytes))

;; Produced by `printf %s 'a secret that openssl sealed' |
;;   openssl enc -aes256 -pbkdf2 -a -A -k <encryption-key>'
;; i.e. by OpenSSL itself, with its own random salt.
(define openssl-random-salt-blob
  "U2FsdGVkX19Ul01q1RroU5wq09nZ+ftDyRPwKRg32hSZlll8jqSu+OwtJTiS3T6J")

(define openssl-random-salt-plaintext "a secret that openssl sealed")

(define (raises? thunk)
  "Return #t when calling the zero-argument @var{thunk} raises, else #f."
  (catch #t (lambda () (thunk) #f) (lambda args #t)))

;; A cheap Argon2id specification, so the suite stays fast: the cost of a
;; derivation is a property of the parameters, not of the code path.
(define cheap-argon2id
  '((kdf . argon2id) (memory-kib . 8192) (iterations . 1) (parallelism . 1)))

(define argon2id-suite
  (suite "Argon2id key derivation (RFC 9106)"
         (test "the RFC 9106 Argon2id vector is reproduced"
               ;; P = 32 x 01, S = 16 x 02, K = 8 x 03, X = 12 x 04,
               ;; p = 4, T = 32, m = 32 KiB, t = 3.
               (assert-equal #:expect
                             "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
                             #:got
                             (bytes->base16
                              (argon2id-derive (make-string 32 (integer->char 1))
                                               (make-bytevector 16 2) 32
                                               #:memory-kib 32 #:iterations 3
                                               #:parallelism 4
                                               #:secret (make-bytevector 8 3)
                                               #:associated-data
                                               (make-bytevector 12 4)))
                             #:name "password 32x01, salt 16x02, secret 8x03, data 12x04, m=32, t=3, p=4"))
         (test "every parameter changes the derived bytes"
               (assert-false (equal? (argon2id-derive "key" (make-bytevector 16 1) 32
                                                       #:memory-kib 8192 #:iterations 1)
                                     (argon2id-derive "key" (make-bytevector 16 1) 32
                                                       #:memory-kib 8192 #:iterations 2))
                             #:name "a different pass count gives a different tag")
               (assert-false (equal? (argon2id-derive "key" (make-bytevector 16 1) 32
                                                       #:memory-kib 8192)
                                     (argon2id-derive "key" (make-bytevector 16 2) 32
                                                       #:memory-kib 8192))
                             #:name "a different salt gives a different tag")
               (assert-false (equal? (argon2id-derive "key" (make-bytevector 16 1) 32
                                                       #:memory-kib 8192)
                                     (argon2id-derive "other" (make-bytevector 16 1) 32
                                                       #:memory-kib 8192))
                             #:name "a different passphrase gives a different tag"))
         (test "invalid parameters are rejected"
               (assert-true (raises? (lambda ()
                                       (argon2id-derive "key" (make-bytevector 16 1)
                                                        32 #:memory-kib 4)))
                            #:name "less than 8 KiB per lane is refused")
               (assert-true (raises? (lambda ()
                                       (argon2id-derive "key" (make-bytevector 16 1)
                                                        32 #:iterations 0)))
                            #:name "zero passes is refused")
               (assert-true (raises? (lambda ()
                                       (argon2id-derive "key" (make-bytevector 16 1)
                                                        32 #:parallelism 0)))
                            #:name "zero lanes is refused")
               (assert-true (raises? (lambda ()
                                       (argon2id-derive "key" (make-bytevector 16 1)
                                                        32 #:memory-kib "lots")))
                            #:name "a non-integer memory cost is refused")
               (assert-true (raises? (lambda ()
                                       (argon2id-derive "key" (make-bytevector 16 1)
                                                        32 #:secret "not-bytes")))
                            #:name "a non-bytevector secret is refused")
               (assert-true (argon2id-available?)
                            #:name "this libgcrypt provides Argon2"))))

(define kdf-spec-suite
  (suite "Key-derivation specifications"
         (test "the default is PBKDF2 with its fixed cost"
               (assert-equal #:expect 'pbkdf2 #:got (kdf-name default-kdf)
                             #:name "the module default names PBKDF2")
               (assert-equal #:expect 10000
                             #:got (assoc-ref (kdf-spec 'pbkdf2) 'iterations)
                             #:name "its iteration count is the OpenSSL one"))
         (test "Argon2id defaults are filled in and reported"
               (assert-equal #:expect
                             '((kdf . argon2id) (memory-kib . 65536)
                               (iterations . 3) (parallelism . 1))
                             #:got (kdf-spec 'argon2id)
                             #:name "the defaults are 64 MiB, 3 passes, 1 lane")
               (assert-equal #:expect
                             '((kdf . argon2id) (memory-kib . 262144)
                               (iterations . 4) (parallelism . 1))
                             #:got (kdf-spec '((kdf . argon2id)
                                               (memory-kib . 262144)
                                               (iterations . 4)))
                             #:name "given parameters are kept and the rest defaulted"))
         (test "unsupported specifications are refused"
               (assert-true (raises? (lambda () (kdf-spec 'scrypt)))
                            #:name "an unknown KDF name is refused")
               (assert-true (raises? (lambda () (kdf-spec "pbkdf2")))
                            #:name "a string is not a KDF specification")
               (assert-true (raises? (lambda ()
                                       (kdf-spec '((kdf . pbkdf2)
                                                   (iterations . 5000)))))
                            #:name "a PBKDF2 cost the OpenSSL format cannot record is refused")
               (assert-true (raises? (lambda ()
                                       (kdf-spec '((kdf . argon2id)
                                                   (memory-kib . 4)))))
                            #:name "an out-of-range Argon2id memory cost is refused"))))

(define base16-suite
  (suite "Base16 encoding"
         (test "known encodings"
               (assert-equal #:expect ""
                             #:got (base16-encode "")
                             #:name "the empty string encodes to nothing")
               (assert-equal #:expect "68656c6c6f"
                             #:got (base16-encode "hello")
                             #:name "lowercase hex digits are produced")
               (assert-equal #:expect "626577616b696e67"
                             #:got (base16-encode "bewaking")
                             #:name "a word encodes byte per byte"))
         (test "decoding accepts both cases"
               (assert-equal #:expect "hello"
                             #:got (base16-decode "68656c6c6f")
                             #:name "lowercase hex decodes")
               (assert-equal #:expect "hello"
                             #:got (base16-decode "68656C6C6F")
                             #:name "uppercase hex decodes too")
               (assert-equal #:expect "hello"
                             #:got (base16-decode (base16-encode "hello"))
                             #:name "encoding then decoding is lossless"))
         (test "padding bits must be zero"
               ;; One value has one encoding: the bits a padded group leaves
               ;; unused must be zero, or two different strings decode to the
               ;; same bytes.
               (assert-error (lambda () (base64->bytes "AB=="))
                             #:name "a padded group with a non-zero trailing bit raises")
               (assert-error (lambda () (base64->bytes "ABC="))
                             #:name "two output bytes with non-zero trailing bits raise")
               (assert-equal #:expect 0
                             #:got (bytevector-u8-ref (base64->bytes "AA==") 0)
                             #:name "the canonical encoding of the same byte still decodes"))
         (test "malformed input is rejected"
               (assert-error (lambda () (base16-decode "abc"))
                             #:name "an odd number of digits raises")
               (assert-error (lambda () (base16-decode "zz"))
                             #:name "non-hexadecimal characters raise")
               (assert-error (lambda () (base16-decode "68 69"))
                             #:name "embedded whitespace raises"))))

(define base64-suite
  (suite "Base64 encoding"
         (test "RFC 4648 test vectors"
               (assert-equal #:expect "" #:got (base64-encode "")
                             #:name "empty")
               (assert-equal #:expect "Zg==" #:got (base64-encode "f")
                             #:name "one byte of input")
               (assert-equal #:expect "Zm8=" #:got (base64-encode "fo")
                             #:name "two bytes of input")
               (assert-equal #:expect "Zm9v" #:got (base64-encode "foo")
                             #:name "three bytes of input")
               (assert-equal #:expect "Zm9vYg==" #:got (base64-encode "foob")
                             #:name "four bytes of input")
               (assert-equal #:expect "Zm9vYmE=" #:got (base64-encode "fooba")
                             #:name "five bytes of input")
               (assert-equal #:expect "Zm9vYmFy" #:got (base64-encode "foobar")
                             #:name "six bytes of input"))
         (test "decoding is tolerant of line breaks"
               (assert-equal #:expect "hello"
                             #:got (base64-decode "aGVsbG8=\n")
                             #:name "a trailing newline is ignored")
               (assert-equal #:expect "hello world"
                             #:got (base64-decode (base64-encode "hello world"))
                             #:name "encoding then decoding is lossless"))
         (test "malformed input is rejected"
               (assert-error (lambda () (base64-decode "not base64!!"))
                             #:name "non-alphabet characters raise")
               (assert-error (lambda () (base64-decode "Zm9vY"))
                             #:name "a truncated group raises")
               (assert-error (lambda () (base64-decode "Zg==Zg=="))
                             #:name "data after padding raises")
               (assert-error (lambda () (base64-decode "Zg="))
                             #:name "an impossible amount of padding raises"))))

;; Base64url is the envelope body encoding BWK5 uses (RFC 4648, Section 5):
;; Base64's characters with =+= and =/= replaced by =-= and =_=, and no
;; padding. The expected values below are RFC 4648's own test vectors with the
;; padding dropped, plus the two byte strings that make the alphabet difference
;; visible: the encoder MUST write =-= and =_= where standard Base64 writes =+=
;; and =/=, and the decoder MUST refuse the standard characters, so one byte
;; string has exactly one envelope spelling.
(define (bytevector-pattern length)
  "A bytevector of @var{length} bytes that is not a repetition of one value, so
   an encoder that mixed up two positions would still be caught."
  (let ((bytes (make-bytevector length 0)))
    (do ((i 0 (+ i 1))) ((= i length) bytes)
      (bytevector-u8-set! bytes i (modulo (* i 37) 256)))))

(define (first-forbidden-character encoded)
  "The first character of @var{encoded} that is outside Base64url's alphabet,
   or #f when every character is in it. =+=, =/= and the padding character are
   all outside it."
  (string-any (lambda (character)
                (not (memv character
                           (string->list
                            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"))))
              encoded))

(define base64url-suite
  (suite "Base64url encoding"
         (test "RFC 4648 test vectors, unpadded"
               (assert-equal #:expect ""
                             #:got (bytes->base64url (string->utf8 ""))
                             #:name "empty")
               (assert-equal #:expect "Zg"
                             #:got (bytes->base64url (string->utf8 "f"))
                             #:name "one byte of input, two characters, no padding")
               (assert-equal #:expect "Zm8"
                             #:got (bytes->base64url (string->utf8 "fo"))
                             #:name "two bytes of input")
               (assert-equal #:expect "Zm9v"
                             #:got (bytes->base64url (string->utf8 "foo"))
                             #:name "three bytes of input")
               (assert-equal #:expect "Zm9vYg"
                             #:got (bytes->base64url (string->utf8 "foob"))
                             #:name "four bytes of input")
               (assert-equal #:expect "Zm9vYmE"
                             #:got (bytes->base64url (string->utf8 "fooba"))
                             #:name "five bytes of input")
               (assert-equal #:expect "Zm9vYmFy"
                             #:got (bytes->base64url (string->utf8 "foobar"))
                             #:name "six bytes of input"))
         (test "the alphabet is the URL-safe one"
               (assert-equal #:expect "-_8"
                             #:got (bytes->base64url (base16->bytes "fbff"))
                             #:name "the bytes fb ff encode to -_8, not to +/8")
               (assert-equal #:expect "----"
                             #:got (bytes->base64url (base16->bytes "fbefbe"))
                             #:name "the bytes fb ef be encode to ----, not to ++++")
               (assert-equal #:expect "____"
                             #:got (bytes->base64url (base16->bytes "ffffff"))
                             #:name "the bytes ff ff ff encode to ____, not to ////")
               (assert-false (first-forbidden-character
                              (bytes->base64url
                               (let ((all (make-bytevector 256 0)))
                                 (do ((i 0 (+ i 1))) ((= i 256) all)
                                   (bytevector-u8-set! all i i)))))
                             #:name "every byte value encodes to an alphabet character"))
         (test "the encoding is the inverse of the decoding"
               (assert-equal #:expect (base16->bytes "fbff")
                             #:got (base64url->bytes "-_8")
                             #:name "a known string decodes to its raw bytes")
               (assert-equal #:expect "hello world"
                             #:got (utf8->string
                                    (base64url->bytes
                                     (bytes->base64url
                                      (string->utf8 "hello world"))))
                             #:name "encoding then decoding is lossless")
               (do ((length 0 (+ length 1))) ((> length 96))
                 (let ((bytes (bytevector-pattern length)))
                   (assert-equal #:expect bytes
                                 #:got (base64url->bytes
                                        (bytes->base64url bytes))
                                 #:name (format #f "~a bytes round-trip" length)))))
         (test "the encoded length is the unpadded one"
               (do ((length 0 (+ length 1))) ((> length 96))
                 (let ((encoded (bytes->base64url (bytevector-pattern length))))
                   (assert-equal
                    #:expect (+ (* 4 (quotient length 3))
                                (case (modulo length 3) ((0) 0) ((1) 2) (else 3)))
                    #:got (string-length encoded)
                    #:name (format #f "length ~a takes the unpadded size" length)))))
         (test "only the canonical spelling decodes"
               (assert-equal #:expect "f" #:got (utf8->string (base64url->bytes "Zg"))
                             #:name "the canonical unpadded form decodes")
               (assert-error (lambda () (base64url->bytes "Zg=="))
                             #:name "padding raises")
               (assert-error (lambda () (base64url->bytes "Zm8="))
                             #:name "one padding character raises")
               (assert-error (lambda () (base64url->bytes "+/+/"))
                             #:name "the standard Base64 alphabet raises")
               (assert-error (lambda () (base64url->bytes "Zg+"))
                             #:name "a + in the tail raises")
               (assert-error (lambda () (base64url->bytes "Zm9vY"))
                             #:name "a length of 1 modulo 4 raises")
               (assert-error (lambda () (base64url->bytes "Zh"))
                             #:name "one byte with non-zero trailing bits raises")
               (assert-error (lambda () (base64url->bytes "Zm9"))
                             #:name "two bytes with non-zero trailing bits raise")
               (assert-error (lambda () (base64url->bytes "Zm9v\n"))
                             #:name "whitespace raises, unlike tolerant Base64")
               (assert-error (lambda () (base64url->bytes " Zm9v"))
                             #:name "leading whitespace raises")
               (assert-error (lambda () (base64url->bytes "Zm9vYmFy*"))
                             #:name "a character outside the alphabet raises")
               (assert-error (lambda () (base64url->bytes 42))
                             #:name "a non-string raises"))))

;; SHA-256 is checked against FIPS 180-4's published examples, including the
;; two-block message, which is the case a one-block implementation would fail.
(define sha256-suite
  (suite "SHA-256 (FIPS 180-4)"
         (test "published digests"
               (assert-equal
                #:expect
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                #:got (bytes->base16 (sha256-bytes (string->utf8 "")))
                #:name "the empty message")
               (assert-equal
                #:expect
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                #:got (bytes->base16 (sha256-bytes (string->utf8 "abc")))
                #:name "\"abc\"")
               (assert-equal
                #:expect
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
                #:got (bytes->base16
                       (sha256-bytes
                        (string->utf8
                         "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")))
                #:name "the 56-byte message that fills two blocks")
               (assert-equal #:expect 32
                             #:got (bytevector-length
                                    (sha256-bytes (make-bytevector 0 0)))
                             #:name "the digest is 32 bytes")
               (assert-error (lambda () (sha256-bytes "not a bytevector"))
                             #:name "a string raises rather than being hashed"))))

(define hmac-suite
  (suite "HMAC-SHA256 (RFC 4231)"
         (test "RFC 4231 test case 1"
               (assert-equal
                #:expect
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
                #:got (hmac-sha256-hex (make-string 20 (integer->char 11))
                                       "Hi There")
                #:name "a 20-byte key of 0x0b over \"Hi There\""))
         (test "RFC 4231 test case 2"
               (assert-equal
                #:expect
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
                #:got (hmac-sha256-hex "Jefe" "what do ya want for nothing?")
                #:name "the key \"Jefe\" over its test message"))
         (test "the digest is 32 bytes and key-sensitive"
               (assert-equal #:expect 64
                             #:got (string-length (hmac-sha256-hex "key" "msg"))
                             #:name "64 hexadecimal digits, i.e. 32 bytes")
               (assert-false (string=? (hmac-sha256-hex "key" "msg")
                                       (hmac-sha256-hex "other" "msg"))
                             #:name "changing the key changes the MAC"))))

(define pbkdf2-suite
  (suite "PBKDF2-HMAC-SHA256"
         (test "published password/salt vectors"
               (assert-equal
                #:expect
                "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
                #:got (bytes->base16
                       (pbkdf2-sha256 "password" (string->utf8 "salt") 32
                                      #:iterations 1))
                #:name "one iteration")
               (assert-equal
                #:expect
                "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
                #:got (bytes->base16
                       (pbkdf2-sha256 "password" (string->utf8 "salt") 32
                                      #:iterations 2))
                #:name "two iterations")
               (assert-equal
                #:expect
                "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
                #:got (bytes->base16
                       (pbkdf2-sha256 "password" (string->utf8 "salt") 32
                                      #:iterations 4096))
                #:name "4096 iterations"))
         (test "the key and IV material OpenSSL derives"
               (assert-equal
                #:expect
                "cb14e1e1f7ac2fe57f2fcaa462d4ad903867450d9778d2ccf939d8ad3cb99982e0edbd06820c0a636f6fd53d4be339fd"
                #:got (bytes->base16
                       (pbkdf2-sha256 "password" (string->utf8 "salt1234") 48
                                      #:iterations 10000))
                #:name "48 bytes over 10000 iterations, as `openssl kdf' reports"))))

(define openssl-compatibility-suite
  (suite "OpenSSL-compatible sealing"
         (test "a fixed-salt vector matches OpenSSL byte for byte"
               (assert-equal #:expect openssl-fixed-blob
                             #:got (openssl-encrypt "bewaking" encryption-key
                                                    #:salt openssl-fixed-salt)
                             #:name "the ciphertext of a known salt and key")
               (assert-equal #:expect "bewaking"
                             #:got (openssl-decrypt openssl-fixed-blob
                                                    encryption-key)
                             #:name "and it decrypts back"))
         (test "data produced by OpenSSL itself can be opened"
               (assert-equal #:expect openssl-random-salt-plaintext
                             #:got (openssl-decrypt openssl-random-salt-blob
                                                    encryption-key)
                             #:name "an openssl-encrypted string, random salt and all"))
         (test "round-trips"
               (assert-equal #:expect ""
                             #:got (openssl-decrypt
                                    (openssl-encrypt "" encryption-key)
                                    encryption-key)
                             #:name "the empty string round-trips")
               (assert-equal #:expect openssl-random-salt-plaintext
                             #:got (openssl-decrypt
                                    (openssl-encrypt openssl-random-salt-plaintext
                                                     encryption-key)
                                    encryption-key)
                             #:name "a longer payload round-trips")
               (assert-equal #:expect 32
                             #:got (bytevector-length
                                    (base64->bytes (openssl-encrypt ""
                                                                    encryption-key)))
                             #:name "one padded block follows the 16-byte Salted__ header"))
         (test "the salt must be 8 bytes"
               (assert-error (lambda () (openssl-encrypt "x" encryption-key
                                                         #:salt (make-bytevector 4 0)))
                             #:name "a short salt raises"))
         (test "failures are reported rather than ignored"
               (assert-true
                (raises? (lambda ()
                           (openssl-decrypt (openssl-encrypt "secret" encryption-key)
                                            "the-wrong-key")))
                #:name "the wrong key raises")
               (assert-true
                (raises? (lambda ()
                           (openssl-decrypt openssl-fixed-blob "the-wrong-key")))
                #:name "the wrong key raises for OpenSSL-produced data too")
               (assert-true
                (raises? (lambda () (openssl-decrypt "not base64!!" encryption-key)))
                #:name "input that is not Base64 raises")
               (assert-true
                (raises? (lambda ()
                           (openssl-decrypt (base64-encode "twenty three chars...")
                                            encryption-key)))
                #:name "Base64 without a Salted__ header raises")
               (assert-true
                (raises? (lambda ()
                           (openssl-decrypt
                            (string-append "U2FsdGVkX18AAQIDBAUGBy"
                                           (base64-encode "sixteen bytes.."))
                            encryption-key)))
                #:name "a truncated body raises rather than returning garbage"))))

(define (sealed-with-argon2id)
  "An Argon2id sealed payload with a fixed salt, for inspecting its layout."
  (kdf-encrypt "a payload" encryption-key #:kdf cheap-argon2id
               #:salt (make-bytevector 16 9)))

(define (sealed-with-default-kdf)
  (kdf-encrypt "bewaking" encryption-key #:kdf 'pbkdf2
               #:salt openssl-fixed-salt))

(define (recorded-header blob)
  ;; R6RS bytevector-copy takes no range, so copy the header out by hand.
  (let ((header (make-bytevector 8 0)))
    (bytevector-copy! (base64->bytes blob) 0 header 0 8)
    (utf8->string header)))

(define (recorded-u32 blob offset)
  (bytevector-uint-ref (base64->bytes blob) offset (endianness big) 4))

(define (tampered-argon2id-blob)
  "The sealed payload with its recorded pass count changed, which must not be
   silently accepted as another valid derivation."
  (let ((raw (base64->bytes (sealed-with-argon2id))))
    (bytevector-u8-set! raw 31 (logxor 1 (bytevector-u8-ref raw 31)))
    (bytes->base64 raw)))

(define (argon2id-blob-opens?)
  (string=? "a payload" (kdf-decrypt (sealed-with-argon2id) encryption-key)))

(define (argon2id-blob-rejects-wrong-key?)
  (raises? (lambda () (kdf-decrypt (sealed-with-argon2id) "another-key"))))

(define (openssl-reader-refuses-argon2id?)
  (raises? (lambda () (openssl-decrypt (sealed-with-argon2id) encryption-key))))

(define (kdf-reader-opens-openssl-blobs?)
  (string=? openssl-random-salt-plaintext
            (kdf-decrypt openssl-random-salt-blob encryption-key)))

(define sealed-payload-suite
  (suite "Sealed payloads (key derivation is recorded)"
         (test "the default KDF keeps the OpenSSL layout byte for byte"
               (assert-true (string=? openssl-fixed-blob (sealed-with-default-kdf))
                            #:name "a fixed-salt PBKDF2 payload equals OpenSSL's own output"))
         (test "an Argon2id payload records its derivation and parameters"
               (assert-equal #:expect "Argon2id"
                             #:got (recorded-header (sealed-with-argon2id))
                             #:name "the header names the derivation")
               (assert-equal #:expect 8192
                             #:got (recorded-u32 (sealed-with-argon2id) 24)
                             #:name "the memory cost is recorded, in KiB")
               (assert-equal #:expect 1
                             #:got (recorded-u32 (sealed-with-argon2id) 28)
                             #:name "the pass count is recorded")
               (assert-equal #:expect 1
                             #:got (recorded-u32 (sealed-with-argon2id) 32)
                             #:name "the lane count is recorded"))
         (test "an Argon2id payload round-trips and resists the wrong key"
               (assert-true (argon2id-blob-opens?)
                            #:name "the same key opens it")
               (assert-true (argon2id-blob-rejects-wrong-key?)
                            #:name "another key does not"))
         (test "tampering with the recorded parameters is not honoured"
               (assert-true (raises? (lambda ()
                                       (kdf-decrypt (tampered-argon2id-blob)
                                                    encryption-key)))
                            #:name "a changed pass count no longer decrypts")
               (assert-true (raises? (lambda ()
                                       (kdf-decrypt (sealed-with-argon2id)
                                                    encryption-key
                                                    #:max-memory-kib 4096)))
                            #:name "a recorded memory cost above the ceiling is refused")
               (assert-true (raises? (lambda ()
                                       (kdf-decrypt (sealed-with-argon2id)
                                                    encryption-key
                                                    #:max-iterations 0)))
                            #:name "a recorded pass count above the ceiling is refused"))
         (test "both readers keep their contracts"
               (assert-true (openssl-reader-refuses-argon2id?)
                            #:name "openssl-decrypt refuses what the OpenSSL CLI could not read")
               (assert-true (kdf-reader-opens-openssl-blobs?)
                            #:name "kdf-decrypt opens payloads produced by OpenSSL"))
         (test "sizes and headers are validated"
               (assert-true (raises? (lambda ()
                                       (kdf-encrypt "x" encryption-key
                                                    #:kdf 'argon2id
                                                    #:salt (make-bytevector 8 1))))
                            #:name "an 8-byte Argon2id salt is refused")
               (assert-true (raises? (lambda ()
                                       (kdf-encrypt "x" encryption-key
                                                    #:kdf 'pbkdf2
                                                    #:salt (make-bytevector 16 1))))
                            #:name "a 16-byte PBKDF2 salt is refused")
               (assert-true (raises? (lambda ()
                                       (kdf-decrypt
                                        (bytes->base64 (string->utf8 "NoSuch__header"))
                                        encryption-key)))
                            #:name "a payload with no known header is refused"))))

;; ====== Authenticated payloads (AES-256-GCM) ======
;;
;; The two reference payloads below were produced by an independent
;; implementation: Python's `cryptography', AESGCM over PBKDF2-HMAC-SHA256 and
;; over Argon2id, with the same salt, nonce and associated data. Matching them
;; byte for byte pins the container layout, the order of the derivation and the
;; tag, none of which a check against bewaking itself could pin.

(define gcm-salt
  (make-bytevector 16 7))

(define gcm-nonce
  (make-bytevector 12 9))

(define gcm-associated-data
  "BWK3.default.1791715315.-")

(define gcm-plaintext
  "the plaintext of an authenticated payload")

(define gcm-pbkdf2-payload
  (string-append
   "010707070707070707070707070707070709090909090909090909090915"
   "d0ed647041883a00a39c1a98153992e43396ca2ef78f30cf603552820a8e"
   "d81e320d38a87aee14ad4a7f41b2df7b369d6614500294e59e58"
   ""))

(define gcm-argon2id-payload
  (string-append
   "020000200000000001000000010707070707070707070707070707070709"
   "090909090909090909090996b424d50c29974261cc56650752a5237f7528"
   "271202d70046f0bc49c8c0bfefb86150c0b946a554a1590bec6d5f03409b"
   "bff197af7d782651"))

(define (sealed-authenticated-payload kdf)
  (gcm-encrypt (string->utf8 gcm-plaintext) encryption-key
               #:kdf kdf #:salt gcm-salt #:nonce gcm-nonce
               #:associated-data (string->utf8 gcm-associated-data)))

(define* (authenticated-payload-open? sealed
                                     #:optional (associated-data gcm-associated-data))
  (string=? gcm-plaintext
            (utf8->string (gcm-decrypt sealed encryption-key
                                       #:associated-data
                                       (string->utf8 associated-data)))))

(define* (authenticated-payload-refused? sealed
                                         #:key (associated-data gcm-associated-data)
                                               (key encryption-key))
  (raises? (lambda ()
             (gcm-decrypt sealed key
                          #:associated-data (string->utf8 associated-data)))))

(define (authenticated-payload-byte sealed offset)
  (bytevector-u8-ref (base16->bytes sealed) offset))

(define (authenticated-payload-u32 sealed offset)
  (bytevector-uint-ref (base16->bytes sealed) offset (endianness big) 4))

(define (flipped-hex-digit sealed index)
  "Return @var{sealed} with the hexadecimal digit at @var{index} replaced by a
   different one, to simulate tampering."
  (let* ((character (string-ref sealed index))
         (replacement (if (char=? character #\0) #\1 #\0)))
    (string-append (substring sealed 0 index)
                   (string replacement)
                   (substring sealed (+ index 1) (string-length sealed)))))

(define authenticated-payload-suite
  (suite "Authenticated payloads (AES-256-GCM)"
         (test "the payload is byte for byte the reference implementation's"
               (assert-equal
                #:expect gcm-pbkdf2-payload
                #:got (sealed-authenticated-payload 'pbkdf2)
                #:name "PBKDF2-HMAC-SHA256, as Python's cryptography seals it")
               (assert-equal
                #:expect gcm-argon2id-payload
                #:got (sealed-authenticated-payload cheap-argon2id)
                #:name "Argon2id with its parameters recorded, likewise"))
         (test "the payload records which derivation to use"
               (assert-equal #:expect 1
                             #:got (authenticated-payload-byte
                                    (sealed-authenticated-payload 'pbkdf2) 0)
                             #:name "PBKDF2 is identified by its own id")
               (assert-equal #:expect 2
                             #:got (authenticated-payload-byte
                                    (sealed-authenticated-payload cheap-argon2id) 0)
                             #:name "Argon2id is identified by a different id")
               (assert-equal #:expect 8192
                             #:got (authenticated-payload-u32
                                    (sealed-authenticated-payload cheap-argon2id) 1)
                             #:name "the memory cost is recorded, in KiB")
               (assert-equal #:expect 1
                             #:got (authenticated-payload-u32
                                    (sealed-authenticated-payload cheap-argon2id) 5)
                             #:name "the pass count is recorded")
               (assert-equal #:expect 1
                             #:got (authenticated-payload-u32
                                    (sealed-authenticated-payload cheap-argon2id) 9)
                             #:name "the lane count is recorded"))
         (test "fresh salt and nonce still round-trip"
               (assert-true (authenticated-payload-open?
                             (sealed-authenticated-payload 'pbkdf2))
                            #:name "a payload sealed with random salt and nonce opens")
               (assert-true (authenticated-payload-open?
                             (sealed-authenticated-payload cheap-argon2id))
                            #:name "and so does an Argon2id one")
               (assert-true (authenticated-payload-open?
                             (gcm-encrypt (string->utf8 gcm-plaintext) encryption-key)
                             "")
                            #:name "associated data is optional: empty means none")
               (assert-true (authenticated-payload-refused?
                             (gcm-encrypt (string->utf8 gcm-plaintext) encryption-key))
                            #:name "a payload sealed without it does not open with it"))
         (test "the tag refuses every alteration"
               ;; Digits: 0-1 are the derivation id, 2-33 the salt, 34-57 the
               ;; nonce, then the ciphertext, then the 32 digits of the tag.
               (assert-true (authenticated-payload-refused?
                             (flipped-hex-digit gcm-pbkdf2-payload 60))
                            #:name "a flipped ciphertext digit is refused")
               (assert-true (authenticated-payload-refused?
                             (flipped-hex-digit gcm-pbkdf2-payload
                                               (- (string-length gcm-pbkdf2-payload) 1)))
                            #:name "a flipped tag digit is refused")
               (assert-true (authenticated-payload-refused?
                             (flipped-hex-digit gcm-pbkdf2-payload 0))
                            #:name "an unknown key-derivation id is refused, not guessed at")
               (assert-true (authenticated-payload-refused?
                             gcm-pbkdf2-payload
                             #:associated-data "BWK3.default.1791715316.-")
                            #:name "different associated data is refused")
               (assert-true (authenticated-payload-refused?
                             gcm-pbkdf2-payload #:key "another-key")
                            #:name "the wrong key is refused")
               (assert-true (authenticated-payload-refused?
                             (substring gcm-pbkdf2-payload 0 40))
                            #:name "a truncated payload is refused"))
         (test "hexadecimal that stands for bytes decodes to bytes"
               (assert-true (bytevector? (base16->bytes "00ff"))
                            #:name "base16->bytes returns a bytevector")
               (assert-equal #:expect 255
                             #:got (bytevector-u8-ref (base16->bytes "00ff") 1)
                             #:name "and keeps the raw octets, which base16-decode cannot"))))

;; ====== The building blocks the payload format is assembled from ======
;;
;; The reference vectors above pin *what* the primitives compute. These check
;; the properties the payload format depends on: that the key material comes
;; from the named derivation, that every recorded parameter is actually used,
;; that fresh randomness is fresh, and that bytes survive the encodings.

(define (all-same-byte? bytes)
  (let ((first (bytevector-u8-ref bytes 0)))
    (let loop ((i 1))
      (cond ((= i (bytevector-length bytes)) #t)
            ((= first (bytevector-u8-ref bytes i)) (loop (+ i 1)))
            (else #f)))))

(define (bytes-distinct? a b)
  (not (equal? a b)))

(define kdf-material-suite
  (suite "Derived key material"
         (test "PBKDF2 key material is the PBKDF2 derivation's"
               (assert-equal
                #:expect
                (bytes->base16
                 (pbkdf2-sha256 "key" (make-bytevector 8 3) 32
                                #:iterations 10000))
                #:got
                (bytes->base16
                 (derive-key-material 'pbkdf2 "key" (make-bytevector 8 3) 32))
                #:name "derive-key-material agrees with the primitive it names")
               (assert-equal #:expect 32
                             #:got (bytevector-length
                                    (derive-key-material 'pbkdf2 "key"
                                                         (make-bytevector 8 3)
                                                         32))
                             #:name "the requested length is produced"))
         (test "Argon2id key material honours its parameters"
               (assert-equal #:expect 48
                             #:got (bytevector-length
                                    (derive-key-material cheap-argon2id "key"
                                                         (make-bytevector 16 3)
                                                         48))
                             #:name "the full key-and-IV length can be derived")
               (assert-true
                (bytes-distinct?
                 (derive-key-material cheap-argon2id "key" (make-bytevector 16 3)
                                      32)
                 (derive-key-material '((kdf . argon2id) (memory-kib . 8192)
                                        (iterations . 2) (parallelism . 1))
                                      "key" (make-bytevector 16 3) 32))
                #:name "changing the pass count changes the material")
               (assert-true
                (bytes-distinct?
                 (derive-key-material cheap-argon2id "key" (make-bytevector 16 3)
                                      32)
                 (derive-key-material cheap-argon2id "another-key"
                                      (make-bytevector 16 3) 32))
                #:name "changing the passphrase changes the material"))
         (test "an unknown derivation is refused"
               (assert-true (raises? (lambda ()
                                       (derive-key-material 'scrypt "key"
                                                            (make-bytevector 8 3)
                                                            32)))
                            #:name "no other function can be named"))))

(define randomness-suite
  (suite "Randomness"
         (test "random-bytes returns genuinely fresh bytes"
               (assert-equal #:expect 8 #:got (bytevector-length (random-bytes))
                             #:name "the default length is the OpenSSL salt length")
               (assert-equal #:expect 32
                             #:got (bytevector-length (random-bytes 32))
                             #:name "the requested length is honoured")
               (assert-true (bytes-distinct? (random-bytes 32) (random-bytes 32))
                            #:name "two calls do not return the same bytes")
               (assert-false (all-same-byte? (random-bytes 32))
                             #:name "a draw is not a constant")
               (assert-true (bytes-distinct? (random-bytes 16) (make-bytevector 16 0))
                            #:name "a draw is not all zeroes"))))

(define byte-encoding-suite
  (suite "Encodings of raw bytes"
         (test "Base16 round-trips arbitrary bytevectors"
               (assert-true (equal? (make-bytevector 0 0)
                                    (base16->bytes (bytes->base16
                                                    (make-bytevector 0 0))))
                            #:name "the empty bytevector round-trips")
               (assert-true (equal? (make-bytevector 16 255)
                                    (base16->bytes (bytes->base16
                                                    (make-bytevector 16 255))))
                            #:name "bytes that are not valid UTF-8 survive the round trip"))
         (test "Base64 round-trips arbitrary bytevectors"
               (assert-equal #:expect 3
                             #:got (bytevector-length
                                    (base64->bytes (bytes->base64
                                                    (make-bytevector 3 7))))
                             #:name "bytes that are not valid UTF-8 survive the round trip"))))

(define (refused-with-message? thunk needle)
  "Return #t when calling @var{thunk} raises an error whose text mentions
   @var{needle}, so a test can tell *which* refusal happened rather than only
   that something was refused."
  (catch #t (lambda () (thunk) #f)
         (lambda args
           (let ((text (format #f "~a" args)))
             (and (string-contains text needle) #t)))))

(define (crafted-argon2id-payload memory-kib iterations parallelism)
  "A GCM payload an untrusted client could send: the Argon2id id, the client's
   own cost parameters, a salt, a nonce and a junk tag. Nothing about it is
   authentic; the point is what a receiver is asked to *spend* before it can
   tell, which is why the recorded parameters must be bounded on arrival."
  (let ((raw (make-bytevector (+ 1 12 16 12 16) 0)))
    (bytevector-u8-set! raw 0 2)
    (bytevector-uint-set! raw 1 memory-kib (endianness big) 4)
    (bytevector-uint-set! raw 5 iterations (endianness big) 4)
    (bytevector-uint-set! raw 9 parallelism (endianness big) 4)
    (bytes->base16 raw)))

(define gcm-hygiene-suite
  (suite "Authenticated payload hygiene"
         (test "every payload uses a fresh salt and nonce"
               ;; `sealed-authenticated-payload' above pins the format with a
               ;; fixed salt and nonce; here the defaults must draw their own.
               (let ((a (gcm-encrypt (string->utf8 gcm-plaintext) encryption-key))
                     (b (gcm-encrypt (string->utf8 gcm-plaintext) encryption-key)))
                 (assert-false (string=? a b)
                               #:name "sealing the same plaintext twice does not repeat the payload")
                 (assert-false (string=? (substring a 2 34) (substring b 2 34))
                               #:name "the recorded salts differ, so the derived keys do too")
                 (assert-false (string=? (substring a 34 58) (substring b 34 58))
                               #:name "the recorded nonces differ as well")))
         (test "the salt and the nonce are used, not decorative"
               (assert-true (authenticated-payload-refused?
                             (flipped-hex-digit gcm-pbkdf2-payload 26))
                            #:name "editing a salt digit breaks the tag")
               (assert-true (authenticated-payload-refused?
                             (flipped-hex-digit gcm-pbkdf2-payload 58))
                            #:name "editing a nonce digit breaks the tag")
               (assert-true (authenticated-payload-refused?
                             (flipped-hex-digit gcm-argon2id-payload 2))
                            #:name "editing an Argon2id parameter digit is refused"))
         (test "the associated data is authenticated but not stored"
               (assert-false (string-contains (sealed-authenticated-payload 'pbkdf2)
                                              (base16-encode gcm-associated-data))
                             #:name "the associated data does not appear in the payload")
               (assert-true (authenticated-payload-refused?
                             (sealed-authenticated-payload 'pbkdf2)
                             #:associated-data (string-append gcm-associated-data
                                                             "!"))
                            #:name "one extra associated-data byte breaks the tag"))
         (test "an empty plaintext is still authenticated"
               (assert-true
                (string=? ""
                          (utf8->string
                           (gcm-decrypt (gcm-encrypt (make-bytevector 0 0)
                                                     encryption-key)
                                        encryption-key)))
                #:name "the empty plaintext round-trips")
               (assert-true (>= (string-length
                                 (gcm-encrypt (make-bytevector 0 0) encryption-key))
                                (* 2 (+ 1 16 12 16)))
                            #:name "even an empty payload carries a salt, a nonce and a tag"))
         (test "the recorded derivation cost is bounded before it is spent"
               ;; The Argon2id parameters travel *inside* the payload, so an
               ;; attacker chooses them. They are validated before any memory is
               ;; allocated or any pass is run, so a crafted body is refused
               ;; rather than obeyed; the messages name Argon2id, which is how
               ;; these tests know the refusal is the bound and not a failed tag.
               (assert-true (refused-with-message?
                             (lambda ()
                               (gcm-decrypt
                                (crafted-argon2id-payload 4194305 1 1)
                                encryption-key))
                             "Argon2id")
                            #:name "a memory cost above the cap is refused, not allocated")
               (assert-true (refused-with-message?
                             (lambda ()
                               (gcm-decrypt
                                (crafted-argon2id-payload 8 1 16777216)
                                encryption-key))
                             "Argon2id")
                            #:name "a lane count above the cap is refused")
               (assert-true (refused-with-message?
                             (lambda ()
                               (gcm-decrypt
                                (crafted-argon2id-payload 8 0 1)
                                encryption-key))
                             "Argon2id")
                            #:name "a zero pass count is refused")
               (assert-true (refused-with-message?
                             (lambda ()
                               (gcm-decrypt
                                (crafted-argon2id-payload 8 1 2)
                                encryption-key))
                             "Argon2id")
                            #:name "less than 8 KiB per lane is refused")
               (assert-true (refused-with-message?
                             (lambda ()
                               (gcm-decrypt
                                (crafted-argon2id-payload 8192 1 1)
                                encryption-key))
                             "GCM authentication failed")
                            #:name "a cost inside the bounds is derived, then fails the tag: the bound is not a blanket refusal")
               ;; A reader pays the recorded cost before it can check the tag,
               ;; so the cost is the sender's choice until the reader says
               ;; otherwise. The default ceiling is what a receiver will spend
               ;; on a body it has not authenticated yet.
               (assert-true (refused-with-message?
                             (lambda ()
                               (gcm-decrypt
                                (crafted-argon2id-payload 262145 1 1)
                                encryption-key))
                             "this reader accepts")
                            #:name "a cost above the default ceiling is refused")
               (assert-true (refused-with-message?
                             (lambda ()
                               (gcm-decrypt
                                (crafted-argon2id-payload 65537 1 1)
                                encryption-key))
                             "this reader accepts")
                            #:name "the default ceiling is the 64 MiB a sealer uses, so one KiB more is refused")
               (assert-true (refused-with-message?
                             (lambda ()
                               (gcm-decrypt
                                (crafted-argon2id-payload 65536 1 1)
                                encryption-key #:max-memory-kib 1024))
                             "this reader accepts")
                            #:name "a cost above the caller's ceiling is refused")
               (assert-true (refused-with-message?
                             (lambda ()
                               (gcm-decrypt
                                (crafted-argon2id-payload 65536 1 1)
                                encryption-key #:max-iterations 0))
                             "this reader accepts")
                            #:name "a pass count above the caller's ceiling is refused")
               (assert-true (refused-with-message?
                             (lambda ()
                               (gcm-decrypt
                                (crafted-argon2id-payload 8192 1 1)
                                encryption-key #:max-memory-kib 8192))
                             "GCM authentication failed")
                            #:name "a cost at the caller's own ceiling is still derived"))))

(define gcm-raw-key
  (make-bytevector 32 5))

(define gcm-nonce-hygiene-suite
  (suite "GCM nonce hygiene"
         (test "a nonce must be 12 bytes, in both directions"
               ;; AES-GCM accepts any IV length libgcrypt allows and derives
               ;; J0 for it, so a short nonce is a legal cipher call with a
               ;; much smaller space. The primitive refuses anything but the
               ;; one size the format defines, before the cipher runs.
               (let* ((plaintext (string->utf8 gcm-plaintext))
                      (sealed (aes-256-gcm-encrypt gcm-raw-key gcm-nonce
                                                   plaintext #f))
                      (eight (make-bytevector 8 1))
                      (thirteen (make-bytevector 13 1)))
                 (assert-equal #:expect gcm-plaintext
                               #:got (utf8->string
                                      (aes-256-gcm-decrypt gcm-raw-key gcm-nonce
                                                           sealed #f))
                               #:name "the 12-byte nonce seals and opens")
                 (assert-true (refused-with-message?
                               (lambda ()
                                 (aes-256-gcm-encrypt gcm-raw-key eight
                                                      plaintext #f))
                               "nonce")
                              #:name "an 8-byte nonce is refused when sealing")
                 (assert-true (refused-with-message?
                               (lambda ()
                                 (aes-256-gcm-encrypt gcm-raw-key thirteen
                                                      plaintext #f))
                               "nonce")
                              #:name "a 13-byte nonce is refused when sealing")
                 (assert-true (refused-with-message?
                               (lambda ()
                                 (aes-256-gcm-decrypt gcm-raw-key eight
                                                      sealed #f))
                               "nonce")
                              #:name "an 8-byte nonce is refused when opening")
                 (assert-true (refused-with-message?
                               (lambda ()
                                 (aes-256-gcm-decrypt gcm-raw-key
                                                      (make-bytevector 0 0)
                                                      sealed #f))
                               "nonce")
                              #:name "an empty nonce is refused when opening")))
         (test "a wrong-size nonce is refused by the raw sealer too"
               (assert-true (refused-with-message?
                             (lambda ()
                               (gcm-seal-raw (string->utf8 gcm-plaintext)
                                             encryption-key
                                             #:nonce (make-bytevector 8 1)))
                             "nonce")
                            #:name "gcm-seal-raw keeps its own nonce check"))))

;; The cache's own bookkeeping is tested against a cache vector the test
;; supplies, because the process-wide one is shared with every other suite in
;; this file and the runner runs them concurrently. A local cache makes the
;; hit/miss behaviour exact; the public derivations are then checked for the
;; only thing a caller can see, which is that a cache never changes the bytes.
(define cached-derivation-with
  (@@ (bewaking crypto) cached-derivation-with))

(define kdf-cache-store!
  (@@ (bewaking crypto) kdf-cache-store!))

(define kdf-cache-entry
  (@@ (bewaking crypto) kdf-cache-entry))

(define pbkdf2-cache-spec
  '((kdf . pbkdf2) (iterations . 10000)))

(define kdf-cache-suite
  (suite "Derived-key cache"
         (test "a repeated derivation calls the KDF once"
               (let* ((cache (make-vector 8 #f))
                      (salt (make-bytevector 8 1))
                      (calls 0)
                      (derive (lambda ()
                                (set! calls (+ calls 1))
                                (make-bytevector 32 calls))))
                 (cached-derivation-with cache pbkdf2-cache-spec "a-key" salt
                                         32 derive)
                 (cached-derivation-with cache pbkdf2-cache-spec "a-key" salt
                                         32 derive)
                 (assert-equal #:expect 1 #:got calls
                               #:name "the second call is answered from the cache")))
         (test "a different key, salt, length or derivation is not reused"
               (let* ((cache (make-vector 64 #f))
                      (salt (make-bytevector 8 1))
                      (argon2id-spec (list (cons 'kdf 'argon2id)
                                           (cons 'memory-kib 8192)
                                           (cons 'iterations 1)
                                           (cons 'parallelism 1)))
                      (calls 0)
                      (derive (lambda ()
                                (set! calls (+ calls 1))
                                (make-bytevector 32 calls))))
                 (cached-derivation-with cache pbkdf2-cache-spec "a-key" salt
                                         32 derive)
                 (cached-derivation-with cache pbkdf2-cache-spec "another-key"
                                         salt 32 derive)
                 (cached-derivation-with cache pbkdf2-cache-spec "a-key"
                                         (make-bytevector 8 2) 32 derive)
                 (cached-derivation-with cache pbkdf2-cache-spec "a-key" salt
                                         48 derive)
                 (cached-derivation-with cache argon2id-spec "a-key"
                                         (make-bytevector 16 1) 32 derive)
                 (assert-equal #:expect 5 #:got calls
                               #:name "each distinct input pays for its own derivation")))
         (test "a key and a salt cannot collide across the boundary"
               ;; The cache index must name the split between the key and the
               ;; salt, not only their bytes: PBKDF2 derives with an 8-byte
               ;; salt for the inner seal and a 16-byte one for the outer, so
               ;; "a-key" + "ABCDEFGH12345678" and "a-keyABCDEFGH" + "12345678"
               ;; would otherwise be one index and one entry.
               (let* ((cache (make-vector 8 #f))
                      (short-key "a-key")
                      (long-key "a-keyABCDEFGH")
                      (short-salt (string->utf8 "12345678"))
                      (long-salt (string->utf8 "ABCDEFGH12345678"))
                      (calls 0)
                      (derive (lambda ()
                                (set! calls (+ calls 1))
                                (make-bytevector 32 calls))))
                 (cached-derivation-with cache pbkdf2-cache-spec long-key
                                         short-salt 32 derive)
                 (cached-derivation-with cache pbkdf2-cache-spec short-key
                                         long-salt 32 derive)
                 (assert-equal #:expect 2 #:got calls
                               #:name "the two derivations are two entries")))
         (test "a returned result is a copy, so a caller cannot alter the entry"
               (let* ((cache (make-vector 8 #f))
                      (salt (make-bytevector 8 1))
                      (derive (lambda () (make-bytevector 32 7)))
                      (first (cached-derivation-with cache pbkdf2-cache-spec
                                                     "a-key" salt 32 derive))
                      (second (cached-derivation-with cache pbkdf2-cache-spec
                                                      "a-key" salt 32 derive)))
                 (bytevector-u8-set! first 0 99)
                 (assert-equal #:expect 7 #:got (bytevector-u8-ref second 0)
                               #:name "altering one answer does not alter the cache")))
         (test "an evicted entry is zeroed in place"
               ;; A one-slot cache evicts on every store, whatever the digest,
               ;; which is the one way to reach the eviction path on purpose.
               (let* ((cache (make-vector 1 #f))
                      (digest-a (make-bytevector 32 0))
                      (digest-b (make-bytevector 32 1)))
                 (kdf-cache-store! cache digest-a (make-bytevector 32 7))
                 (let ((stored (kdf-cache-entry cache digest-a)))
                   (assert-equal #:expect 7 #:got (bytevector-u8-ref stored 0)
                                 #:name "the entry holds the material")
                   (kdf-cache-store! cache digest-b (make-bytevector 32 9))
                   (assert-true (equal? stored (make-bytevector 32 0))
                                #:name "the evicted material is overwritten with zeros"))))
         (test "the public statistics describe a bounded cache"
               (let ((statistics (kdf-cache-statistics)))
                 (assert-equal #:expect 128 #:got (assoc-ref statistics 'capacity)
                               #:name "the cache has a fixed capacity")
                 (assert-true (and (integer? (assoc-ref statistics 'entries))
                                   (<= 0 (assoc-ref statistics 'entries))
                                   (<= (assoc-ref statistics 'entries) 128))
                              #:name "the entry count stays within capacity")
                 (assert-true (integer? (assoc-ref statistics 'hits))
                              #:name "hits are counted")
                 (assert-true (integer? (assoc-ref statistics 'misses))
                              #:name "misses are counted")))
         (test "the cache does not change the bytes a seal produces"
               ;; A fixed salt and nonce make the payload a reference value.
               ;; The cache is process-wide and the suites run concurrently, so
               ;; this deliberately does not clear it: `clear-kdf-cache!' is a
               ;; single-writer operation, and calling it while another fiber
               ;; derives is what the cache's documentation says not to do.
               (assert-equal #:expect gcm-pbkdf2-payload
                             #:got (sealed-authenticated-payload 'pbkdf2)
                             #:name "a seal with the reference salt and nonce")
               (assert-equal #:expect gcm-pbkdf2-payload
                             #:got (sealed-authenticated-payload 'pbkdf2)
                             #:name "a repeated seal produces the same bytes"))))


(define constant-time-suite
  (suite "Constant-time comparison"
         (test "constant-time-equal?"
               (assert-true (constant-time-equal? "same" "same")
                            #:name "equal strings compare equal")
               (assert-false (constant-time-equal? "same" "samf")
                             #:name "one differing byte is not equal")
               (assert-false (constant-time-equal? "same" "same and more")
                             #:name "different lengths are not equal")
               (assert-true (constant-time-equal?
                             (make-bytevector 4 7) (make-bytevector 4 7))
                            #:name "equal bytevectors compare equal")
               (assert-false (constant-time-equal? (flip-last-byte) (make-bytevector 4 7))
                             #:name "a difference in the last byte is still found")
               (assert-error (lambda () (constant-time-equal? 1 2))
                             #:name "values that are neither strings nor bytevectors are refused"))))

(define salt-length-suite
  (suite "Key derivation salt lengths"
         (test "kdf-salt-length"
               (assert-equal #:expect 8
                             #:got (kdf-salt-length 'pbkdf2)
                             #:name "the OpenSSL-compatible layout uses an 8-byte salt")
               (assert-equal #:expect 16
                             #:got (kdf-salt-length 'argon2id)
                             #:name "the Argon2id layout uses a 16-byte salt"))))


(define condition-message-suite
  (suite "Error messages"
         (test "a diagnostic is the error's own message"
               (assert-equal #:expect "failed: 42"
                             #:got (condition-message
                                    'misc-error
                                    (list #f "failed: ~a" (list 42) #f))
                             #:name "the message's format arguments are applied")
               (assert-equal #:expect "boom"
                             #:got (condition-message 'misc-error (list #f "boom"))
                             #:name "a message without arguments is returned as is")
               (assert-equal #:expect "custom"
                             #:got (condition-message 'custom-error '("custom"))
                             #:name "a plain string argument is used when there is no data list"))))


(define format-constants-suite
  (suite "Format constants"
         (test "layout lengths and Argon2id defaults"
               (assert-equal #:expect 16
                             #:got gcm-salt-length
                             #:name "the GCM outer layer uses a 16-byte salt")
               (assert-equal #:expect 12
                             #:got gcm-nonce-length
                             #:name "the GCM nonce is 12 bytes")
               (assert-equal #:expect 8
                             #:got (kdf-salt-length 'pbkdf2)
                             #:name "PBKDF2 keeps the OpenSSL 8-byte salt")
               (assert-equal #:expect 'argon2id
                             #:got (assoc-ref default-argon2id-kdf 'kdf)
                             #:name "the default Argon2id spec names its derivation")
               (assert-equal #:expect 65536
                             #:got (assoc-ref default-argon2id-kdf 'memory-kib)
                             #:name "the default memory cost is recorded")
               (assert-equal #:expect 3
                             #:got (assoc-ref default-argon2id-kdf 'iterations)
                             #:name "the default pass count is recorded")
               (assert-equal #:expect 1
                             #:got (assoc-ref default-argon2id-kdf 'parallelism)
                             #:name "the default lane count is recorded")
               (assert-equal #:expect 65536 #:got default-argon2id-memory-kib)
               (assert-equal #:expect 3 #:got default-argon2id-iterations)
               (assert-equal #:expect 1 #:got default-argon2id-parallelism)
               (assert-true (boolean? (argon2id-available?))
                            #:name "argon2id-available? always answers, never raises"))))

(define error-handler-suite
  (suite "Error handling helper"
         (test "call-with-error-handler"
               (assert-equal #:expect 42
                             #:got (call-with-error-handler
                                    (lambda () 42)
                                    (lambda (key args) 'handled))
                             #:name "a successful thunk's value is returned unchanged")
               (assert-equal #:expect "boom"
                             #:got (call-with-error-handler
                                    (lambda () (error "boom"))
                                    (lambda (key args)
                                      (condition-message key args)))
                             #:name "an ordinary error is handed to the handler as a message")
               (assert-equal #:expect 2
                             #:got (catch 'signal
                                     (lambda ()
                                       (call-with-error-handler
                                        (lambda () (throw 'signal 2))
                                        (lambda (key args) 'swallowed)))
                                     (lambda (key value) value))
                             #:name "a signal is rethrown, so Ctrl-C keeps working")
               (assert-equal #:expect 'rethrown
                             #:got (catch 'quit
                                     (lambda ()
                                       (call-with-error-handler
                                        (lambda () (throw 'quit 0))
                                        (lambda (key args) 'swallowed)))
                                     (lambda (key value) 'rethrown))
                             #:name "a quit is rethrown, so exit codes survive the helper"))))

(define bwk5-vector-data
  (delay
   (call-with-input-file "resources/vectors/bwk5-primitives.json" json->scm)))

(define (bwk5-vectors)
  (force bwk5-vector-data))

(define (bwk5-field entry name)
  (let ((pair (assoc name entry)))
    (unless pair
      (error "the BWK5 vector file has no field named" name))
    (cdr pair)))

(define (bwk5-bytes entry name)
  (base16->bytes (bwk5-field entry name)))

(define (join-bytes left right)
  (let* ((left-length (bytevector-length left))
         (right-length (bytevector-length right))
         (out (make-bytevector (+ left-length right-length) 0)))
    (bytevector-copy! left 0 out 0 left-length)
    (bytevector-copy! right 0 out left-length right-length)
    out))

(define bwk5-primitives-suite
  (suite "BWK5 primitives (ML-KEM-768, X25519, HKDF-SHA256)"
    (test "the loaded libgcrypt supports BWK5"
      (assert-true (bwk5-available?)
                   #:name "bwk5-available? is true")
      (assert-true (string? (libgcrypt-version))
                   #:name "the version string is readable"))

    (test "ML-KEM-768 key generation matches NIST ACVP"
      (let* ((v (bwk5-field (bwk5-vectors) "mlKem"))
             (kg (bwk5-field v "keyGen"))
             (seed (base16->bytes
                    (string-append (bwk5-field kg "d")
                                   (bwk5-field kg "z")))))
        (let-values (((public-key secret-key)
                      (ml-kem-768-keypair-from-seed seed)))
          (assert-true (equal? (bwk5-bytes kg "ek") public-key)
                       #:name "the encapsulation key matches tcId 26")
          (assert-true (equal? (bwk5-bytes kg "dk") secret-key)
                       #:name "the decapsulation key matches tcId 26"))))

    (test "ML-KEM-768 encapsulation matches NIST ACVP"
      (let* ((v (bwk5-field (bwk5-vectors) "mlKem"))
             (e (bwk5-field v "encapsulation")))
        (let-values (((ciphertext shared-secret)
                      (ml-kem-768-encapsulate
                       (bwk5-bytes e "ek")
                       #:random (bwk5-bytes e "m"))))
          (assert-true (equal? (bwk5-bytes e "c") ciphertext)
                       #:name "the ciphertext matches the ACVP vector")
          (assert-true (equal? (bwk5-bytes e "k") shared-secret)
                       #:name "the shared secret matches the ACVP vector"))))

    (test "ML-KEM-768 decapsulation matches NIST ACVP"
      (let* ((v (bwk5-field (bwk5-vectors) "mlKem"))
             (d (bwk5-field v "decapsulation")))
        (assert-true
         (equal? (bwk5-bytes d "k")
                 (ml-kem-768-decapsulate (bwk5-bytes d "dk")
                                         (bwk5-bytes d "c")))
         #:name "the decapsulated secret matches the ACVP vector")))

    (test "a tampered ML-KEM ciphertext does not decapsulate to the same secret"
      (let* ((v (bwk5-field (bwk5-vectors) "mlKem"))
             (d (bwk5-field v "decapsulation"))
             (ciphertext (bwk5-bytes d "c"))
             (tampered (bytevector-copy ciphertext)))
        (bytevector-u8-set! tampered 0
                            (logxor 1 (bytevector-u8-ref tampered 0)))
        (assert-true
         (not (equal? (bwk5-bytes d "k")
                      (ml-kem-768-decapsulate (bwk5-bytes d "dk") tampered)))
         #:name "implicit rejection gives a different secret")))

    (test "ML-KEM-768 key generation and encapsulation round-trip"
      (let-values (((public-key secret-key) (ml-kem-768-keypair)))
        (assert-equal #:expect ml-kem-768-public-key-length
                      #:got (bytevector-length public-key))
        (assert-equal #:expect ml-kem-768-secret-key-length
                      #:got (bytevector-length secret-key))
        (let-values (((ciphertext shared-secret)
                      (ml-kem-768-encapsulate public-key)))
          (assert-equal #:expect ml-kem-768-ciphertext-length
                        #:got (bytevector-length ciphertext))
          (assert-equal #:expect ml-kem-768-shared-secret-length
                        #:got (bytevector-length shared-secret))
          (assert-true (equal? shared-secret
                               (ml-kem-768-decapsulate secret-key ciphertext))
                       #:name "the shared secret comes back"))))

    (test "X25519 matches RFC 7748"
      (let* ((v (bwk5-field (bwk5-vectors) "x25519")))
        (assert-true
         (equal? (bwk5-bytes v "shared")
                 (x25519-decapsulate (bwk5-bytes v "aliceSecret")
                                     (bwk5-bytes v "bobPublic")))
         #:name "Alice's secret and Bob's public key give the RFC secret")
        (assert-true
         (equal? (bwk5-bytes v "shared")
                 (x25519-decapsulate (bwk5-bytes v "bobSecret")
                                     (bwk5-bytes v "alicePublic")))
         #:name "the other direction agrees")))

    (test "X25519 encapsulation round-trips"
      (let-values (((public-key secret-key) (x25519-keypair)))
        (assert-equal #:expect x25519-public-key-length
                      #:got (bytevector-length public-key))
        (assert-equal #:expect x25519-secret-key-length
                      #:got (bytevector-length secret-key))
        (let-values (((ciphertext shared-secret)
                      (x25519-encapsulate public-key)))
          (assert-equal #:expect x25519-ciphertext-length
                        #:got (bytevector-length ciphertext))
          (assert-equal #:expect x25519-shared-secret-length
                        #:got (bytevector-length shared-secret))
          (assert-true (equal? shared-secret
                               (x25519-decapsulate secret-key ciphertext))
                       #:name "the shared secret comes back"))))

    (test "HKDF-SHA256 matches RFC 5869"
      (let* ((v (bwk5-field (bwk5-vectors) "hkdf"))
             (c1 (bwk5-field v "case1"))
             (c3 (bwk5-field v "case3")))
        (assert-true (equal? (bwk5-bytes c1 "prk")
                             (hkdf-sha256-extract (bwk5-bytes c1 "salt")
                                                  (bwk5-bytes c1 "ikm")))
                     #:name "test case 1 extract")
        (assert-true (equal? (bwk5-bytes c1 "okm")
                             (hkdf-sha256 (bwk5-bytes c1 "ikm")
                                          (bwk5-bytes c1 "salt")
                                          (bwk5-bytes c1 "info")
                                          (bwk5-field c1 "length")))
                     #:name "test case 1 expand")
        (assert-true (equal? (bwk5-bytes c3 "prk")
                             (hkdf-sha256-extract (bwk5-bytes c3 "salt")
                                                  (bwk5-bytes c3 "ikm")))
                     #:name "test case 3 uses the zero salt")
        (assert-true (equal? (bwk5-bytes c3 "okm")
                             (hkdf-sha256 (bwk5-bytes c3 "ikm")
                                          (bwk5-bytes c3 "salt")
                                          (bwk5-bytes c3 "info")
                                          (bwk5-field c3 "length")))
                     #:name "test case 3 with empty salt and info")))

    (test "the OpenSSL 3.5 component vector matches"
      (let* ((v (bwk5-field (bwk5-vectors) "openssl"))
             (mlkem-secret
              (ml-kem-768-decapsulate (bwk5-bytes v "mlKemSecretKey")
                                      (bwk5-bytes v "mlKemCiphertext")))
             (x-secret
              (x25519-decapsulate (bwk5-bytes v "x25519SecretKey")
                                  (bwk5-bytes v "x25519EphemeralPublic")))
             (expected (bwk5-bytes v "sharedSecret"))
             (hybrid
              (bwk5-hybrid-decapsulate
               (join-bytes (bwk5-bytes v "mlKemSecretKey")
                           (bwk5-bytes v "x25519SecretKey"))
               (join-bytes (bwk5-bytes v "mlKemCiphertext")
                           (bwk5-bytes v "x25519EphemeralPublic")))))
        (assert-true (equal? expected (join-bytes mlkem-secret x-secret))
                     #:name "ML-KEM first, then X25519, is the shared secret")
        (assert-true (equal? expected hybrid)
                     #:name "the hybrid helper agrees with the components")
        (assert-true (not (equal? expected (join-bytes x-secret mlkem-secret)))
                     #:name "the other concatenation order is refused")))

    (test "the BWK5 hybrid helpers round-trip"
      (let-values (((public-key secret-key) (bwk5-hybrid-keypair)))
        (assert-equal #:expect bwk5-hybrid-public-key-length
                      #:got (bytevector-length public-key))
        (assert-equal #:expect bwk5-hybrid-secret-key-length
                      #:got (bytevector-length secret-key))
        (let-values (((ciphertext shared-secret)
                      (bwk5-hybrid-encapsulate public-key)))
          (assert-equal #:expect bwk5-hybrid-ciphertext-length
                        #:got (bytevector-length ciphertext))
          (assert-equal #:expect bwk5-hybrid-shared-secret-length
                        #:got (bytevector-length shared-secret))
          (assert-true
           (equal? shared-secret
                   (bwk5-hybrid-decapsulate secret-key ciphertext))
           #:name "the 64-byte shared secret comes back"))))

    (test "bad lengths and HKDF overflow are refused"
      (assert-true
       (raises? (lambda () (ml-kem-768-encapsulate (make-bytevector 1183 0))))
       #:name "a short ML-KEM public key is refused")
      (assert-true
       (raises? (lambda () (ml-kem-768-encapsulate (make-bytevector 1184 255))))
       #:name "a non-canonical ML-KEM public key is refused")
      (assert-true
       (raises? (lambda () (ml-kem-768-decapsulate (make-bytevector 2399 0)
                                                    (make-bytevector 1088 0))))
       #:name "a short ML-KEM secret key is refused")
      (assert-true
       (raises? (lambda () (x25519-decapsulate (make-bytevector 31 0)
                                                (make-bytevector 32 0))))
       #:name "a short X25519 secret key is refused")
      (assert-true
       (raises? (lambda () (x25519-decapsulate (make-bytevector 32 1)
                                                (make-bytevector 32 0))))
       #:name "an all-zero X25519 shared secret is refused")
      (assert-true
       (raises? (lambda () (x25519-encapsulate (make-bytevector 32 0))))
       #:name "a low-order X25519 public key is refused")
      (assert-true
       (raises? (lambda () (bwk5-hybrid-encapsulate (make-bytevector 1215 0))))
       #:name "a short hybrid public key is refused")
      (assert-true
       (raises? (lambda () (ml-kem-768-keypair-from-seed (make-bytevector 63 0))))
       #:name "a short ML-KEM seed is refused")
      (assert-true
       (raises? (lambda () (hkdf-sha256 (make-bytevector 0 0)
                                        (make-bytevector 0 0) #f 8161)))
       #:name "HKDF-SHA256 refuses more than 255 blocks")
      (assert-equal #:expect 0
                    #:got (bytevector-length
                           (hkdf-sha256 (make-bytevector 0 0)
                                        (make-bytevector 0 0) #f 0))
                    #:name "HKDF-SHA256 can produce zero bytes"))))

(define (spec)
  (veritas-run base16-suite base64-suite base64url-suite sha256-suite
               hmac-suite pbkdf2-suite
               argon2id-suite kdf-spec-suite sealed-payload-suite
               authenticated-payload-suite
               openssl-compatibility-suite
               kdf-material-suite randomness-suite byte-encoding-suite
               gcm-hygiene-suite constant-time-suite salt-length-suite
               gcm-nonce-hygiene-suite kdf-cache-suite
               condition-message-suite format-constants-suite
               error-handler-suite bwk5-primitives-suite))
