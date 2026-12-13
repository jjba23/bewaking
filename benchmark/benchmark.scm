;; bewaking
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; The reproducible benchmark. Run it from the repository root:
;;
;;     maak benchmark > benchmark/results.org
;;
;; or, inside the pinned environment:
;;
;;     guix shell -m manifest.scm -- guile -L ./src \
;;       benchmark/benchmark.scm > benchmark/results.org
;;
;; It prints an Org document: the environment it ran in, and one row per
;; operation with the minimum, median and mean wall time over a fixed number of
;; runs. Timing is noisy, so the median is the number to quote and the minimum
;; is what a quiet process sees. The environment block is part of the result:
;; a measurement without its machine, Guile and libgcrypt versions is not
;; reproducible.
;;
;; The script measures the library directly. It does not go through the CLI, so
;; process startup and argument parsing are outside every number.
;;
;;; Code:

(use-modules (ice-9 format)
             (ice-9 textual-ports)
             (srfi srfi-1)
             (srfi srfi-11)
             (bewaking bewaking)
             (bewaking bwk5)
             (bewaking crypto))

;; The vector keys are 32-byte hex strings, used as text exactly as a caller
;; would: the KDF hashes the characters, not the decoded bytes.
(define encryption-key
  "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0")
(define signing-key
  "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f")

(define cheap-argon2id
  (list (cons 'kdf 'argon2id)
        (cons 'memory-kib 8192)
        (cons 'iterations 1)
        (cons 'parallelism 1)))

(define (now)
  "Return the monotonic wall clock in seconds."
  (/ (get-internal-real-time) 1.0 internal-time-units-per-second))

(define (median xs)
  (let* ((sorted (sort xs <))
         (n (length sorted))
         (mid (quotient n 2)))
    (if (odd? n)
        (list-ref sorted mid)
        (/ (+ (list-ref sorted (- mid 1)) (list-ref sorted mid)) 2.0))))

(define (mean xs)
  (/ (apply + xs) (length xs)))

(define* (measure operation payload runs thunk)
  "Run @var{thunk} @var{runs} times after three warm-up calls, and print a row."
  (do ((i 0 (+ i 1))) ((= i 3)) (thunk))
  (let* ((times (map (lambda (_)
                       (let ((start (now)))
                         (thunk)
                         (* 1000.0 (- (now) start))))
                     (iota runs)))
         (best (apply min times))
         (middle (median times))
         (average (mean times)))
    (format #t "| ~a | ~a | ~,3f | ~,3f | ~,3f | ~a |~%"
            operation payload best middle average runs)
    (force-output)))

(define (clean value)
  "Trim @var{value}, drop a leading colon and any surrounding quotes."
  (let* ((trimmed (string-trim-both value))
         (uncolon (if (string-prefix? ":" trimmed)
                      (string-trim-both (substring trimmed 1))
                      trimmed)))
    (if (and (string-prefix? "\"" uncolon)
             (string-suffix? "\"" uncolon)
             (> (string-length uncolon) 1))
        (substring uncolon 1 (- (string-length uncolon) 1))
        uncolon)))

(define (read-first-line file prefix)
  "Return the rest of the first line of @var{file} that starts with @var{prefix}."
  (call-with-input-file file
    (lambda (port)
      (let loop ((line (get-line port)))
        (cond ((eof-object? line) "unknown")
              ((string-prefix? prefix line)
               (clean (substring line (string-length prefix))))
              (else (loop (get-line port))))))))

(define (cpu-model)
  (or (read-first-line "/proc/cpuinfo" "model name")
      "unknown"))

(define (os-name)
  (or (read-first-line "/etc/os-release" "PRETTY_NAME=")
      "unknown"))

(define (kernel-release)
  (or (read-first-line "/proc/sys/kernel/osrelease" "")
      "unknown"))

(define (environment)
  (format #t "#+title: Bewaking benchmark~%")
  (format #t "#+date: ~a~%" (strftime "%Y-%m-%d" (localtime (current-time))))
  (format #t "#+options: toc:nil~%~%")
  (format #t "* Environment~%")
  (format #t "| Item | Value |~%")
  (format #t "|------+-------|~%")
  (format #t "| Command | ~a |~%"
          "guix shell -m manifest.scm -- guile -L ./src benchmark/benchmark.scm")
  (format #t "| Guile | ~a |~%" (version))
  (format #t "| libgcrypt | ~a |~%" (libgcrypt-version))
  (format #t "| OS | ~a |~%" (os-name))
  (format #t "| Kernel | ~a |~%" (kernel-release))
  (format #t "| CPU | ~a |~%" (cpu-model))
  (format #t "~%"))

(define (results-header)
  (format #t "* Results~%")
  (format #t "| Operation | Payload | Min (ms) | Median (ms) | Mean (ms) | Runs |~%")
  (format #t "|-----------+---------+----------+-------------+-----------+------|~%"))

(define (benchmark-sym label payload runs)
  (let ((sealed (seal-envelope #:plaintext payload
                               #:encryption-key encryption-key
                               #:signing-key signing-key)))
    (measure "seal BWK5-SYM" label runs
             (lambda ()
               (seal-envelope #:plaintext payload
                              #:encryption-key encryption-key
                              #:signing-key signing-key)))
    ;; The first open pays both key derivations; every later open of the same
    ;; token is answered by the derived-key cache, which is what a session
    ;; cookie hits on every request after the first.
    (measure "open BWK5-SYM (first open)" label runs
             (lambda ()
               (clear-kdf-cache!)
               (open-envelope #:sealed sealed
                              #:encryption-key encryption-key
                              #:signing-key signing-key)))
    (measure "open BWK5-SYM (warm cache)" label runs
             (lambda ()
               (open-envelope #:sealed sealed
                              #:encryption-key encryption-key
                              #:signing-key signing-key)))))

(define (benchmark-hyb label payload runs public-key secret-key)
  (let ((sealed (bwk5-hyb-seal #:plaintext payload
                               #:recipient-public-key public-key)))
    (measure "seal BWK5-HYB" label runs
             (lambda ()
               (bwk5-hyb-seal #:plaintext payload
                              #:recipient-public-key public-key)))
    (measure "open BWK5-HYB" label runs
             (lambda ()
               (bwk5-hyb-open #:sealed sealed
                              #:recipient-public-key public-key
                              #:recipient-secret-key secret-key)))))

(define (benchmark-argon2id payload runs)
  (let ((sealed (seal-envelope #:plaintext payload
                               #:encryption-key encryption-key
                               #:signing-key signing-key
                               #:kdf cheap-argon2id)))
    (measure "seal BWK5-SYM (Argon2id, 8 MiB)" "256 B" runs
             (lambda ()
               (seal-envelope #:plaintext payload
                              #:encryption-key encryption-key
                              #:signing-key signing-key
                              #:kdf cheap-argon2id)))
    (measure "open BWK5-SYM (Argon2id, 8 MiB, first open)" "256 B" runs
             (lambda ()
               (clear-kdf-cache!)
               (open-envelope #:sealed sealed
                              #:encryption-key encryption-key
                              #:signing-key signing-key)))
    (measure "open BWK5-SYM (Argon2id, 8 MiB, warm cache)" "256 B" runs
             (lambda ()
               (open-envelope #:sealed sealed
                              #:encryption-key encryption-key
                              #:signing-key signing-key)))))

(define (owner-details)
  '((id . "benchmark-owner")
    (email . "benchmark@example.com")
    (name . "Benchmark")
    (permissions read)))

(define (benchmark-token runs)
  (let ((token (generate-token #:encryption-key encryption-key
                               #:signing-key signing-key
                               #:get-owner-details owner-details)))
    (measure "generate-token (BWK5-SYM)" "small" runs
             (lambda ()
               (generate-token #:encryption-key encryption-key
                               #:signing-key signing-key
                               #:get-owner-details owner-details)))
    (measure "decrypt-token (BWK5-SYM, first open)" "small" runs
             (lambda ()
               (clear-kdf-cache!)
               (decrypt-token #:token token
                              #:encryption-key encryption-key
                              #:signing-key signing-key)))
    (measure "decrypt-token (BWK5-SYM, warm cache)" "small" runs
             (lambda ()
               (decrypt-token #:token token
                              #:encryption-key encryption-key
                              #:signing-key signing-key)))))

(define (benchmark-keys)
  (measure "hybrid key pair (X25519 + ML-KEM-768)" "-" 20
           (lambda () (bwk5-hybrid-keypair)))
  (measure "ML-KEM-768 key pair" "-" 20
           (lambda () (ml-kem-768-keypair)))
  (measure "X25519 key pair" "-" 50
           (lambda () (x25519-keypair))))

(environment)
(format #t "The library was called directly; process startup and CLI parsing are~%")
(format #t "outside every number. Each row is the wall time of one call, after~%")
(format #t "three warm-up calls. The median is the number to quote.~%~%")
(results-header)

;; Small payloads are cheap enough to run often; the 1 MiB case is run less
;; because each call spends its time in the cipher and the permutations.
(benchmark-sym "0 B" "" 200)
(benchmark-sym "256 B" (make-string 256 #\x) 200)
(benchmark-sym "1 KiB" (make-string 1024 #\x) 100)
(benchmark-sym "1 MiB" (make-string (* 1024 1024) #\x) 10)
(benchmark-argon2id (make-string 256 #\x) 20)

(let-values (((public-key secret-key) (bwk5-hybrid-keypair)))
  (benchmark-hyb "0 B" "" 100 public-key secret-key)
  (benchmark-hyb "256 B" (make-string 256 #\x) 100 public-key secret-key)
  (benchmark-hyb "1 KiB" (make-string 1024 #\x) 50 public-key secret-key))

(benchmark-token 200)
(benchmark-keys)

(format #t "~%")
(format #t "* What this does not measure~%")
(format #t "The benchmark covers the library calls a request or a file operation~%")
(format #t "makes. It does not measure a process, a database, a network round~%")
(format #t "trip or the CLI's startup, and a 1 MiB hybrid envelope is left out~%")
(format #t "because the KEM material dominates it: the design's 1 MiB case is a~%")
(format #t "round-trip test, not a timing one.~%~%")
(format #t "An open row marked \"first open\" clears the derived-key cache before~%")
(format #t "every call, so it pays both key derivations; a \"warm cache\" row is~%")
(format #t "the same token opened again, which is what a session cookie does on~%")
(format #t "every request after the first. Sealing draws a fresh salt each time,~%")
(format #t "so it never hits the cache.~%")
