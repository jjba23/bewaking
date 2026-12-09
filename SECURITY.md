# Security policy

## Supported versions

- **2.x** is the current line and receives security fixes.
- **1.x** keeps receiving BWK3 security fixes for the stated maintenance window.
  New features land on 2.x only.

## Reporting a vulnerability

Do **not** open a public issue. Email <jjbigorra@gmail.com> with `SECURITY` in
the subject.

Please include:

- the bewaking version, the Guile and libgcrypt versions, and the platform;
- a minimal reproducer, or the exact envelope and the keys that open it (test
  keys only, never a production secret);
- the impact you believe it has, and which component it affects: the library,
  the CLI, the BWK5/BWK3 format, the vectors, or the interop script.

You will get an acknowledgement, a coordinated disclosure timeline, and credit
in the release notes unless you ask otherwise. Please leave a reasonable window
for a fix before publishing.

## Scope

In scope: the Scheme library, the command-line tool, the BWK5 and BWK3 formats,
the published vectors, and the scripts in `resources/interop/` and
`benchmark/`.

Out of scope: vulnerabilities in libgcrypt, Guile or OpenSSL itself. Those
belong upstream; a report here can still say that bewaking's use of them makes
the issue reachable.

## Known limits, not vulnerabilities

These are documented properties of the design. A report that depends on one
should say so rather than present it as a new finding:

- the format has not had an external cryptographic review; it is implemented
  twice and pinned by vectors, which is not the same thing;
- the three garbling stages are fixed, public permutations: obfuscation, not
  encryption, and not counted as a security layer;
- a stolen recipient secret key opens every envelope sealed to it; there is no
  forward secrecy against recipient key compromise;
- there is no sender authentication: anyone with the recipient public key can
  seal a valid envelope;
- Guile's garbage collector and the process memory are not wiped on exit; the
  library cannot promise that a key never reaches a core dump.

The threat model and the full list are in `docs/security.org`.
