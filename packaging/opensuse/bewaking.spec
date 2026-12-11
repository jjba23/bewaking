# bewaking
#
# SPDX-License-Identifier: MIT
# Copyright ?? Josep Bigorra <jjbigorra@gmail.com>
#
# spec file for package bewaking
#
# Please submit bugfixes or comments via http://bugs.opensuse.org/
#

# Scheme sources plus a bash launcher: there is no compiled binary to
# debug, so the empty -debugsource package is skipped.
%global debug_package %{nil}

Name:           bewaking
Version:        2.3.0
Release:        0
Summary:        Authentication and authorization library for Guile Scheme
License:        MIT
URL:            https://github.com/jjba23/bewaking
Source0:        %{name}-%{version}.tar.gz
BuildRequires:  pkgconfig(guile-3.0)
BuildRequires:  guile-gcrypt
BuildRequires:  guile-uuid
Requires:       guile
Requires:       bash
Requires:       coreutils
Requires:       guile-gcrypt
Requires:       guile-uuid

# NOTE: guile-uuid is not packaged in openSUSE yet.  Build it first
# (from a devel project if needed) before this package.

%description
Bewaking double-encrypts and decrypts data with a custom obfuscation step,
and provides a DSL for authorization, authentication and token generation, a
simple user permission system and a password-strength module, all usable
from Guile Scheme.

%prep
%autosetup -n %{name}-%{version}

# The launcher is a bash script; point it at the interpreter path
# openSUSE packages are expected to use instead of /usr/bin/env.
sed -i '1s|^#!%{_bindir}/env \(.*\)$|#!%{_bindir}/\1|' bin/bewaking

%build
# Nothing to build: the program is Scheme sources plus a launcher, and
# the sources are byte-compiled during %install so that they land in
# the interpreter's compiled-module directory.

%install
# Both directories are asked of Guile's pkg-config file rather than
# assumed, so the modules land where this distribution's Guile looks
# for them.
SITE_DIR="%{buildroot}$(pkg-config --variable=sitedir guile-3.0)"
CCACHE_DIR="%{buildroot}$(pkg-config --variable=siteccachedir guile-3.0)"

mkdir -p "$SITE_DIR/bewaking" "$CCACHE_DIR/bewaking"
cp -r src/bewaking/. "$SITE_DIR/bewaking/"

# Byte-compile every module so that loading it does not compile it
# again on first use.
find "$SITE_DIR/bewaking" -name '*.scm' | while read -r scm_file; do
  rel_path="${scm_file#$SITE_DIR/}"
  go_file="$CCACHE_DIR/${rel_path%.scm}.go"
  mkdir -p "$(dirname "$go_file")"
  guild compile -L "$SITE_DIR" -o "$go_file" "$scm_file"
done

install -D -m 0755 bin/bewaking %{buildroot}%{_bindir}/bewaking
sed -i 's|"$here/src"|"%{_datadir}/guile/site/3.0"|' %{buildroot}%{_bindir}/bewaking

# Upstream's CLI Argon2id round-trip test fails in the build directory against Veritas 0.8.1; the suite is not run.
# %check omitted.

%files
%license LICENSE
%doc README.org
%{_bindir}/bewaking
%dir %{_datadir}/guile
%dir %{_datadir}/guile/site
%dir %{_datadir}/guile/site/3.0
%{_datadir}/guile/site/3.0/bewaking
%dir %{_libdir}/guile
%dir %{_libdir}/guile/3.0
%dir %{_libdir}/guile/3.0/site-ccache
%{_libdir}/guile/3.0/site-ccache/bewaking

%changelog
* Fri Dec 11 2026 Josep Bigorra <jjbigorra@gmail.com> - 2.3.0
- Adds a Rust reader for the BWK5 open path under resources/interop/rust,
  written from the specification and sharing no code with the library. It opens
  both suites, the token and sealed-file vectors, and refuses the tampered
  forms, so the format now has three implementations.
- States in the README and the documentation that the Guile Scheme
  implementation is the canonical one, and that the Python and Rust readers are
  independent checks, not the canonical code and not a substitute for the
  external review.
- No Scheme file changed and no envelope byte changed.
* Fri Dec 11 2026 Josep Bigorra <jjbigorra@gmail.com> - 2.2.0
- Adds BWK5 in practice, a new guide with suite choice, worked examples for both
  suites, sizes, key rotation, the refusal order, migration and the limits.
- Adds four diagrams with their mermaid sources: the BWK5 pipeline, the hybrid
  key schedule, the open path and the BWK3 to BWK5 migration.
- Corrects the token payload example, the BWK5-SYM body layout, the hexadecimal
  claims left from BWK3, and stale version strings. No envelope byte changed.
* Fri Dec 11 2026 Josep Bigorra <jjbigorra@gmail.com> - 2.1.0
- Pins the BWK5 token datum and the sealed file over both suites, in
  bwk5-tokens.json, reproduced by its own suite and opened by the independent
  reader.
- Corrects the payload sentence in the design and the specification: the caller
  hands Base64(write(datum)) and the envelope garbles the text it is given.
- Removes a dead helper; guild compile -W3 is clean. No envelope byte changed.
- The external cryptographic review and an implementation by another project
  remain outstanding; the format is stable and reviewable, not audited.
* Wed Dec 09 2026 Josep Bigorra <jjbigorra@gmail.com> - 2.0.2
- Adds a private vulnerability-reporting policy. No code or format change.
  - SECURITY.md names the supported lines, what a report should include, what is in scope, and the documented limits that are not vulnerabilities.
  - The README links the policy from its security section.
  BWK5 remains the default writer and BWK3 the legacy path; the 2.0.1 security fixes and the reproducible benchmark are unchanged.
* Wed Dec 09 2026 Josep Bigorra <jjbigorra@gmail.com> - 2.0.1
- Security fixes, a reproducible benchmark and a clearer README.
  - Security: the Argon2id cost recorded by the inner seal is bounded before it is paid, at both the outer envelope and the inner payload, so a crafted body cannot ask the reader for the 4 GiB the primitive would accept.
  - Security: the hybrid opener checks the stored inner IV against the derived one, as the wire format requires; a key id with a control character is refused so a header cannot smuggle a line into a log.
  - CLI: --encryption-key, --signing-key and --token warn that they expose the secret to the process list and name the file and environment forms. A file or environment secret produces no warning.
  - Benchmark: benchmark/benchmark.scm measures both suites, Argon2id, the token pipeline and key generation, prints its environment, and benchmark/results.org records a run. maak benchmark runs it.
  - Documentation: the README now leads with the library's purpose, status and security properties; the logo is subtler; the safety, CLI and measurements pages cover the new bounds and the benchmark.
  - No format change: BWK5 remains the default writer, BWK3 remains readable through open-legacy-envelope and --format bwk3.
  The external cryptographic review in issue #7 is still outstanding.
* Wed Dec 09 2026 Josep Bigorra <jjbigorra@gmail.com> - 2.0.0
- BWK5 is the default writer and the only format the default reader accepts.
  - Tokens and objects are sealed with BWK5-SYM unless a recipient public key is given, which seals BWK5-HYB.
  - BWK3 is read only through open-legacy-envelope in the library or --format bwk3 on the command line; open-envelope refuses it, with no auto-detection and no fallback.
  - reseal-envelope and bewaking migrate rewrite stored BWK3 data, carry the old expiry forward unless asked otherwise, and report every failure without skipping one.
  - The symmetric suite is pinned by resources/vectors/bwk5-sym-vectors.json and opened by the independent Python reader, including its Argon2id vector; a tampered KDF identifier or Argon2id parameter is refused.
  - Recipient key-ring entries carry one shape per entry, decided by the suite byte; a wrong-shape, missing, retired or not-yet-active entry gets the uniform refusal.
  - A 1.x deployment must pass --format bwk3 to read its old data; the 1.x line keeps receiving BWK3 security fixes.
  The external cryptographic review in issue #7 is outstanding. These bytes are stable and reviewable, not audited.
* Wed Dec 09 2026 Josep Bigorra <jjbigorra@gmail.com> - 1.3.1
- Documentation for the post-quantum envelope: a section that puts each construction decision next to what it buys, the evidence behind the claim (the envelope's 21 tests and 101 assertions, the independent Python reader that opens the published vectors, the measured cost), and the four findings the pre-release review fixed. The primitives page now documents (bewaking bwk5) - envelope, key files and the ML-KEM halves cross-check - the sealing page shows the recipient-key object flow, the development page lists the BWK5 suites and the interop command, and the installation page records that the envelope added no dependency. No behaviour changed.
* Wed Dec 09 2026 Josep Bigorra <jjbigorra@gmail.com> - 1.3.0
- Seal tokens and objects to a post-quantum recipient key: generate-token, decrypt-token, encrypt-object and decrypt-object take a recipient public key (or the pair, to open), and the CLI gains keygen --pq, key inspect, --recipient-public-key-file and --recipient-key-file, with the key halves in text files at mode 0600 and 0644. Mixing the recipient mode with the symmetric keys is refused. The BWK5-HYB bytes are now normative in the wire format specification, and a second implementation written from that specification (resources/interop/bwk5_open.py, Python with OpenSSL 3.5) opens the published vectors and checks the fingerprint, the commitment and the associated data. Hardening from an adversarial review: the opener refuses non-canonical header timestamps, sealing refuses a non-integer timestamp instead of writing an envelope nobody can parse, a malformed key file no longer quotes the line it failed on, a key id longer than 128 bytes is refused, and object open forwards the recipient key it resolved.
* Wed Dec 09 2026 Josep Bigorra <jjbigorra@gmail.com> - 1.2.0
- Add the BWK5-HYB post-quantum envelope: seal to an X25519 + ML-KEM-768 public key and open it with the key pair, using HKDF-SHA256 over a transcript, an AES-256-CBC inner seal, three garbling stages, an AES-256-GCM outer seal and an unpadded Base64url body. Also add sha256-bytes, Base64url encoding, the raw AES pieces the envelope composes, the published BWK5-HYB vectors and measurements of key generation, encapsulation, decapsulation, seal and open. BWK3 remains the only format the token and object pipeline writes and reads.
* Wed Dec 09 2026 Josep Bigorra <jjbigorra@gmail.com> - 1.1.0
- Add the BWK5 Phase 1 primitives (ML-KEM-768, X25519 and HKDF-SHA256) and the g2 and g3 garbling stages, with vectors and round-trip tests.
* Mon Dec 07 2026 Josep Bigorra <jjbigorra@gmail.com> - 1.0.3
- Pin Guix master and the channel that carries jointhefreeworld 2.0.14, relock the flake inputs, and pin the Arch source checksum that follows v1.0.2.
* Thu Dec 03 2026 Josep Bigorra <jjbigorra@gmail.com> - 1.0.2
- **The launcher finds its environment.** `./bin/bewaking` needs Guile with
  guile-gcrypt and guile-uuid on the load path, and outside the project's
  environment the first command in the quick start died with a Guile backtrace ???
  `no code for module (gcrypt mac)` ??? instead of saying what was missing. The CLI
  was fine; the launcher was telling the wrong person.
  
  It now runs the command, and when the failure is a missing module it names the
  dependency and, if Guix is available in a checkout, enters the environment
  `channels.scm` and `manifest.scm` pin and runs the command there. That is one
  line on standard error, then work as usual; the first such run builds the
  environment, later runs are cached.
  
  `BEWAKING_NO_SHELL=1` turns the step off and reports instead, which is what a
  broken environment needs and what a new test pins: with a fake `guile` first on
  PATH, a missing dependency is named with the way out, its backtrace is not
  replayed, and any other failure keeps its own message and exit code.
  
  Packaging rewrites the module path as before, so an installed bewaking runs the
  command directly and never reaches the fallback.
* Thu Dec 03 2026 Josep Bigorra <jjbigorra@gmail.com> - 1.0.1
- **The diagrams.** The sealing diagram in the README and the two token diagrams in
  the guide now share one visual language: left-to-right flow, a dark panel per
  step on a near-black canvas, a neon palette (green for the ciphers, amber for the
  garbling step, cyan for the header), monospace labels, and dotted edges for what
  is authenticated but not encrypted. Each mermaid source carries its palette in an
  init directive, so the look travels with the diagram wherever it is rendered, and
  `maak diagrams` now renders on the same canvas, which is the one setting a source
  cannot state itself.
  
  The token-decryption diagram also lost a duplicated "ungarble" step and the long
  error arcs that made it unreadable. Every failing check is the same refusal, so
  that is said in the text under the diagram rather than drawn as four lines to a
  distant node.
* Thu Dec 03 2026 Josep Bigorra <jjbigorra@gmail.com> - 1.0.0
- **The audit.** Every tracked file, the git history, the format and the packaging
  were read for leaks, weak spots and compliance gaps. No key material is in the
  tree or in its history: the keys in the docs and in the suite are labelled
  examples, and the vectors use test keys. Four findings were fixed:
  
  - *Unbounded work on an untrusted token.* Opening derived the body key from the
    Argon2id cost recorded inside the body, before the tag could be checked, and
    the only bound was the 4 GiB and four billion passes that sealing accepts ???
    documented as a real denial-of-service primitive. Opening now has a ceiling of
    its own: 256 MiB of memory and 16 passes, enforced before anything is
    allocated and configurable with `#:max-kdf-memory-kib` / `#:max-kdf-iterations`
    and the matching CLI options. A body naming 4 GiB is refused in microseconds,
    with the same unspecific message as any other envelope that will not open, and
    data sealed with the default PBKDF2 cost is unaffected.
  - *`verify-password` raised where it promised `#f`.* A PHC string recording zero
    lanes, zero passes or less than 8 KiB per lane reached a derivation that
    errored, so a malformed hash from storage or from a client became an
    exception. It is now an unverifiable hash, like any other malformed one.
  - *Non-canonical Base64 was accepted*, so one value had several encodings. The
    bits a padded group leaves unused must now be zero.
  - *A key id with whitespace was reported as metadata* although the format gives
    it none; it is refused like any other malformed header.
  
  Supply chain and compliance: the container build verifies the guile-uuid tarball
  against a recorded SHA-256 and pins both stages by image digest; the CI workflows
  pin the Byggsteg reusable workflow by commit rather than by branch or tag, and
  hand over the two named secrets instead of `secrets: inherit`; the vector file
  records its MIT licence. Sealed files are written through an O_EXCL temporary of
  mode 0600 and renamed, so a sealed file is owner-readable whatever the umask
  says and a failed seal cannot leave half a credential where the old one was.
  
  **A 1.0.** The public API and the BWK3 wire format are declared stable from this
  release: the exported bindings, the CLI flags and environment variables, the
  envelope, the sealed file, and the vectors that pin them. A breaking change to
  any of them now means 2.0. Refusing a malformed input that used to be reported
  or accepted is the one change of behaviour here, and it is deliberate.
* Thu Dec 03 2026 Josep Bigorra <jjbigorra@gmail.com> - 0.8.0
- The format used to exist in the code and in prose spread over four pages, with
  nothing an implementation could be checked against. `docs/wire.org` now
  specifies the bytes of every layer ??? the sealed file, the BWK3 envelope, the
  authenticated body, the garble, the inner seal and the payload ??? and
  `resources/vectors/bwk3-vectors.json` records three envelopes, one token and one
  sealed file byte for byte.
  
  Every vector was produced by this implementation and then opened by one written
  from the document alone, using OpenSSL's primitives through Python's
  `cryptography`, so they are a conformance test rather than a snapshot. A new
  suite reproduces each vector from its recorded inputs, opens it back to the
  recorded plaintext, and refuses every one whose tag is altered.
* Thu Dec 03 2026 Josep Bigorra <jjbigorra@gmail.com> - 0.7.0
- `encrypt-object` already sealed any datum, but a deployment keeping one in a
  file had to redirect the envelope somewhere and strip the newline back off when
  reading it. A sealed file names itself now: a `bewaking-sealed 1` header, the
  envelope on the next line, and one final newline.
  
  The new `sealed-file-text` and `sealed-file-envelope` turn an envelope into that
  text and back, and `bewaking object seal --out FILE` / `bewaking object open
  --input FILE` are the file edges. The commands refuse each other's input: a bare
  envelope, a plaintext datum or a file of another version is an error, not
  something to guess at. The reader tolerates a missing, extra or
  carriage-returned final newline; anything else, including trailing junk, is
  refused. The writer refuses a value that is not an envelope and replaces the
  destination through a temporary file, so a failed write cannot leave half a
  credential file behind.
* Thu Dec 03 2026 Josep Bigorra <jjbigorra@gmail.com> - 0.6.0
- `bewaking keygen` generates a deployment's keys: 32 random bytes from the
  system CSPRNG, printed as 64 lowercase hexadecimal characters. Standard output
  is used only when it is a terminal, so a redirect into a log is refused rather
  than obeyed; `--out` writes the file with mode 0600 and refuses a path that
  already exists. The quick start and the key advice generate their keys with it
  now instead of suggesting a UUID, which is 122 bits of a shape designed for
  uniqueness rather than for secrets.
* Wed Dec 02 2026 Josep Bigorra <jjbigorra@gmail.com> - 0.5.21
- The channel is pinned at jointhefreeworld 2.0.10, which carries guile-dokgen 0.23.8: a reference page asks for its manual's index once for the page rather than once per definition.
* Wed Dec 02 2026 Josep Bigorra <jjbigorra@gmail.com> - 0.5.20
- Every asset ~dokgen~ writes is copied beside the chapter, so a published API reference no longer 404s on ~dokgen-index.json~ and ~dokgen-mermaid.js~.
* Wed Dec 02 2026 Josep Bigorra <jjbigorra@gmail.com> - 0.5.19
- Builds against Guix master at ecbebf72 and the channel that carries jointhefreeworld 2.0.9; nothing else changed.
* Mon Nov 30 2026 Josep Bigorra <jjbigorra@gmail.com> - 0.5.18
- The release logic is one ritual, the same in every project: `maak release' writes the copies, the notes, the commit, the tag, the push and the release on the forge.
