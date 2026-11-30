# SwiftSFTP-OpenSSL

OpenSSL libcrypto sources prepared for [SwiftSFTP](https://github.com/RuiNelson/SwiftSFTP).
This repository contains the unmodified upstream submodule, the preparation script and
the prepared C sources and headers. SwiftPM compiles these files for the destination;
there are no precompiled binaries or consumer-side generation tools.

## Layout

| Path | Purpose |
| --- | --- |
| `Vendor/openssl` | Upstream OpenSSL, pinned to an exact stable release tag |
| `Scripts/generate-openssl-sources.py` | Reproducible source preparation and adaptations |
| `Sources/OpenSSLCrypto` | Prepared C source snapshot (portable C, plus 64-bit Arm and x86-64 assembly for Apple and Linux/Android), headers and upstream license |
| `Sources/OpenSSLCrypto/UPSTREAM.json` | Upstream revision, release tag, configuration and file hashes |
| `Package.swift` | Standalone SwiftPM package for building and testing `OpenSSLCrypto` |
| `Scripts/check-openssl-release.py` | Stable release detection and GitHub Issue deduplication |

SwiftSFTP includes this repository as a submodule and builds its `OpenSSLCrypto` target
directly from the prepared snapshot. Each SwiftSFTP commit therefore selects an exact
source revision. The original OpenSSL checkout is used only by maintainers and verification;
it is never modified or compiled directly by consumers.
Its `update = none` submodule setting keeps consumer checkouts small and avoids
fetching OpenSSL's unrelated test submodules. Maintainers initialize it explicitly
with `git submodule update --init --checkout Vendor/openssl` before preparation.

## Configuration

The generator uses OpenSSL's Configure dependency graph and source generators in a
temporary directory. It builds libcrypto with default and legacy providers in portable
C (`no-asm`), supports LP64 and ILP32 destinations, disables dynamic provider/configuration
loading and uses system entropy on Apple platforms. Algorithms that SwiftSFTP and libssh2 do not use (the SM
family, Camellia, ARIA, TLS and the certificate formats, among others) are disabled; `OPTIONS` in the generator lists
them with their reasons.

On 64-bit Arm and x86-64 Apple platforms and Linux/Android, OpenSSL's own assembly is built
instead (AES, GCM, SHA, ChaCha, Poly1305, P-256, X25519 and Montgomery multiplication); every other
destination, Windows included, keeps the portable C. The generator runs Configure for both object formats and
commits both outputs, and `swiftsftp_asm.h` chooses at compile time. Hardware features are
detected at run time. See SwiftSFTP's `Documentation/OpenSSLSourceBuild.md` for how it works.

Public headers use the `SwiftSFTP_OpenSSL/` namespace. Public C functions keep their source
names and receive private `SwiftSFTP_OpenSSL_` linker names; internal symbols are hidden.
This prevents interference from another SDK's OpenSSL/BoringSSL headers or symbols.

The `OpenSSLCrypto` target uses SwiftPM's `.disableWarning("conversion")` and
`.disableWarning("double-promotion")` settings to suppress Clang's implicit-conversion
warnings, including integer narrowing, signedness, floating-point, boolean and enum
conversions, as well as promotion from `float` to `double`. Other warnings remain
enabled. These settings apply only when compiling the OpenSSL target; consumer code
keeps its normal diagnostics. No warning pragmas or unsafe SwiftPM compiler flags
are needed.

## Updating OpenSSL

The daily GitHub Actions workflow checks the official upstream stable tags at 08:23 UTC.
When a newer stable release exists it opens one Issue for that release, including the
maintenance steps. Alpha, beta and development tags are ignored. An existing open or
closed Issue prevents repeated notifications for the same release. Updates are reviewed
and committed by a maintainer.

```sh
git clone --recurse-submodules https://github.com/RuiNelson/SwiftSFTP-OpenSSL.git
cd SwiftSFTP-OpenSSL
python3 Scripts/check-openssl-release.py
git submodule update --init --checkout Vendor/openssl
git -C Vendor/openssl fetch origin tag openssl-X.Y.Z
git -C Vendor/openssl checkout --detach openssl-X.Y.Z
python3 Scripts/generate-openssl-sources.py
python3 Scripts/generate-openssl-sources.py --check
python3 -m unittest discover -s Tests/Scripts
swift build
swift test
./format.sh
```

Confirm `PRE_RELEASE_TAG` in `Vendor/openssl/VERSION.dat` is empty. Review upstream changes
and commit the pin, prepared sources and manifest fingerprint together. Maintainers need
Python 3.9+, Perl and Make for preparation; consumers need only SwiftPM and the destination SDK.
The generator preserves upstream license notices and records all adaptations in the script.
It also embeds source directories and exclusions in `Package.swift`, with a snapshot
fingerprint. The manifest is self-contained, so SwiftPM can evaluate it while resolving
a remote Git dependency before checking out the prepared source tree.

After publishing the commit, update `Vendor/SwiftSFTP-OpenSSL` in SwiftSFTP and run its
`Scripts/update-openssl-manifest.py` to refresh the parent manifest fingerprint. Validate
SwiftSFTP's package and crypto coexistence tests before committing the new submodule pin.

The workflow can also run manually from GitHub Actions. GitHub may
[disable scheduled workflows after 60 days without repository activity](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule);
re-enable this workflow if that happens.

## License

Preparation scripts and package configuration use the [Apache License 2.0](LICENSE).
Prepared OpenSSL files retain their upstream [Apache License 2.0](Sources/OpenSSLCrypto/LICENSE.txt)
and copyright notices.
