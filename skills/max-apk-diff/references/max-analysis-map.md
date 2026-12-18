# MAX (`ru.oneme.app`) Reverse-Engineering Map

Class names inside `sources/defpackage/` are obfuscated and change on every release. Locate key protocol and integrity components by invariant strings/types rather than hardcoded filenames.

## Invariant Anchors

| Component | Search Pattern (`rg`) | What to Inspect |
| :--- | :--- | :--- |
| **Opcodes enum** | `"AUTH_LOGIN_CHECK_PASSWORD"` and `"NOTIF_STORIES_UPDATE"` | Added, removed, or renumbered opcodes (`new <cls>("NAME", idx, opcode, ...)`) |
| **Feature flags (`PmsKey`)** | `Lone/me/sdk/prefs/PmsProperty;` | New/removed server-controlled flags and experiments |
| **Integrity Java entrypoint** | `sources/one/me/callssdk/CallsSdkInitializer.java` | `calculateMeta` logic, `sizeLimit` (20 bytes for `.dex`, `-1` for `.so`), ABI filtering |
| **Integrity JNI native** | `lib/<abi>/libmax.so` | Presence/size changes, `"initializeSessionSeed"` / `"(Landroid/content/Context;[B[B)[B"` |
| **`UserAgent` / version constants** | `"ONEME"` or `appVersion` / `buildNumber` | `appVersion`, `buildNumber`, `osVersion`, `deviceLocale`, `screen` format |
| **Framing (`ver = 10`)** | `"LZ4"` / `"ZSTD"` or packet header packing | Any changes to 10-byte big-endian frame header or compression |
| **Auth / Session payloads** | `"callsSeed"`, `"chatCacheFingerprint"`, `"passwordChallenge"` | New fields in `SESSION_INIT (6)`, `AUTH_REQUEST (17)`, `AUTH (18)`, `LOGIN (19)` |
| **Root certificates** | `res/raw/` (`ministry_of_digital_*`, `rootca_*`) | Updated Russian Ministry of Digital / root CA certificates |

## `max-rust` Sync Checklist

When a new MAX version introduces changes, check which crates in `max-rust/crates/` are affected:
1. `max-integrity` (`crates/max-integrity/src/lib.rs`): Add new `for_max_<ver>` / update `latest_for_abi`, `latest_arm64`, and `Default` with new `sigHash`, `dexMeta`, `soMeta`.
2. `max-proto` (`crates/max-proto/`): Update `MAX_APP_VERSION`, `MAX_BUILD_NUMBER`, opcodes, and any modified payload structs.
3. `max-core` / `max-client`: Update session baseline selection or `UserAgent` migration logic if version defaults changed.
