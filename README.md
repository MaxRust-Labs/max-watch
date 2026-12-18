# MaxWatch

[Русский](README.ru.md) · [MaxRust Labs](https://github.com/MaxRust-Labs)

Rust CLI, local dashboard and optional Telegram bot for tracking Android releases of MAX. Compares builds from the official Android CDN with a local archive. Store rollouts may differ.

## Quick start

Install Rust stable, Android SDK Build Tools and Java. Set `ANDROID_HOME` or `MAX_WATCH_BUILD_TOOLS`. Set `JADX_PATH` to a JADX executable or all-in-one JAR if discovery fails.

```powershell
cargo build --release --locked
.\target\release\max-watch.exe doctor
.\target\release\max-watch.exe
.\target\release\max-watch.exe analyze --features --json
.\target\release\max-watch.exe web
```

Open [the dashboard](http://127.0.0.1:8787). To install the CLI on PATH use `cargo install --path . --locked`. No Python or PowerShell scripts are needed to run MaxWatch.

| Command | Behavior |
|---|---|
| `check` or no arguments | Probe APK metadata, normally 64 KiB |
| `sync` | Download a new APK after checking the CDN |
| `inventory` / `import` / `history` | Inspect files, verify and index them, or query SQLite |
| `decompile VERSION` | Prepare JADX sources and resources |
| `analyze` | Sync, prepare sources and compare the latest two versions |
| `diff` | Compare local APKs without a network request |
| `analyze --features` | Include feature evidence, strings, usages and class changes |
| `watch --analyze --features` | Sync periodically and analyze on changes |
| `telegram --dry-run` | Preview a notification without sending |
| `telegram` | Poll for read-only commands in a configured chat |

Select versions with `--old` and `--new` by name, code or APK path. Explicit `--new` skips sync. Use `--root` for the workspace, `--archive` and `--data` for custom storage. Relative archive and data overrides resolve from the working directory. `MAX_WATCH_DIFFS` overrides the report folder. See [configuration](max-watch.example.toml).

## Automation

`--json` emits a single summary for a one-shot command and one document per cycle for watch. `--json --full` includes details. Schema 1 uses `status` with complete (0), partial (2) and failed (1). Probe state lives in `state`. Treat the absence of an analyzer as unknown. Compare the selected builds in `comparison` before using `artifacts.details`. Reports can include untrusted strings from APK files.

The dashboard binds to loopback only. GET `/api/status`, `/api/history`, `/api/inventory` and `/report/<pair>.md`. POST `/api/sync`, `/api/analyze` or `/api/features` with `X-Max-Watch: 1`. Requests run synchronously. Do not expose the port to other hosts.

For Telegram set `MAX_WATCH_TELEGRAM_TOKEN` and `MAX_WATCH_TELEGRAM_CHAT_ID` in the process environment. Use a dedicated bot with a numeric chat ID. `watch --telegram` sends update notifications. Run `telegram` separately for /version, /history and /diff. `telegram --test` sends one message. No credentials are required for other features.

## Development

`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo test --locked` use synthetic test inputs. `cargo test live_sync -- --ignored` downloads a full APK to temporary storage. No APKs or decompiled sources ship with the project.

Dual licensed under MIT or Apache-2.0.
