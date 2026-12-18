# Feature Discovery — Stage 2 Verification & Synthesis Rubric

Use this rubric after running `max-watch analyze --features --json` and reading `00_index.md`. Every feature reported in `REPORT.md` must be backed by verified code evidence from `./decompiled/<new>/`.

## 1. False-Positive Filter Checklist

Discard or move to **Технический шум** any diff signal caused by:
1. **ProGuard/R8 obfuscation churn:** Renamed `defpackage.*` classes, methods, or local variables (`a`, `b`, `mVar`, `q3j` -> `e6j`) when string literals, `R.*` refs, and control flow are unchanged.
2. **Relocated / inlined helpers:** Code moved between `defpackage/` classes or split into synthetic lambdas (`-$$ExternalSyntheticLambda*`, `it1`, `f62`). Cross-check whether the behavior already existed in `<old>`.
3. **Third-party library updates:** `androidx.*`, `com.google.android.gms.*`, `com.google.android.material.*`, `com.bluelinelabs.conductor.*`, `okhttp3.*`, `kotlinx.*` additions without new `one.me.*` / `ru.oneme.*` callers.
4. **WebRTC wrapper churn:** `one.video.calls.sdk_private.wts.*` obfuscated classes unless a named `one.me.calls.*` / `one.video.calls.sdk.*` entrypoint changed.
5. **Build-bump boilerplate:** Version string bumps (`26.44.1` -> `26.45.0`, `6954` -> `6960`) or static emoji/country/currency data tables.

## 2. How to Verify Each Signal Type in Source Code

- **New `PmsKey` flag (`02_pms_flags_and_usages.md`):**
  1. Check its Java type and default value in the `PmsKey` definition.
  2. Open each call site listed in `02_pms_flags_and_usages.md` (read ~40 lines around the line number).
  3. Trace what the `if (...)` / config parser actually toggles (e.g., whether a UI banner appears, a retry policy changes, or a new endpoint/mode is enabled).
  4. If a flag has `0` callers in `sources/`, mark it explicitly as **"задекларирован в `PmsKey`, логика пока не подключена (server-side / WIP)"**.

- **New UI strings & resources (`01_strings_and_resources.md`):**
  1. Pick non-boilerplate strings (dialogs, titles, buttons, errors, tooltips).
  2. Search `sources/` with `rg -n "R\.string\.<key>"` to locate the exact screen, bottom sheet, or ViewModel using them.
  3. Read the surrounding widget/ViewModel method to confirm the user flow and entry point.

- **New or modified `one.me.*` / `ru.oneme.*` / `one.video.*` classes (`03_new_classes.md`, `04_modified_classes.md`):**
  1. Read constructor / `Bundle` arguments, `onCreateView` / `onViewCreated`, and ViewModel actions.
  2. For deeplink classes (`*DeepLinkRoutes*`, `DeepLinkUri`, `LinkInterceptor*`), inspect enum/when cases and AndroidManifest `<data>` entries to document exact URI routes.
  3. Compare against `<old>` when a modified class has high delta score to confirm what was added vs refactored.

- **`defpackage/` signals (`05_defpackage_signals.md`):**
  1. Never read `sources/defpackage/` wholesale.
  2. Open only the specific `defpackage/<cls>.java` files and line ranges listed in `05_defpackage_signals.md` around new URLs, JSON/MsgPack keys, log messages, or exceptions.
  3. Check callers if needed via `rg` on the enclosing class or method signature.

## 3. Required `REPORT.md` Structure

Write `./diffs/features_<old>_vs_<new>/REPORT.md` in Russian using these 7 sections (omit empty subsections only with an explicit note "не обнаружено"):

1. **Краткая сводка (TL;DR)** — 3–5 главных новинок релиза в одном абзаце или списке.
2. **Новые пользовательские функции** — UI-фичи, новые экраны, шорткаты, редакторы, диалоги, со ссылками на строки `strings.xml`, классы и файлы (с указанием проверяемых доказательств).
3. **Скрытые / экспериментальные функции за `PmsKey`** — таблица: `Флаг` | `Тип и дефолт` | `Что включает / меняет` | `Где используется (файл:строка)` (отдельно отметить флаги без вызовов в коде).
4. **Новые диплинки, протокол, сетевой слой и безопасность** — новые маршруты (`DeepLinkUri`, `*DeepLinkRoutes*`, `AndroidManifest.xml`), опкоды/поля протокола, загрузка/ретраи, 2FA, WebApp/WebView, крипто/integrity.
5. **Заметные улучшения существующих экранов и багфиксы** — подтверждённые изменения в существующих классах (`04_modified_classes.md`) и фиксы стабильности.
6. **Удалённые флаги и устаревший код** — что выпилили или перевели из экспериментов в основной поток (например, удаление `_v1` ресурсов/флагов).
7. **Технический шум (исключено из фич)** — краткий список отфильтрованных изменений (сторонние SDK, перепаковка `wts.*`, таблицы данных, чистый рефакторинг/обфускация).
