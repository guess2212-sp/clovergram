# CloverGram (HorusGram Desktop + Rust hybrid)

Локальная рабочая копия на базе `plshours/HorusGram-Desktop` (`v1.0.0`, коммит `dbcaed4`) с гибридным Rust-модулем для свободного перемещения и локального сохранения порядка папок чатов.

## Что сделано

### 1. Rust-движок `rust/clover_filters` (staticlib, C ABI, zero deps)
- `src/order.rs` — чистая логика порядка вкладок:
  - `merge_order` — накладывает сохранённый порядок на серверный список (удалённые ID отбрасываются, новые дописываются в конец, дубликаты убираются).
  - `reorder` — перемещает любую разблокированную вкладку, включая **«Все» (`FilterId(0)`)**, влево/вправо в пределах `[0, unlocked_limit)`.
  - `move_relative` — сдвиг на `delta` (`-1` влево, `+1` вправо) с проверками границ и лимита.
  - `build_server_order` — для не-Premium аккаунтов переставляет `FilterId(0)` в начало **только в исходящем RPC-запросе** к Telegram (локальный порядок не трогается, а порядок остальных папок синхронизируется между устройствами).
- `src/store.rs` — потокобезопасное атомарное JSON-хранилище (`tdata/clover_filters_order.json`, схема v1, запись через временный файл + `sync_all` + `rename`, восстановление при битом JSON, изоляция по `userId`).
- `src/lib.rs` и `include/clover_filters.h` — C99/C++20 ABI с `catch_unwind` и проверками указателей/буферов.
- `tests/cpp_bridge_test.cpp` — интеграционный тест C++20 ↔ Rust под MSVC (`/MT` и `/MTd`).

### 2. Интеграция с C++/Qt и CMake
- `Telegram/cmake/clover_filters.cmake` — автоматически собирает `clover_filters` через `cargo build --release` (на Windows MSVC — с `RUSTFLAGS=-C target-feature=+crt-static` под `/MT` Telegram Desktop и линковка `kernel32`, `ntdll`, `dbghelp`, `synchronization`, `ws2_32`, `bcrypt`, `userenv`, `advapi32`). Поддерживает `-DCLOVER_FILTERS_PREBUILT_LIB=...`.
- `Telegram/SourceFiles/hoursgram/filters/clover_filters_bridge.{h,cpp}` — C++-обёртка над C ABI с ленивой инициализацией хранилища в `cWorkingDir() + "tdata"`.
- `Telegram/SourceFiles/data/data_chat_filters.{h,cpp}` — применение локального порядка при `received()` и `applyOrder()`, сохранение и `BuildServerOrder` в `applyAndSyncOrder()` / `saveOrder()`, фикс `lookupId()` для не-Premium аккаунтов с перемещённой вкладкой «Все».
- `Telegram/SourceFiles/ui/widgets/chat_filters_tabs_strip.cpp` — снят блок `addPinnedInterval(0, 1)` и `moveAllToFront()` (работает и для «Все», и при `hideAllChatsFolder`), добавлены пункты контекстного меню **«← Переместить влево»** и **«Переместить вправо →»**, добавлен трекинг `lastIds` (на случай одинаковых названий папок).
- `Telegram/SourceFiles/ui/widgets/chat_filters_tabs_slider.cpp` — фикс `>= left` при правом клике ровно по границе вкладки.
- `Telegram/SourceFiles/window/window_filters_menu.cpp` — аналогично разблокирован перенос «Все» и подключён Rust-движок для вертикальной панели папок.
- `.github/workflows/native-windows.yml` и `.github/docker/Dockerfile` — добавлен Rust stable toolchain для CI-сборок Windows и Linux.

## Быстрая проверка Rust + C++ ABI

```powershell
Set-Location rust\clover_filters
cargo test
$env:RUSTFLAGS = '-C target-feature=+crt-static'
cargo build --release --target x86_64-pc-windows-msvc
```

Полная сборка самого Telegram Desktop требует инициализации git-сабмодулей и зависимостей (`Qt 6`, `FFmpeg`, `WebRTC` и т. д.) через:

```powershell
git submodule update --init --recursive --depth 1
Telegram\build\prepare\win.bat silent
cd Telegram
configure.bat x64 -D DESKTOP_APP_DISABLE_AUTOUPDATE=ON -D DESKTOP_APP_DISABLE_CRASH_REPORTS=ON -D TDESKTOP_API_ID=2040 -D TDESKTOP_API_HASH=b18441a1ff607e10a989891a5462e627
cmake --build .. --config Release --target Telegram
```

> Внимание: при сборке в VS 2026 убедись, что выбран toolset `14.44` (либо завершена установка Visual Studio Build Tools).
