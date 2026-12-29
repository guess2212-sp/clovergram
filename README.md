<p align="center">
  <img src=".github/assets/logo.png" width="160" alt="CloverGram">
</p>

<h1 align="center">CloverGram Desktop</h1>

<p align="center">
  <b>Неофициальный Telegram-клиент (C++20 / Qt 6 + Rust-гибрид)</b><br>
  Свободное перемещение и локальное сохранение порядка папок (включая «Все»), встроенный музыкальный плеер, редактор кода и кастомизация.
</p>

## Возможности

- **Гибрид C++ / Rust (`rust/clover_filters`)**: перетаскивание любой вкладки папок (включая «Все» без Telegram Premium), пункты правого клика «← Переместить влево» / «Переместить вправо →», атомарное локальное сохранение порядка по аккаунтам в `tdata/clover_filters_order.json`.
- **Музыка**: отдельный плеер, плейлисты, очередь, тексты песен, 5-полосный эквалайзер.
- **HM Code**: встроенный редактор кода.
- **Кастомизация**: графитовый интерфейс, темы, видео-фоны, матовое стекло, скрытие чатов, кружки из видео.

Подробности по Rust-модулю и сборке см. в [README_CLOVERGRAM.md](README_CLOVERGRAM.md).

## Лицензия

CloverGram Desktop — неофициальный клиент Telegram под лицензией **GPLv3** с исключением OpenSSL, унаследованным от [Telegram Desktop](https://github.com/telegramdesktop/tdesktop). Обязательные уведомления и атрибуция стороннего кода сохранены в [LICENSE](LICENSE), [LEGAL](LEGAL) и [NOTICE.md](NOTICE.md).
