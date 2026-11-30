# `surf` Terminal Web Browser & `huesos-web` Engine

HuesOS ships a full-screen TrueColor terminal web browser (`/bin/surf.elf`, aliased as `web`) backed by the pure-Rust `#![no_std]`, `#![forbid(unsafe_code)]` engine crate `crates/huesos-web`.

## Privileged Boundary & Capability Model

Untrusted network payloads (HTTP headers, compressed `gzip`/`deflate` streams, HTML/CSS/Markdown documents, UTF-8/`windows-1251`/`KOI8-R` text, and `PNG`/`JPEG`/`BMP`/`GIF` raster images) are parsed exclusively inside Ring-3 user space by `crates/huesos-web`:

1. **`crates/huesos-web` (`#![no_std]`, `#![forbid(unsafe_code)]`)** — Pure, deterministic parsing and layout core with strict allocation caps:
   - **`url`**: Omnibox query vs. URL vs. LAN IPv4 (`http://192.168.x.x`) heuristics, relative URL resolution, percent-encoding, and automatic DuckDuckGo Lite redirect (`uddg=`) unwrapping.
   - **`http`**: HTTP/1.1 response parser, `Transfer-Encoding: chunked`, RFC 1951/1950/1952 `DEFLATE`/`zlib`/`gzip` decompression (`8 MiB` hard output ceiling), origin-scoped `CookieJar`, and `UTF-8` / `windows-1251` / `KOI8-R` / `ISO-8859-1` charset decoding.
   - **`dom`**: Non-recursive flat-arena HTML5 tokenizer (`MAX_DOM_NODES = 24,576`, `MAX_OPEN_DEPTH = 96`), named & numeric HTML entity decoder, Markdown-to-HTML converter, and prose-density Reader Mode (`select_reader_root`) article extractor.
   - **`image`**: Pure-Rust `PNG` (all 5 scanline filters, `PLTE`/`tRNS`, Adam7 interlace), baseline `JPEG` (`SOF0` 4:4:4 / 4:2:2 / 4:2:0 integer IDCT), `BMP` (8/24/32-bit), and `GIF87a/89a` (LZW) decoders (`MAX_IMAGE_PIXELS = 4,194,304`) paired with an aspect-compensated (`6:7` half-cell) box-averaging 24-bit TrueColor `▀` resampler.
   - **`render`**: Responsive terminal flow layout, multi-column Unicode box-drawing `<table>` grid layout, interactive `<form>` / `<input>` / `<textarea>` / `<select>` / `<button>` controls (`GET` and `POST`), and prefix-free Vimium/Chawan alphabetic link hints (`generate_hint_labels`).
2. **`/bin/surf.elf` (`crates/huesos-userspace/coreutils/src/bin/surf.rs`)** — Ring-3 interactive TUI client:
   - Uses `net-service` (`net::resolve_host`, `TcpStream`) and `huesos-tls` (`TlsClient` TLS 1.3 + `/etc/ssl/certs.pem` X.509v3 verification from `CapKind::BootfsRo`) for network transport.
   - Persists bookmarks (`/etc/web/bookmarks.tsv`), browsing history (`/etc/web/history.tsv`), and downloads (`/var/downloads/<filename>`) through `hxfs-service` capabilities; respects `@caps net=none` and `@caps fs=ro` attenuation cleanly.
   - Renders into the terminal emulator via 24-bit ANSI TrueColor (`\x1b[38;2;...;48;2;...m`) and Cozette `6x13` Cyrillic + typographic + half-block (`U+2580` `▀`) bitmap glyphs in `libcanvas` and `huesos-fb`.
   - Supports full **USB HID Mouse** navigation end-to-end (`driver-host-xhci` -> `driver-manager` persistent mouse mux -> `terminal` `12×18` pixel arrow cursor + SGR 1006 `\x1b[<cb;col;rowM`/`m` -> `hsh` -> `/bin/surf.elf`), enabling complete mouse-only operation without memorizing TUI shortcuts.

## USB Mouse Controls

| Mouse Input | Action |
| :--- | :--- |
| **Move / Hover** | Highlights toolbar/tab buttons (`BG_HOVER`), focuses hovered links/form controls, and previews target URLs in the status bar |
| **Left Click** | Follows links, edits `<input>` / toggles `<select>` / submits `<form>`, switches tabs, clicks `[+ Вкл]` / `[? Спр]` / `[× Вых]`, clicks Row-2 toolbar (`[←]`, `[→]`, `[Обн]`, `[Дом]`, `[★]`, `[Чит]`, `[Карт]`, `[Скач]`) or Omnibox URL bar, and clicks status-bar quick actions (`[↑]`, `[↓]`, `[Закл]`, `[Ист]`, `[Код]`) |
| **Middle Click** | Opens hovered link in a new tab, or closes the clicked tab on Row 1 |
| **Right Click** | Cancels modal input or navigates **Back** in tab history |
| **Wheel / Scrollbar** | Scrolls viewport smoothly (`WheelUp` / `WheelDown`) or jumps/drags proportionally along the right-edge `█`/`│` scrollbar |

## Keybindings Summary

| Key | Action |
| :--- | :--- |
| `f` | Vimium / Chawan alphabetic link & form hints (`[a]`, `[s]`, `[d]`, ...) |
| `o` / `Ctrl+L` | Omnibox URL / DuckDuckGo search prompt |
| `j` / `k`, `↑` / `↓`, `PgUp` / `PgDn`, `Space` | Scroll viewport (`g` / `G` jump to top / bottom) |
| `Tab`, `]` / `[` | Cycle next / previous interactive link or form control |
| `Enter` | Follow link, edit `<input>`, toggle checkbox/select, or submit `<form>` |
| `H` / `L` (`Backspace`) | Navigate Back / Forward in tab history |
| `r` | Toggle distraction-free Reader Mode |
| `i` | Toggle inline TrueColor `▀` image fetching & rendering |
| `t` / `w` / `1..9` | Open new tab / close tab / switch tab `1..9` |
| `b` / `B` / `Y` | Bookmark current page / open Bookmarks / open History |
| `/`, `n` / `N` | Incremental in-page text search, next / previous match |
| `d` / `v` / `R` | Download resource to `/var/downloads/` / toggle HTML source & HTTP headers / reload |
| `q` | Quit `surf` |
