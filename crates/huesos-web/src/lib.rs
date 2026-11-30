//! Pure-Rust `#![no_std]`, `#![forbid(unsafe_code)]` HuesOS Web Engine crate:
//! - `url`: URL parser, relative resolver, DuckDuckGo redirect unwrapper, omnibox heuristics
//! - `http`: HTTP/1.1 framing, `chunked`, RFC 1951/1950/1952 `DEFLATE`/`zlib`/`gzip`, cookies,
//!   and UTF-8 / `windows-1251` / `KOI8-R` / `ISO-8859-1` charset decoding
//! - `dom`: Bounded arena HTML5 tokenizer/DOM builder, entity decoder, Markdown & Reader Mode
//! - `image`: Pure-Rust `PNG`, `JPEG`, `BMP`, `GIF` decoders + 24-bit TrueColor `▀` resampler
//! - `render`: Terminal flow & box-drawing table layout, `<form>` widgets, and Vimium link hints

#![no_std]
#![forbid(unsafe_code)]
#![allow(
    clippy::needless_range_loop,
    clippy::too_many_arguments,
    clippy::manual_range_contains,
    clippy::collapsible_if,
    clippy::collapsible_else_if,
    clippy::collapsible_match,
    clippy::type_complexity,
    clippy::large_enum_variant
)]

extern crate alloc;

pub mod dom;
pub mod http;
pub mod image;
pub mod render;
pub mod url;

use alloc::format;
use alloc::string::String;

/// Generate HTML for built-in `about:home`, `about:help`, `about:bookmarks`, and `about:history`.
pub fn builtin_about_html(
    page: &str,
    bookmarks: &[(String, String)],
    history: &[(String, String)],
) -> String {
    match page {
        "bookmarks" => {
            let mut html = String::from(
                "<!DOCTYPE html><html><head><title>Закладки — HuesOS Surf</title></head><body>\
                 <h1>★ Закладки (/etc/web/bookmarks.tsv)</h1>\
                 <p><a href=\"about:home\">← На стартовую</a> · Нажмите <code>b</code> на любой странице, чтобы добавить или удалить закладку.</p>",
            );
            if bookmarks.is_empty() {
                html.push_str("<blockquote>Пока нет сохранённых закладок. Откройте сайт и нажмите <code>b</code>!</blockquote>");
            } else {
                html.push_str("<ol>");
                for (url, title) in bookmarks {
                    html.push_str("<li><a href=\"");
                    push_html_attr(&mut html, url);
                    html.push_str("\">");
                    push_html_text(&mut html, if title.is_empty() { url } else { title });
                    html.push_str("</a> <small>(");
                    push_html_text(&mut html, url);
                    html.push_str(")</small></li>");
                }
                html.push_str("</ol>");
            }
            html.push_str("</body></html>");
            html
        }
        "history" => {
            let mut html = String::from(
                "<!DOCTYPE html><html><head><title>История — HuesOS Surf</title></head><body>\
                 <h1>История переходов (/etc/web/history.tsv)</h1>\
                 <p><a href=\"about:home\">← На стартовую</a> · Последние открытые страницы:</p>",
            );
            if history.is_empty() {
                html.push_str("<blockquote>История пока пуста.</blockquote>");
            } else {
                html.push_str("<ol>");
                for (url, title) in history.iter().rev().take(100) {
                    html.push_str("<li><a href=\"");
                    push_html_attr(&mut html, url);
                    html.push_str("\">");
                    push_html_text(&mut html, if title.is_empty() { url } else { title });
                    html.push_str("</a> <small>— ");
                    push_html_text(&mut html, url);
                    html.push_str("</small></li>");
                }
                html.push_str("</ol>");
            }
            html.push_str("</body></html>");
            html
        }
        "help" => String::from(
            "<!DOCTYPE html><html><head><title>Справка — HuesOS Surf</title></head><body>\
             <h1>Справка по управлению HuesOS Surf</h1>\
             <p><a href=\"about:home\">← Вернуться на стартовую</a></p>\
             <h2>Управление мышью (USB HID)</h2>\
             <table>\
               <tr><th>Действие мыши</th><th>Результат</th></tr>\
               <tr><td><b>Левый клик</b></td><td>Переход по ссылке, нажатие кнопок панели (<code>[←]</code> <code>[→]</code> <code>[Обн]</code> <code>[Дом]</code> <code>[★]</code> <code>[Чит]</code> <code>[Карт]</code> <code>[Скач]</code>), выбор вкладки, ввод в адресную строку и редактирование форм</td></tr>\
               <tr><td><b>Средний клик</b> (колёсико)</td><td>Открыть ссылку в новой вкладке или закрыть вкладку</td></tr>\
               <tr><td><b>Правый клик</b></td><td>Назад по истории страницы</td></tr>\
               <tr><td><b>Колёсико / скроллбар справа</b></td><td>Прокрутка страницы вверх/вниз или прыжок к нужной позиции</td></tr>\
             </table>\
             <h2>Клавиатурные сокращения</h2>\
             <table>\
               <tr><th>Клавиши</th><th>Действие</th></tr>\
               <tr><td><code>f</code></td><td>Быстрые буквенные метки ссылок [a][s][d] (Vimium / Chawan)</td></tr>\
               <tr><td><code>o</code> / <code>Ctrl+L</code></td><td>Ввод URL или поискового запроса в адресную строку</td></tr>\
               <tr><td><code>↑/↓</code>, <code>j/k</code>, <code>PgUp/PgDn</code></td><td>Плавный скролл страницы (<code>g</code> / <code>G</code> — в начало/конец)</td></tr>\
               <tr><td><code>Tab</code>, <code>]</code> / <code>[</code></td><td>Следующая / предыдущая ссылка или поле формы</td></tr>\
               <tr><td><code>Enter</code></td><td>Открыть ссылку, редактировать поле ввода или отправить форму</td></tr>\
               <tr><td><code>H</code> / <code>L</code> (<code>Backspace</code>)</td><td>Назад / Вперёд по истории вкладки</td></tr>\
               <tr><td><code>r</code></td><td>Переключить Reader Mode (чистый текст статьи без меню)</td></tr>\
               <tr><td><code>i</code></td><td>Переключить загрузку и TrueColor-рендер картинок (<code>▀</code>)</td></tr>\
               <tr><td><code>t</code> / <code>w</code> / <code>1..9</code></td><td>Новая вкладка / закрыть вкладку / переключить вкладку</td></tr>\
               <tr><td><code>b</code> / <code>B</code> / <code>Y</code></td><td>Добавить в закладки / открыть закладки / история</td></tr>\
               <tr><td><code>/</code>, <code>n</code> / <code>N</code></td><td>Поиск текста на странице, следующее / предыдущее совпадение</td></tr>\
               <tr><td><code>d</code> / <code>v</code> / <code>R</code></td><td>Скачать в /var/downloads / исходный HTML + заголовки / обновить</td></tr>\
               <tr><td><code>q</code></td><td>Выход из браузера</td></tr>\
             </table></body></html>",
        ),
        _ => {
            let mut html = format!(
                "<!DOCTYPE html><html><head><title>HuesOS Surf — Стартовая</title></head><body>\
                 <h1>HuesOS Surf · Терминальный Веб-Браузер</h1>\
                 <p>Чистый Rust <code>#![forbid(unsafe_code)]</code> · TLS 1.3 · Таблицы · Формы · Reader Mode · TrueColor <code>▀</code> картинки.</p>\
                 <form action=\"https://html.duckduckgo.com/html/\" method=\"get\">\
                   <input type=\"text\" name=\"q\" placeholder=\"Поиск в Интернете (DuckDuckGo)...\" />\
                   <button type=\"submit\">Найти</button>\
                 </form>\
                 <h2>Быстрые ссылки</h2>\
                 <table>\
                   <tr><th>Портал</th><th>Раздел</th><th>Локальная сеть и сервисы</th></tr>\
                   <tr>\
                     <td><a href=\"https://ru.m.wikipedia.org/wiki/%D0%97%D0%B0%D0%B3%D0%BB%D0%B0%D0%B2%D0%BD%D0%B0%D1%8F_%D1%81%D1%82%D1%80%D0%B0%D0%BD%D0%B8%D1%86%D0%B0\">Википедия (RU)</a></td>\
                     <td><a href=\"https://www.opennet.ru/\">OpenNET.ru</a></td>\
                     <td><a href=\"http://192.168.1.1/\">Роутер 192.168.1.1</a></td>\
                   </tr>\
                   <tr>\
                     <td><a href=\"https://en.m.wikipedia.org/wiki/Main_Page\">Wikipedia (EN)</a></td>\
                     <td><a href=\"https://habr.com/ru/articles/\">Habr (Статьи)</a></td>\
                     <td><a href=\"http://192.168.0.1/\">Роутер 192.168.0.1</a></td>\
                   </tr>\
                   <tr>\
                     <td><a href=\"https://html.duckduckgo.com/html/\">DuckDuckGo Lite</a></td>\
                     <td><a href=\"https://news.ycombinator.com/\">Hacker News</a></td>\
                     <td><a href=\"http://example.com/\">example.com (HTTP тест)</a></td>\
                   </tr>\
                   <tr>\
                     <td><a href=\"about:bookmarks\">★ Закладки ({})</a></td>\
                     <td><a href=\"about:history\">История ({})</a></td>\
                     <td><a href=\"about:help\">? Все горячие клавиши</a></td>\
                   </tr>\
                 </table>\
                 <blockquote>Управление мышью и клавиатурой: кликайте по ссылкам, вкладкам, кнопкам панели и адресной строке, крутите колёсико (ПКМ — назад, СКМ — новая вкладка), или нажмите <code>f</code> для меток <code>[a]</code> и <code>o</code> для ввода адреса.</blockquote>",
                bookmarks.len(),
                history.len(),
            );
            if !bookmarks.is_empty() {
                html.push_str("<h3>Избранное</h3><ul>");
                for (u, t) in bookmarks.iter().take(6) {
                    html.push_str("<li><a href=\"");
                    push_html_attr(&mut html, u);
                    html.push_str("\">");
                    push_html_text(&mut html, if t.is_empty() { u } else { t });
                    html.push_str("</a></li>");
                }
                html.push_str("</ul>");
            }
            html.push_str("</body></html>");
            html
        }
    }
}

fn push_html_text(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
}

fn push_html_attr(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use crate::dom::{decode_html_entities, parse_html, select_reader_root};
    use crate::http::{
        decode_chunked_body, decode_text_body, decompress_gzip, parse_http_response, CookieJar,
    };
    use crate::image::{decode_image, HalfBlockImage};
    use crate::render::{generate_hint_labels, layout_document, FormState, LayoutOptions};
    use crate::url::{parse_omnibox, parse_url, resolve_url, UrlScheme};

    #[test]
    fn test_url_omnibox_and_ddg_unwrap() {
        let router = parse_omnibox("192.168.1.1");
        assert_eq!(router.scheme, UrlScheme::Http);
        assert_eq!(router.host, "192.168.1.1");
        assert_eq!(router.path, "/");

        let domain = parse_omnibox("habr.com/ru/articles");
        assert_eq!(domain.scheme, UrlScheme::Https);
        assert_eq!(domain.host, "habr.com");
        assert_eq!(domain.path, "/ru/articles");

        let query = parse_omnibox("rust microkernel os");
        assert_eq!(query.scheme, UrlScheme::Https);
        assert_eq!(query.host, "html.duckduckgo.com");
        assert!(query.path.contains("q=rust+microkernel+os"));

        let wrapped =
            parse_url("https://duckduckgo.com/l/?uddg=https%3A%2F%2Fwww.opennet.ru%2Fnews%2F");
        assert!(wrapped.is_ok());
        if let Ok(u) = wrapped {
            assert_eq!(u.host, "www.opennet.ru");
            assert_eq!(u.path, "/news/");
        }

        let base = parse_omnibox("https://example.com/docs/guide/intro.html");
        let rel = resolve_url(&base, "../api/index.html#top");
        assert!(rel.is_some());
        if let Some(r) = rel {
            assert_eq!(r.path, "/docs/api/index.html");
            assert_eq!(r.fragment.as_deref(), Some("top"));
        }
    }

    #[test]
    fn test_gzip_chunked_and_cp1251_http() {
        // Valid RFC 1952 gzip payload for "Hello HuesOS!"
        let gz: [u8; 33] = [
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xf3, 0x48, 0xcd, 0xc9,
            0xc9, 0x57, 0xf0, 0x28, 0x4d, 0x2d, 0xf6, 0x0f, 0x56, 0x04, 0x00, 0x5b, 0x01, 0x5d,
            0x29, 0x0d, 0x00, 0x00, 0x00,
        ];
        let dec = decompress_gzip(&gz, 1024);
        assert!(dec.is_ok());
        if let Ok(bytes) = dec {
            assert_eq!(bytes.as_slice(), b"Hello HuesOS!");
        }

        let chunked = b"5\r\nHello\r\n8\r\n, World!\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_body(chunked).as_slice(), b"Hello, World!");

        // Windows-1251 bytes for "Привет" (0xCF 0xF0 0xE8 0xE2 0xE5 0xF2)
        let cp1251 = [0xCFu8, 0xF0, 0xE8, 0xE2, 0xE5, 0xF2];
        let txt = decode_text_body(&cp1251, Some("text/html; charset=windows-1251"));
        assert_eq!(txt, "Привет");

        let raw_http = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=abc123; Path=/\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n<h1>\r\n7\r\nHi</h1>\r\n0\r\n\r\n";
        let parsed = parse_http_response(raw_http);
        assert!(parsed.is_ok());
        if let Ok(resp) = parsed {
            assert_eq!(resp.status_code, 200);
            assert_eq!(resp.body.as_slice(), b"<h1>Hi</h1>");
            let mut jar = CookieJar::new();
            let u = parse_omnibox("https://example.com/index.html");
            jar.store_from_url(&u, &resp.set_cookies);
            assert_eq!(jar.header_value_for(&u).as_deref(), Some("sid=abc123"));
        }
    }

    #[test]
    fn test_dom_entities_reader_and_layout() {
        assert_eq!(
            decode_html_entities("&laquo;Привет&nbsp;&mdash; №1&#33;&raquo;"),
            "«Привет — №1!»"
        );

        let html = "<html><head><title>Тест</title></head><body>\
            <nav><a href='/a'>Menu 1</a> <a href='/b'>Menu 2</a></nav>\
            <article><h1>Заголовок</h1><p>Это длинный абзац основной статьи, содержащий более ста двадцати символов осмысленного русского текста с пунктуацией, чтобы алгоритм режима чтения выбрал именно этот блок, а не навигационное меню сверху.</p>\
            <table><tr><th>Имя</th><th>Статус</th></tr><tr><td>RTL8821CE</td><td>OK</td></tr></table>\
            <form action='/search' method='get'><input name='q' value='doom'/><button type='submit'>Go</button></form>\
            </article></body></html>";
        let dom = parse_html(html);
        assert_eq!(dom.title, "Тест");
        let reader_id = select_reader_root(&dom);
        assert_eq!(dom.nodes[reader_id].tag(), Some("article"));

        let page_url = parse_omnibox("https://example.com/");
        let mut fstate = FormState::default();
        let rendered = layout_document(
            &dom,
            &page_url,
            LayoutOptions {
                width: 80,
                reader_mode: true,
                show_images: false,
            },
            &mut fstate,
            &[],
        );
        let plain = rendered.to_plain_text();
        assert!(plain.contains("Заголовок"));
        assert!(plain.contains("RTL8821CE"));
        assert!(!plain.contains("Menu 1"));

        let sub = rendered.build_form_submission(0, &fstate, None);
        assert!(sub.is_some());
        if let Some(s) = sub {
            assert_eq!(s.url.as_string(), "https://example.com/search?q=doom");
        }
    }

    #[test]
    fn test_prefix_free_hints_and_bmp_halfblocks() {
        let hints = generate_hint_labels(40);
        assert_eq!(hints.len(), 40);
        for i in 0..hints.len() {
            for j in 0..hints.len() {
                if i != j {
                    assert!(!hints[j].starts_with(&hints[i]));
                }
            }
        }

        // Minimal 2x2 24-bit BMP image
        let mut bmp = Vec::from(
            &[
                b'B', b'M', 70, 0, 0, 0, 0, 0, 0, 0, 54, 0, 0, 0, 40, 0, 0, 0, 2, 0, 0, 0, 2, 0, 0,
                0, 1, 0, 24, 0, 0, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0,
            ][..],
        );
        // Bottom row (2 BGR pixels + 2 pad bytes), Top row (2 BGR pixels + 2 pad bytes)
        bmp.extend_from_slice(&[0, 0, 255, 0, 255, 0, 0, 0]);
        bmp.extend_from_slice(&[255, 0, 0, 255, 255, 255, 0, 0]);
        let decoded = decode_image(&bmp);
        assert!(decoded.is_ok());
        if let Ok(img) = decoded {
            assert_eq!(img.width, 2);
            assert_eq!(img.height, 2);
            let hb = HalfBlockImage::from_decoded(&img, 20, 10, (11, 14, 20));
            assert!(hb.is_some());
        }

        let home_html = super::builtin_about_html("home", &[], &[]);
        let home_dom = parse_html(&home_html);
        let mut home_fs = FormState::default();
        let home_doc = layout_document(
            &home_dom,
            &parse_omnibox("about:home"),
            LayoutOptions {
                width: 88,
                reader_mode: false,
                show_images: false,
            },
            &mut home_fs,
            &[],
        );
        let home_txt = home_doc.to_plain_text();
        assert!(home_txt.contains("HuesOS Surf"));
        assert!(home_txt.contains("DuckDuckGo"));

        // Verify exact character-level hit testing across 2D multi-column table links
        let mut found_hits = 0usize;
        for (line_idx, line) in home_doc.lines.iter().enumerate() {
            let width = line.plain_text().chars().count();
            for col in 0..width {
                if home_doc.hit_test_line_col(line_idx, col).is_some() {
                    found_hits += 1;
                }
            }
        }
        assert!(found_hits >= 40);
    }

    #[test]
    fn test_raw_deflate_and_cookie_security_boundaries() {
        // Raw RFC 1951 deflate stream (gzip payload stripped of 10-byte header and 8-byte trailer)
        let raw_deflate: [u8; 15] = [
            0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xf0, 0x28, 0x4d, 0x2d, 0xf6, 0x0f, 0x56, 0x04,
            0x00,
        ];
        let mut pkt = Vec::from(
            &b"HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Type: text/plain\r\n\r\n"[..],
        );
        pkt.extend_from_slice(&raw_deflate);
        let parsed = parse_http_response(&pkt);
        assert!(parsed.is_ok());
        if let Ok(resp) = parsed {
            assert_eq!(resp.body.as_slice(), b"Hello HuesOS!");
        }

        let mut jar = CookieJar::new();
        let https_admin = parse_omnibox("https://example.com/admin/panel");
        let https_other = parse_omnibox("https://example.com/administrator");
        let http_admin = parse_omnibox("http://example.com/admin/panel");
        jar.store_from_url(
            &https_admin,
            &[
                alloc::string::String::from("tok=sec1; Path=/admin; Secure"),
                alloc::string::String::from("pub=ok1; Path=/admin"),
            ],
        );
        assert_eq!(
            jar.header_value_for(&https_admin).as_deref(),
            Some("tok=sec1; pub=ok1")
        );
        // Must NOT match `/administrator` (RFC 6265 path boundary)
        assert_eq!(jar.header_value_for(&https_other), None);
        // `Secure` cookie must NOT leak over plain HTTP
        assert_eq!(
            jar.header_value_for(&http_admin).as_deref(),
            Some("pub=ok1")
        );

        // `Max-Age=0` deletes the cookie
        jar.store_from_url(
            &https_admin,
            &[alloc::string::String::from(
                "pub=deleted; Path=/admin; Max-Age=0",
            )],
        );
        assert_eq!(jar.header_value_for(&http_admin), None);
    }

    #[test]
    fn test_narrow_tables_headings_about_pages_and_tiny_images_never_panic() {
        // 8-column table on a 40-column viewport forces `col_w == 4` sub-cells containing
        // `<h1>`/`<h2>` — previously panicked inside `.clamp(8, width.saturating_sub(2))`.
        let narrow_table_html = "<html><head><title>Узкий заголовок</title></head><body>\
            <table><tr>\
            <td><h1>A</h1></td><td><h2>Б</h2></td><td><h1>В</h1></td><td><h2>Г</h2></td>\
            <td><h1>Д</h1></td><td><h2>Е</h2></td><td><select></select></td><td><a href='/x'>Ы</a></td>\
            </tr></table>\
            <article><p>Длинный русский текст статьи для проверки режима чтения при экстремально малой ширине экрана без паники.</p></article>\
            </body></html>";
        let dom = parse_html(narrow_table_html);
        let base = parse_omnibox("https://example.com/");
        for &w in &[0usize, 1, 4, 8, 9, 10, 24, 40, 168] {
            for &reader in &[false, true] {
                let mut fs = FormState::default();
                let doc = layout_document(
                    &dom,
                    &base,
                    LayoutOptions {
                        width: w,
                        reader_mode: reader,
                        show_images: true,
                    },
                    &mut fs,
                    &[],
                );
                assert!(!doc.lines.is_empty());
            }
        }

        // Built-in `about:*` pages with Cyrillic bookmarks & history
        let bms = [(
            alloc::string::String::from("https://habr.com/ru/"),
            alloc::string::String::from("Хабр — статьи & <тест>"),
        )];
        let hist = [(
            alloc::string::String::from("http://example.com/"),
            alloc::string::String::from("Example"),
        )];
        for path in ["home", "help", "bookmarks", "history", "unknown"] {
            let html = super::builtin_about_html(path, &bms, &hist);
            let adom = parse_html(&html);
            let aurl = parse_omnibox(&alloc::format!("about:{path}"));
            let mut fs = FormState::default();
            let rendered = layout_document(
                &adom,
                &aurl,
                LayoutOptions {
                    width: 80,
                    reader_mode: false,
                    show_images: true,
                },
                &mut fs,
                &[],
            );
            assert!(!rendered.lines.is_empty());
            let hints = generate_hint_labels(rendered.items.len());
            assert_eq!(hints.len(), rendered.items.len());
        }

        // 1x1 and 3x1 tracking-pixel images resampled to half-block cells
        let one_px = crate::image::DecodedImage {
            width: 1,
            height: 1,
            rgba: alloc::vec![10, 20, 30, 255],
        };
        let hb = HalfBlockImage::from_decoded(&one_px, 40, 20, (0, 0, 0));
        assert!(hb.is_some());
    }
}
