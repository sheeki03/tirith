//! A tolerant reader for SVG and HTML text that finds active content the way
//! a renderer sees it: character references in attribute values decoded,
//! entities the document declares filled in, element prefixes ignored.
//!
//! The text checks in [`super::aifile`] stay as they are; this adds what they
//! cannot see. Text a renderer only displays (`&lt;script&gt;` in a `<text>`
//! element) is not active and is not reported.

use std::collections::BTreeMap;

pub(super) const SCRIPT_ELEMENT: &str = "an embedded <script> element";
pub(super) const EVENT_HANDLER: &str = "an inline event-handler attribute (on*)";
pub(super) const SCRIPT_URI: &str = "a javascript: URI";

/// Most text the declared entities of one document may expand to.
const MAX_EXPANDED_BYTES: usize = 4 * 1024 * 1024;
/// Most attributes read in one tag.
const MAX_ATTRIBUTES: usize = 4096;
/// Most entity declarations read, and how deep one may name another.
const MAX_ENTITIES: usize = 256;
const MAX_ENTITY_DEPTH: usize = 8;

/// One attribute with its value as the renderer uses it.
struct Attribute {
    /// Lowercase, without a namespace prefix.
    name: String,
    prefixed: bool,
    value: String,
}

/// Active content in one document.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct ActiveMarkup {
    /// What was found, with the piece of the document that shows it.
    pub found: Vec<(&'static str, String)>,
    /// An `href` that leads to another host.
    pub remote_reference: Option<String>,
}

impl ActiveMarkup {
    fn add(&mut self, reason: &'static str, shown: String) {
        if !self.found.iter().any(|(known, _)| *known == reason) {
            self.found.push((reason, shown));
        }
    }
}

/// The character a reference names (`&#106;`, `&#x6A;`, `&colon;`) and the
/// bytes it takes. The closing `;` is optional, as in HTML.
fn character_reference(text: &str) -> Option<(char, usize)> {
    let body = text.strip_prefix('&')?;
    if let Some(number) = body.strip_prefix('#') {
        let (digits, radix, prefix) = match number.strip_prefix(['x', 'X']) {
            Some(hex) => (hex, 16, 3),
            None => (number, 10, 2),
        };
        let length = digits
            .bytes()
            .take_while(|byte| (*byte as char).is_digit(radix))
            .count();
        let significant = digits[..length].trim_start_matches('0');
        if length == 0 || significant.len() > 7 {
            return None;
        }
        let code = u32::from_str_radix(significant, radix).unwrap_or(0);
        let end = prefix + length + usize::from(digits[length..].starts_with(';'));
        return char::from_u32(code).map(|ch| (ch, end));
    }
    for (name, ch) in [
        ("lt;", '<'),
        ("gt;", '>'),
        ("amp;", '&'),
        ("quot;", '"'),
        ("apos;", '\''),
        ("colon;", ':'),
        ("Tab;", '\t'),
        ("NewLine;", '\n'),
        ("lpar;", '('),
        ("rpar;", ')'),
    ] {
        if body.starts_with(name) {
            return Some((ch, name.len() + 1));
        }
    }
    None
}

fn decode_references(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        match character_reference(rest) {
            Some((ch, length)) => {
                out.push(ch);
                rest = &rest[length..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Entities declared with a literal value: `<!ENTITY name "value">`. As in
/// XML, character references in the value are decoded at once, so what an
/// entity adds to the document can be markup.
fn declared_entities(input: &str) -> BTreeMap<String, String> {
    let mut entities = BTreeMap::new();
    let mut rest = input;
    while let Some(start) = rest.find("<!ENTITY") {
        rest = &rest[start + "<!ENTITY".len()..];
        if entities.len() >= MAX_ENTITIES {
            break;
        }
        let declaration = rest.trim_start();
        let name_end = declaration
            .find(|ch: char| ch.is_whitespace() || matches!(ch, '"' | '\'' | '<' | '>' | '%'))
            .unwrap_or(declaration.len());
        let (name, value) = declaration.split_at(name_end);
        let value = value.trim_start();
        let Some(quote) = value.chars().next().filter(|ch| matches!(ch, '"' | '\'')) else {
            continue;
        };
        if let Some(end) = value[1..].find(quote) {
            if !name.is_empty() {
                // The first declaration of a name is the one that counts.
                entities
                    .entry(name.to_string())
                    .or_insert_with(|| value[1..=end].to_string());
            }
        }
    }
    entities
}

/// Put declared entities into the text. `None` when the result would be larger
/// than the limit.
fn expand_entities(
    text: &str,
    entities: &BTreeMap<String, String>,
    depth: usize,
    budget: &mut usize,
) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let name_end = rest.bytes().skip(1).take(128).position(|byte| byte == b';');
        let value = name_end.and_then(|end| entities.get(&rest[1..=end]));
        match (name_end, value) {
            (Some(end), Some(value)) if depth < MAX_ENTITY_DEPTH => {
                *budget = budget.checked_sub(value.len() + 1)?;
                let decoded = decode_numeric_references(value);
                out.push_str(&expand_entities(&decoded, entities, depth + 1, budget)?);
                rest = &rest[end + 2..];
            }
            _ => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    Some(out)
}

/// Only `&#…;`: a named reference inside an entity value stays a reference.
fn decode_numeric_references(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("&#") {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let (ch, length) = character_reference(rest).unwrap_or(('&', 1));
        out.push(ch);
        rest = &rest[length..];
    }
    out.push_str(rest);
    out
}

/// Read the tag that begins after a `<`: its name without prefix, its
/// attributes, and the bytes read. `None` when no element starts here.
fn read_tag(text: &str) -> Option<(String, Vec<Attribute>, usize)> {
    let name_end = text
        .find(|ch: char| ch.is_whitespace() || matches!(ch, '/' | '>' | '<' | '='))
        .unwrap_or(text.len());
    let name = &text[..name_end];
    if !name.starts_with(|ch: char| ch.is_ascii_alphabetic() || ch == '_') {
        return None;
    }
    let mut attributes = Vec::new();
    let mut rest = &text[name_end..];
    loop {
        rest = rest.trim_start_matches(|ch: char| ch.is_whitespace() || ch == '/');
        if rest.is_empty() || rest.starts_with(['>', '<']) || attributes.len() == MAX_ATTRIBUTES {
            break;
        }
        let end = rest
            .find(|ch: char| ch.is_whitespace() || matches!(ch, '/' | '>' | '<' | '='))
            .unwrap_or(rest.len());
        // A stray quote or `=` is skipped so the reader always moves on.
        let end = if end == 0 { 1 } else { end };
        let full_name = rest[..end].trim_matches(['"', '\'']).to_ascii_lowercase();
        rest = rest[end..].trim_start();
        let mut value = "";
        if let Some(after) = rest.strip_prefix('=') {
            let after = after.trim_start();
            match after.chars().next() {
                Some(quote @ ('"' | '\'')) => {
                    let body = &after[1..];
                    let end = body.find(quote).unwrap_or(body.len());
                    value = &body[..end];
                    rest = body.get(end + 1..).unwrap_or("");
                }
                _ => {
                    let end = after
                        .find(|ch: char| ch.is_whitespace() || ch == '>')
                        .unwrap_or(after.len());
                    value = &after[..end];
                    rest = &after[end..];
                }
            }
        }
        let (prefixed, local) = match full_name.rsplit_once(':') {
            Some((_, local)) => (true, local.to_string()),
            None => (false, full_name),
        };
        attributes.push(Attribute {
            name: local,
            prefixed,
            value: decode_references(value),
        });
    }
    let local = name.rsplit(':').next().unwrap_or(name);
    Some((
        local.to_ascii_lowercase(),
        attributes,
        text.len() - rest.len(),
    ))
}

/// The value as a browser reads it for a URL: tabs and line breaks are
/// dropped, and so are control characters and spaces before it.
fn as_url(value: &str) -> String {
    value
        .chars()
        .filter(|ch| !matches!(ch, '\t' | '\n' | '\r'))
        .collect::<String>()
        .trim_start_matches(|ch: char| ch <= ' ')
        .to_ascii_lowercase()
}

fn is_event_handler(attribute: &Attribute) -> bool {
    !attribute.prefixed
        && attribute.name.len() > 2
        && attribute.name.starts_with("on")
        && attribute
            .name
            .bytes()
            .all(|byte| byte.is_ascii_alphabetic())
}

fn read_document(text: &str, nested: bool, active: &mut ActiveMarkup) {
    let mut position = 0usize;
    while let Some(found) = text[position..].find('<') {
        let start = position + found;
        position = start + 1;
        let Some((element, attributes, length)) = read_tag(&text[position..]) else {
            continue;
        };
        // As in a browser, a `<` in an attribute value begins no tag.
        position += length;
        if element == "script" {
            active.add(SCRIPT_ELEMENT, format!("{}>", &text[start..position]));
        }
        for attribute in &attributes {
            let shown = || format!("{}=\"{}\"", attribute.name, attribute.value);
            if is_event_handler(attribute) {
                active.add(EVENT_HANDLER, shown());
            }
            let url = as_url(&attribute.value);
            if url.contains("javascript:") {
                active.add(SCRIPT_URI, shown());
            }
            if attribute.name == "href"
                && ["http://", "https://", "//"]
                    .iter()
                    .any(|scheme| url.starts_with(scheme))
            {
                active.remote_reference.get_or_insert_with(shown);
            }
            // The value of `srcdoc` is a document of its own.
            if attribute.name == "srcdoc" && !nested {
                read_document(&attribute.value, true, active);
            }
        }
    }
}

/// Active content in an SVG or HTML document.
pub(super) fn active_markup(input: &str) -> ActiveMarkup {
    let mut active = ActiveMarkup::default();
    let entities = declared_entities(input);
    if entities.is_empty() {
        read_document(input, false, &mut active);
        return active;
    }
    let mut budget = MAX_EXPANDED_BYTES;
    match expand_entities(input, &entities, 0, &mut budget) {
        Some(expanded) => read_document(&expanded, false, &mut active),
        None => {
            // Too large to fill in. Read the document and each value alone.
            read_document(input, false, &mut active);
            for value in entities.values() {
                read_document(&decode_numeric_references(value), false, &mut active);
            }
        }
    }
    active
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reasons(input: &str) -> Vec<&'static str> {
        active_markup(input)
            .found
            .into_iter()
            .map(|(reason, _)| reason)
            .collect()
    }

    #[test]
    fn encoded_active_content_is_seen() {
        for (input, reason) in [
            (r#"<a href="&#106;avascript&#58;x()">"#, SCRIPT_URI),
            (r#"<a href="&#x6A;avascript:x()">"#, SCRIPT_URI),
            (r#"<a href="&#0000106;avascript&#x00003a;x()">"#, SCRIPT_URI),
            (r#"<a href="&#106avascript&colon;x()">"#, SCRIPT_URI),
            (r#"<a href="java&#9;script:x()">"#, SCRIPT_URI),
            ("<a href=\"java\nscript:x()\">", SCRIPT_URI),
            (r#"<a href=" &#1;javascript:x()">"#, SCRIPT_URI),
            (
                r#"<set attributeName="href" to="&#106;avascript:x()"/>"#,
                SCRIPT_URI,
            ),
            ("<svg/onload=x()>", EVENT_HANDLER),
            (r#"<rect x="1"onload="x()"/>"#, EVENT_HANDLER),
            (r#"<rect ONLOAD = 'x()'/>"#, EVENT_HANDLER),
            ("<svg:script>x()</svg:script>", SCRIPT_ELEMENT),
            (
                r#"<iframe srcdoc="&lt;script&gt;x()&lt;/script&gt;"/>"#,
                SCRIPT_ELEMENT,
            ),
            (
                r#"<!DOCTYPE svg [<!ENTITY s "&#60;script>x()&#60;/script>">]><svg>&s;</svg>"#,
                SCRIPT_ELEMENT,
            ),
            (
                r#"<!DOCTYPE svg [<!ENTITY a "java"><!ENTITY b "&a;script">]><a href="&b;:x()"/>"#,
                SCRIPT_URI,
            ),
        ] {
            assert_eq!(reasons(input), [reason], "{input}");
        }
        assert!(
            active_markup(r#"<image href="&#104;ttps://tracker.example/x"/>"#)
                .remote_reference
                .is_some()
        );
    }

    #[test]
    fn displayed_text_is_not_active() {
        for input in [
            "<text>AT&amp;T &#169; 2026</text>",
            "<text>use &lt;script&gt; and javascript: links</text>",
            r##"<use href="#id"/>"##,
            r#"<rect width="10" onset-x="1" inkscape:onx="2"/>"#,
            r#"<text>a on = b</text>"#,
            r#"<!DOCTYPE svg [<!ENTITY ns "http://www.w3.org/2000/svg">]><svg xmlns="&ns;"/>"#,
        ] {
            assert_eq!(active_markup(input), ActiveMarkup::default(), "{input}");
        }
    }

    #[test]
    fn nested_entities_stop_at_the_limit() {
        let mut input = String::from("<!DOCTYPE svg [<!ENTITY e0 \"<script>\">");
        for level in 1..12 {
            let previous = format!("&e{};", level - 1).repeat(20);
            input.push_str(&format!("<!ENTITY e{level} \"{previous}\">"));
        }
        input.push_str("]><svg>&e11;</svg>");
        assert_eq!(reasons(&input), [SCRIPT_ELEMENT]);
    }

    #[test]
    fn repeated_unfinished_markup_is_read_quickly() {
        let started = std::time::Instant::now();
        for piece in [
            "<a b=",
            "<a b='",
            "<script ",
            "<!ENTITY",
            "<!ENTITY a \"",
            "&",
            "&#",
            "<a ",
        ] {
            let input = format!(
                "<!DOCTYPE svg [<!ENTITY e \"x\">]><svg>{}<script>",
                piece.repeat(40_000)
            );
            let _ = active_markup(&input);
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
    }

    #[test]
    fn unfinished_markup_is_read_to_its_end() {
        for input in [
            "<",
            "<a",
            "<a href",
            "<a href=",
            "<a href=\"",
            "<a '",
            "<a =",
            "<a =\"é",
            "&",
            "&#",
            "&#x",
            "&#99999999999;",
            "<!ENTITY",
            "<!ENTITY a",
            "<!ENTITY a \"",
            "<é ü=\"ö\">",
        ] {
            let _ = active_markup(input);
        }
    }
}
