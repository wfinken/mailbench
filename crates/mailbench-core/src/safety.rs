//! Signs of phishing in one message. Links are read, never opened.
use crate::{pattern, text::*, Finding, Status};
use mailparse::{MailHeaderMap, ParsedMail};
use std::collections::BTreeSet;

/// Often-imitated names. The second list also reads as ordinary words or first names, so it's only used for domains.
const BRANDS: &[&str] = &[
    "paypal",
    "microsoft",
    "google",
    "amazon",
    "netflix",
    "facebook",
    "instagram",
    "linkedin",
    "docusign",
    "dropbox",
    "wellsfargo",
    "bankofamerica",
    "americanexpress",
    "fedex",
    "usps",
    "office365",
    "coinbase",
    "github",
    "quickbooks",
    "whatsapp",
    "mailchimp",
    "cloudflare",
];
const DOMAIN_BRANDS: &[&str] = &[
    "apple", "icloud", "outlook", "adobe", "stripe", "intuit", "chase", "dhl", "ups",
];
const SHORTENERS: &[&str] = &[
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "shorturl.at",
];
const PROGRAMS: &[&str] = &[
    "exe", "scr", "com", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta", "msi",
    "jar", "lnk", "reg", "cpl", "dll", "pif", "iso", "img", "vhd", "apk", "dmg", "pkg", "one",
    "chm",
];
const MACROS: &[&str] = &["docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "xll"];
const PAGES: &[&str] = &["html", "htm", "shtml", "xhtml", "svg", "mht"];

/// Folds characters that look alike, so "pаypa1" and "paypal" compare equal.
fn skeleton(label: &str) -> String {
    label
        .to_lowercase()
        .replace("rn", "m")
        .replace("vv", "w")
        .chars()
        .map(|c| match c {
            '0' | 'о' | 'ο' | 'ö' | 'ó' | 'ò' | 'ô' | 'õ' | 'ø' => 'o',
            '1' | 'l' | 'і' | 'ı' | 'í' | 'ì' | 'ï' | 'î' | 'ӏ' | 'ι' => 'i',
            '3' | 'е' | 'é' | 'è' | 'ë' | 'ê' | 'ё' => 'e',
            '5' | 'ѕ' | 'ş' => 's',
            'а' | 'α' | 'á' | 'à' | 'ä' | 'â' | 'ã' | 'å' => 'a',
            'с' | 'ç' | 'ć' => 'c',
            'р' | 'ρ' => 'p',
            'х' => 'x',
            'у' | 'ý' => 'y',
            'ü' | 'ú' | 'ù' | 'û' => 'u',
            'ñ' | 'ń' => 'n',
            'ԁ' => 'd',
            'к' => 'k',
            'м' => 'm',
            'т' => 't',
            'в' => 'b',
            'н' => 'h',
            c => c,
        })
        .filter(|c| *c != '-')
        .collect()
}
fn label(domain: &str) -> String {
    let unicode = idna::domain_to_unicode(&org_domain(domain)).0;
    unicode.split('.').next().unwrap_or("").to_string()
}
/// The well-known name that a domain imitates, if any.
pub fn imitates(domain: &str) -> Option<String> {
    let name = label(domain);
    BRANDS.iter().chain(DOMAIN_BRANDS).find_map(|brand| {
        if name == *brand {
            return None;
        }
        let looks = skeleton(&name) == skeleton(brand);
        let typo = brand.len() >= 6 && edit_distance(&name, brand) == 1;
        let embedded = brand.len() >= 5
            && name.split('-').count() > 1
            && name.split('-').any(|p| skeleton(p) == skeleton(brand));
        (looks || typo || embedded).then(|| brand.to_string())
    })
}
fn mixed_scripts(domain: &str) -> bool {
    let unicode = idna::domain_to_unicode(domain).0;
    unicode.split('.').any(|l| {
        l.chars().any(|c| c.is_ascii_alphabetic())
            && l.chars().any(|c| matches!(c, '\u{370}'..='\u{52f}'))
    })
}
fn plain_text(html: &str) -> String {
    let text = pattern!(r"(?s)<[^>]*>").replace_all(html, "");
    unfold(
        &text
            .replace("&nbsp;", " ")
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&#8203;", ""),
    )
}
/// Links in an HTML body, as (address, visible text).
pub fn links(html: &str) -> Vec<(String, String)> {
    pattern!(r#"(?is)<a\b[^>]*?\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>(.*?)</a>"#)
        .captures_iter(html)
        .map(|c| {
            let address = c
                .get(1)
                .or(c.get(2))
                .or(c.get(3))
                .map(|m| m.as_str())
                .unwrap_or("");
            (address.trim().replace("&amp;", "&"), plain_text(&c[4]))
        })
        .collect()
}
/// Shortened to the useful part, and never clickable in a report.
fn defang(address: &str) -> String {
    let short: String = address.chars().take(120).collect();
    short
        .replacen("http", "hxxp", 1)
        .replacen("://", "[:]//", 1)
}

pub fn check(mail: &ParsedMail<'_>) -> Finding {
    let mut notes: Vec<(&str, String, String)> = vec![];
    let from = addresses(mail, "From");
    let (name, address) = from.first().cloned().unwrap_or_default();
    let sender = domain_of(&address).to_string();
    if from.is_empty() {
        notes.push((
            "sender",
            "There’s no readable From address".into(),
            String::new(),
        ));
    }
    if let Some(shown) = pattern!(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)").captures(&name) {
        if !same_org(&shown[1], &sender) {
            notes.push((
                "sender",
                format!("The name shows “{}”", &shown[0]),
                format!("but the real address is {address}"),
            ));
        }
    }
    let words = name.to_lowercase().replace(' ', "");
    if let Some(brand) = BRANDS.iter().find(|b| words.contains(**b)) {
        if !label(&sender).contains(brand) {
            notes.push((
                "sender",
                format!("The name mentions {brand}"),
                format!("but the address is at {sender}"),
            ));
        }
    }
    if let Some(brand) = imitates(&sender) {
        notes.push((
            "sender",
            format!("{sender} resembles {brand}"),
            "A lookalike domain is a common trick".into(),
        ));
    }
    if mixed_scripts(&sender) {
        notes.push((
            "sender",
            format!("{sender} mixes alphabets"),
            "Letters from another alphabet can pass for Latin ones".into(),
        ));
    }
    let mut own: BTreeSet<String> = BTreeSet::new();
    for header in ["To", "Cc", "Delivered-To"] {
        own.extend(
            addresses(mail, header)
                .iter()
                .map(|(_, a)| org_domain(domain_of(a))),
        );
    }
    for domain in own
        .iter()
        .filter(|d| !d.is_empty() && !same_org(d, &sender))
    {
        let (a, b) = (label(domain), label(&sender));
        if a.len() >= 5 && a != b && (skeleton(&a) == skeleton(&b) || edit_distance(&a, &b) == 1) {
            notes.push((
                "sender",
                format!("{sender} is nearly the same as {domain}"),
                "It may pretend to be a colleague".into(),
            ));
        }
    }
    for (_, reply) in addresses(mail, "Reply-To") {
        if !same_org(domain_of(&reply), &sender) {
            notes.push((
                "reply",
                format!("Replies go to {reply}"),
                format!("not to {sender}"),
            ));
        }
    }
    let mut total = 0;
    let mut seen = BTreeSet::new();
    for part in parts(mail) {
        if let Some(file) = file_name(part) {
            let lower = file.to_lowercase();
            let pieces: Vec<&str> = lower.split('.').collect();
            let kind = if pieces.len() > 1 {
                pieces[pieces.len() - 1].trim()
            } else {
                ""
            };
            let warning = if PROGRAMS.contains(&kind) {
                "This type can run a program or hide one"
            } else if MACROS.contains(&kind) {
                "This Office file can contain macros"
            } else if PAGES.contains(&kind) {
                "A web page as an attachment can show a fake sign-in form"
            } else {
                ""
            };
            if !warning.is_empty() {
                let disguised = pieces.len() > 2
                    && matches!(
                        pieces[pieces.len() - 2],
                        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "jpg" | "png" | "txt"
                    );
                notes.push((
                    "file",
                    file,
                    if disguised {
                        format!("{warning}, and its name is disguised as another type")
                    } else {
                        warning.into()
                    },
                ));
            }
            continue;
        }
        if part.ctype.mimetype != "text/html" {
            continue;
        }
        let html = part.get_body().unwrap_or_default();
        if pattern!(r"(?i)<form\b").is_match(&html) {
            notes.push((
                "form",
                "The message contains a form".into(),
                "Real services ask you to sign in on their own site".into(),
            ));
        }
        for (address, text) in links(&html) {
            total += 1;
            if !seen.insert((address.clone(), text.clone())) {
                continue;
            }
            if pattern!(r"(?i)^(javascript|data|vbscript):").is_match(&address) {
                notes.push((
                    "link",
                    "A link runs code instead of opening a page".into(),
                    defang(&address),
                ));
                continue;
            }
            let Ok(url) = url::Url::parse(&address) else {
                continue;
            };
            if !matches!(url.scheme(), "http" | "https") {
                continue;
            }
            let host = url.host_str().unwrap_or("").to_string();
            if let Some(shown) =
                pattern!(r"(?i)^(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#]\S*)?$")
                    .captures(&text)
            {
                // Tracking links are normal when they stay with the sender, so only name real mismatches.
                if !same_org(&shown[1], &host)
                    && psl::suffix(shown[1].to_lowercase().as_bytes()).is_some_and(|s| s.is_known())
                {
                    notes.push((
                        "link",
                        format!("A link shows {} but opens {host}", &shown[1]),
                        defang(&address),
                    ));
                }
            }
            if !matches!(url.host(), Some(url::Host::Domain(_))) {
                notes.push((
                    "link",
                    format!("A link opens a bare IP address, {host}"),
                    defang(&address),
                ));
            }
            if !url.username().is_empty() {
                notes.push((
                    "link",
                    format!("A link hides its real site, {host}, after an @ sign"),
                    defang(&address),
                ));
            }
            if SHORTENERS.contains(&host.trim_start_matches("www.")) {
                notes.push((
                    "link",
                    format!("A {host} short link hides where it goes"),
                    defang(&address),
                ));
            }
            if let Some(brand) = imitates(&host) {
                notes.push((
                    "link",
                    format!("{host} resembles {brand}"),
                    defang(&address),
                ));
            }
            if mixed_scripts(&host) {
                notes.push(("link", format!("{host} mixes alphabets"), defang(&address)));
            }
        }
    }
    let results = mail
        .headers
        .get_all_values("Authentication-Results")
        .join(" ");
    if let Some(failed) = pattern!(r"(?i)\bdmarc=fail").find(&results) {
        notes.push((
            "auth",
            "The receiver recorded a DMARC failure".into(),
            format!("{} in Authentication-Results", failed.as_str()),
        ));
    }
    let files = parts(mail)
        .iter()
        .filter(|p| file_name(p).is_some())
        .count();
    let mut out = Finding::titled(
        "message.safety",
        "Phishing Signs",
        &address,
        if notes.is_empty() {
            Status::Pass
        } else {
            Status::Warn
        },
        if notes.is_empty() {
            "Nothing suspicious found. That doesn’t prove the message is safe".into()
        } else {
            format!(
                "{} at",
                count(notes.len(), "thing to look", "things to look")
            )
        },
    )
    .fact("From", &address)
    .fact("Links", total)
    .fact("Attachments", files);
    let any = !notes.is_empty();
    for (tag, value, detail) in notes {
        out = out.row(tag, value, detail);
    }
    if any {
        out = out.advice("If you didn’t expect this message, confirm it with the sender another way before you open anything.");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rows(raw: &str) -> String {
        check(&mailparse::parse_mail(raw.as_bytes()).unwrap()).evidence["rows"].to_string()
    }
    #[test]
    fn spots_lookalikes_without_flagging_the_real_thing() {
        assert_eq!(imitates("paypa1.com").as_deref(), Some("paypal"));
        assert_eq!(imitates("rnicrosoft.com").as_deref(), Some("microsoft"));
        assert_eq!(imitates("secure-paypa1.net").as_deref(), Some("paypal"));
        assert_eq!(imitates("xn--pypal-4ve.com").as_deref(), Some("paypal"));
        for real in [
            "paypal.com",
            "mail.google.com",
            "amazon.co.uk",
            "example.com",
            "amazonses.com",
            "apples.com",
        ] {
            assert_eq!(imitates(real), None, "{real}");
        }
    }
    #[test]
    fn reports_mismatches() {
        let found = rows("From: \"PayPal service@paypal.com\" <x@mailer.example>\r\nTo: me@company.test\r\nReply-To: y@other.example\r\nContent-Type: text/html\r\n\r\n<a href=\"http://192.0.2.1/x\">https://paypal.com/login</a> <a href='https://bit.ly/z'>go</a>");
        for expected in [
            "The name shows",
            "The name mentions paypal",
            "Replies go to y@other.example",
            "shows paypal.com but opens 192.0.2.1",
            "bare IP address",
            "short link",
        ] {
            assert!(found.contains(expected), "{expected}: {found}");
        }
        assert!(!found.contains("http://"), "links must not be clickable");
    }
    #[test]
    fn flags_risky_attachments_and_passes_ordinary_mail() {
        let found = rows("From: a@example.com\r\nContent-Type: application/octet-stream; name=\"invoice.pdf.exe\"\r\nContent-Disposition: attachment; filename=\"invoice.pdf.exe\"\r\n\r\nx");
        assert!(found.contains("disguised"));
        let found = rows("From: Ann <a@example.com>\r\nTo: b@example.com\r\nContent-Type: text/html\r\n\r\n<a href=\"https://www.example.com/a?b=1&amp;c=2\">example.com</a> <a href=\"https://track.example.net\">Read more</a>");
        assert_eq!(found, "null");
    }
}
