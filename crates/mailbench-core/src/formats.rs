//! Opens Outlook .msg, .mbox and winmail.dat files.
use crate::text::{self, *};
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{
    collections::HashSet,
    io::{Cursor, Read},
};

/// Marks a message rebuilt from another format, whose bytes differ from what was sent.
pub const CONVERTED: &str = "X-Mailbench-Converted";
const COMPOUND: &[u8] = &[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
const TNEF: &[u8] = &[0x78, 0x9f, 0x3e, 0x22];

/// The message as .eml bytes, converting when needed.
pub fn normalize(raw: Vec<u8>) -> Result<Vec<u8>> {
    if raw.starts_with(COMPOUND) {
        return from_msg(&raw);
    }
    if raw.starts_with(b"From ") {
        let mut messages = split_mbox(&raw);
        if messages.len() > 1 {
            bail!("This mailbox holds {} messages. Run “mailbench message extract FILE --output FOLDER”, then open one of them", messages.len());
        }
        return messages.pop().context("The mailbox is empty");
    }
    if raw.starts_with(TNEF) {
        bail!("This is a winmail.dat file. Run “mailbench message extract FILE --output FOLDER” to get its attachments");
    }
    Ok(raw)
}
pub fn split_mbox(raw: &[u8]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = vec![];
    let mut blank = true;
    for line in raw.split_inclusive(|b| *b == b'\n') {
        if blank && line.starts_with(b"From ") {
            out.push(vec![]);
        } else if let Some(message) = out.last_mut() {
            // Writers quote body lines that start with "From ", so undo one level.
            let quoted = line.iter().take_while(|b| **b == b'>').count();
            let line = if quoted > 0 && line[quoted..].starts_with(b"From ") {
                &line[1..]
            } else {
                line
            };
            message.extend_from_slice(line);
        }
        blank = line == b"\n" || line == b"\r\n";
    }
    out
}

fn base64_lines(data: &[u8]) -> String {
    let text = STANDARD.encode(data);
    text.as_bytes()
        .chunks(76)
        .map(|c| String::from_utf8_lossy(c).into_owned() + "\r\n")
        .collect()
}
fn from_msg(raw: &[u8]) -> Result<Vec<u8>> {
    let mut file =
        cfb::CompoundFile::open(Cursor::new(raw)).context("This Outlook file is damaged")?;
    let mut read = |path: String| -> Option<Vec<u8>> {
        let mut data = vec![];
        file.open_stream(path)
            .ok()?
            .take(50 << 20)
            .read_to_end(&mut data)
            .ok()?;
        Some(data)
    };
    fn text(
        read: &mut dyn FnMut(String) -> Option<Vec<u8>>,
        base: &str,
        id: &str,
    ) -> Option<String> {
        if let Some(data) = read(format!("{base}__substg1.0_{id}001F")) {
            let units: Vec<u16> = data
                .chunks(2)
                .filter_map(|c| Some(u16::from_le_bytes(c.try_into().ok()?)))
                .collect();
            return Some(
                String::from_utf16_lossy(&units)
                    .trim_end_matches('\0')
                    .to_string(),
            );
        }
        read(format!("{base}__substg1.0_{id}001E")).map(|d| {
            String::from_utf8_lossy(&d)
                .trim_end_matches('\0')
                .to_string()
        })
    }
    let transport = text(&mut read, "/", "007D").unwrap_or_default();
    let mut head = String::new();
    // The original MIME headers describe parts that Outlook no longer stores.
    for (name, value) in raw_headers(format!("{}\r\n\r\n", transport.trim()).as_bytes()) {
        let lower = name.to_ascii_lowercase();
        if !matches!(
            lower.as_str(),
            "content-type" | "content-transfer-encoding" | "mime-version" | "content-disposition"
        ) && !name.contains(' ')
        {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    if head.is_empty() {
        let clean = |s: String| s.replace(['\r', '\n'], " ");
        let encoded = |s: String| {
            if s.is_ascii() {
                clean(s)
            } else {
                format!("=?utf-8?B?{}?=", STANDARD.encode(clean(s)))
            }
        };
        let name = text(&mut read, "/", "0C1A")
            .unwrap_or_default()
            .replace('"', "");
        let address = [text(&mut read, "/", "5D01"), text(&mut read, "/", "0C1F")]
            .into_iter()
            .flatten()
            .find(|a| a.contains('@'))
            .unwrap_or_default();
        head.push_str(&format!(
            "From: {} <{}>\r\n",
            if name.is_ascii() {
                format!("\"{}\"", clean(name))
            } else {
                encoded(name)
            },
            clean(address)
        ));
        for (header, id) in [
            ("To", "0E04"),
            ("Cc", "0E03"),
            ("Subject", "0037"),
            ("Message-ID", "1035"),
        ] {
            if let Some(value) = text(&mut read, "/", id).filter(|v| !v.is_empty()) {
                head.push_str(&format!("{header}: {}\r\n", encoded(value)));
            }
        }
    }
    let mut parts = vec![];
    if let Some(body) = text(&mut read, "/", "1000").filter(|b| !b.is_empty()) {
        parts.push(format!("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}", base64_lines(body.as_bytes())));
    }
    if let Some(html) = read("/__substg1.0_10130102".into())
        .or_else(|| text(&mut read, "/", "1013").map(String::into_bytes))
    {
        // Without a declared charset, UTF-8 is right for most modern messages.
        let charset = if std::str::from_utf8(&html).is_ok() {
            "utf-8"
        } else {
            "windows-1252"
        };
        parts.push(format!("Content-Type: text/html; charset={charset}\r\nContent-Transfer-Encoding: base64\r\n\r\n{}", base64_lines(&html)));
    }
    for index in 0..500 {
        let base = format!("/__attach_version1.0_#{index:08X}/");
        let name = text(&mut read, &base, "3707")
            .or_else(|| text(&mut read, &base, "3704"))
            .or_else(|| text(&mut read, &base, "3001"));
        let data = read(format!("{base}__substg1.0_37010102"));
        if name.is_none() && data.is_none() {
            break;
        }
        let name = name
            .unwrap_or_else(|| "attachment".into())
            .replace(['"', '\r', '\n', '\\'], "_");
        let kind = text(&mut read, &base, "370E")
            .filter(|k| pattern_mime(k))
            .unwrap_or_else(|| "application/octet-stream".into());
        parts.push(format!("Content-Type: {kind}\r\nContent-Disposition: attachment; filename=\"{name}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}", base64_lines(&data.unwrap_or_default())));
    }
    let boundary = format!("mailbench-{}", uuid::Uuid::new_v4().simple());
    let mut out = format!("{head}{CONVERTED}: msg\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n");
    for part in parts {
        out.push_str(&format!("--{boundary}\r\n{part}"));
    }
    out.push_str(&format!("--{boundary}--\r\n"));
    Ok(out.into_bytes())
}
fn pattern_mime(kind: &str) -> bool {
    crate::pattern!(r"^[\w.+-]+/[\w.+-]+$").is_match(kind)
}
/// Attachments inside a winmail.dat (TNEF) file.
pub fn tnef_files(raw: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    if !raw.starts_with(TNEF) {
        bail!("Not a winmail.dat file");
    }
    let mut files: Vec<(String, Vec<u8>)> = vec![];
    let mut at = 6;
    while at + 9 <= raw.len() {
        let id = u32::from_le_bytes(raw[at + 1..at + 5].try_into()?) & 0xffff;
        let length = u32::from_le_bytes(raw[at + 5..at + 9].try_into()?) as usize;
        let start = at + 9;
        let Some(data) = start
            .checked_add(length)
            .and_then(|end| raw.get(start..end))
        else {
            break;
        };
        match id {
            0x9002 => files.push((String::new(), vec![])),
            0x8010 => {
                if let Some(f) = files.last_mut() {
                    f.0 = String::from_utf8_lossy(data)
                        .trim_end_matches('\0')
                        .to_string()
                }
            }
            0x800f => {
                if let Some(f) = files.last_mut() {
                    f.1 = data.to_vec()
                }
            }
            _ => {}
        }
        at = start + length + 2;
    }
    files.retain(|f| !f.1.is_empty());
    Ok(files)
}
/// Everything inside a file: messages from a mailbox, or attachments from a message or winmail.dat.
pub fn extract(raw: Vec<u8>) -> Result<Vec<(String, Vec<u8>)>> {
    if raw.starts_with(b"From ") {
        return Ok(split_mbox(&raw)
            .into_iter()
            .enumerate()
            .map(|(i, m)| (format!("{:04}.eml", i + 1), m))
            .collect());
    }
    if raw.starts_with(TNEF) {
        return tnef_files(&raw);
    }
    let raw = normalize(raw)?;
    let mail = mailparse::parse_mail(&raw)?;
    let mut out = vec![];
    for part in text::parts(&mail) {
        let Some(name) = file_name(part) else {
            continue;
        };
        let data = part.get_body_raw()?;
        if data.starts_with(TNEF) {
            out.extend(tnef_files(&data)?);
        } else {
            out.push((name, data));
        }
    }
    Ok(out)
}
/// Plain, unique file names that can't leave the output folder or be hidden.
pub fn safe_names(files: Vec<(String, Vec<u8>)>) -> Vec<(String, Vec<u8>)> {
    let mut used = HashSet::new();
    files
        .into_iter()
        .map(|(name, data)| {
            let base = name.rsplit(['/', '\\']).next().unwrap_or("");
            let clean: String = base
                .chars()
                .map(|c| {
                    if c.is_control()
                        || "<>:\"|?*".contains(c)
                        || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
                    {
                        '_'
                    } else {
                        c
                    }
                })
                .take(120)
                .collect();
            let clean = match clean.trim_matches([' ', '.']) {
                "" => "attachment".to_string(),
                n => n.to_string(),
            };
            let mut unique = clean.clone();
            let mut n = 2;
            while !used.insert(unique.to_lowercase()) {
                unique = format!("{n}-{clean}");
                n += 1;
            }
            (unique, data)
        })
        .collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    #[test]
    fn splits_mailboxes() {
        let m = split_mbox(
            b"From a Tue\nSubject: 1\n\n>From here\nFrom inside\n\nFrom b Wed\nSubject: 2\n\nx\n",
        );
        assert_eq!(m.len(), 2);
        assert_eq!(
            m[0],
            b"Subject: 1\n\nFrom here\nFrom inside\n\n"
                .to_vec()
                .as_slice()
        );
        assert!(normalize(b"From a\nS: 1\n\nx\n\nFrom b\nS: 2\n\n".to_vec()).is_err());
    }
    #[test]
    fn converts_outlook_messages() {
        let mut file = cfb::CompoundFile::create(Cursor::new(vec![])).unwrap();
        let utf16 = |s: &str| {
            s.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<u8>>()
        };
        file.create_storage("/__attach_version1.0_#00000000")
            .unwrap();
        for (path, data) in [
            ("/__substg1.0_0037001F", utf16("Grüße")),
            ("/__substg1.0_0C1A001F", utf16("Ann")),
            ("/__substg1.0_5D01001F", utf16("ann@example.com")),
            ("/__substg1.0_1000001F", utf16("Hello")),
            (
                "/__attach_version1.0_#00000000/__substg1.0_3707001F",
                utf16("a.txt"),
            ),
            (
                "/__attach_version1.0_#00000000/__substg1.0_37010102",
                b"data".to_vec(),
            ),
        ] {
            file.create_stream(path).unwrap().write_all(&data).unwrap();
        }
        file.flush().unwrap();
        let raw = file.into_inner().into_inner();
        let eml = normalize(raw.clone()).unwrap();
        let mail = mailparse::parse_mail(&eml).unwrap();
        use mailparse::MailHeaderMap;
        assert_eq!(mail.headers.get_first_value("Subject").unwrap(), "Grüße");
        assert_eq!(mail.subparts[0].get_body().unwrap(), "Hello");
        assert_eq!(
            extract(raw).unwrap(),
            vec![("a.txt".to_string(), b"data".to_vec())]
        );
    }
    #[test]
    fn reads_winmail_and_survives_damage() {
        let mut raw = vec![0x78, 0x9f, 0x3e, 0x22, 1, 0];
        for (id, data) in [
            (0x9002u32, &b"r"[..]),
            (0x8010, b"r.pdf\0"),
            (0x800f, b"PDF"),
        ] {
            raw.push(2);
            raw.extend(id.to_le_bytes());
            raw.extend((data.len() as u32).to_le_bytes());
            raw.extend(data);
            raw.extend([0, 0]);
        }
        assert_eq!(
            tnef_files(&raw).unwrap(),
            vec![("r.pdf".to_string(), b"PDF".to_vec())]
        );
        for end in 4..raw.len() {
            let _ = tnef_files(&raw[..end]);
        }
    }
    #[test]
    fn names_stay_inside_the_folder() {
        let names: Vec<_> = safe_names(
            ["../../etc/x", "x", "..", "a\\b:c"]
                .map(|n| (n.to_string(), vec![]))
                .to_vec(),
        )
        .into_iter()
        .map(|f| f.0)
        .collect();
        assert_eq!(names, ["x", "2-x", "attachment", "b_c"]);
    }
}
