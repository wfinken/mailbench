//! Reads DMARC aggregate and TLS-RPT reports, alone, compressed, or attached to an email.
use crate::{pattern, text::*, Finding, Status};
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    io::{Cursor, Read},
};

const LIMIT: u64 = 100 << 20;

fn limited(reader: impl Read) -> Result<Vec<u8>> {
    let mut out = vec![];
    reader.take(LIMIT + 1).read_to_end(&mut out)?;
    if out.len() as u64 > LIMIT {
        bail!("This report unpacks to more than 100 MB");
    }
    Ok(out)
}
fn unpack(raw: &[u8], depth: usize) -> Result<Vec<Vec<u8>>> {
    if depth > 3 {
        bail!("Too many nested archives");
    }
    if raw.starts_with(&[0x1f, 0x8b]) {
        return unpack(&limited(flate2::read::MultiGzDecoder::new(raw))?, depth + 1);
    }
    if raw.starts_with(b"PK") {
        let mut zip = zip::ZipArchive::new(Cursor::new(raw))?;
        let mut out = vec![];
        for i in 0..zip.len().min(100) {
            let file = zip.by_index(i)?;
            if file.is_file() {
                out.extend(unpack(&limited(file)?, depth + 1)?);
            }
        }
        return Ok(out);
    }
    let start = raw
        .iter()
        .position(|b| !b.is_ascii_whitespace() && !matches!(b, 0xef | 0xbb | 0xbf))
        .unwrap_or(0);
    if matches!(raw.get(start), Some(b'<' | b'{')) {
        return Ok(vec![raw[start..].to_vec()]);
    }
    // Otherwise it should be the email that carried the report.
    let mail = mailparse::parse_mail(raw)?;
    let mut out = vec![];
    for part in parts(&mail) {
        let kind = part.ctype.mimetype.to_ascii_lowercase();
        let name = file_name(part).unwrap_or_default().to_lowercase();
        if ["gzip", "zip", "xml", "tlsrpt"]
            .iter()
            .any(|k| kind.contains(k))
            || [".gz", ".zip", ".xml", ".json"]
                .iter()
                .any(|e| name.ends_with(e))
        {
            out.extend(unpack(&part.get_body_raw()?, depth + 1)?);
        }
    }
    if out.is_empty() {
        bail!("No DMARC or TLS report found in this file");
    }
    Ok(out)
}
pub fn read(raw: &[u8]) -> Result<Vec<Finding>> {
    let mut out = vec![];
    for document in unpack(raw, 0)? {
        out.extend(if document.starts_with(b"{") {
            vec![tls(&document)?]
        } else {
            dmarc(&document)?
        });
    }
    if out.is_empty() {
        bail!("The report is empty");
    }
    Ok(out)
}
fn day(seconds: &str) -> String {
    seconds
        .trim()
        .parse()
        .ok()
        .and_then(|s| chrono::DateTime::from_timestamp(s, 0))
        .map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_default()
}

#[derive(Default)]
struct Source {
    count: u64,
    passed: u64,
    froms: BTreeMap<String, u64>,
    notes: BTreeMap<String, u64>,
}
fn dmarc(raw: &[u8]) -> Result<Vec<Finding>> {
    let text = String::from_utf8_lossy(raw);
    let document = roxmltree::Document::parse(&text).context("The report’s XML is damaged")?;
    let root = document.root_element();
    if root.tag_name().name() != "feedback" {
        bail!("This XML isn’t a DMARC report");
    }
    // Names are matched without their namespace, which newer reports add.
    let find = |node: roxmltree::Node, path: &str| -> String {
        let mut current = Some(node);
        for name in path.split('/') {
            current = current.and_then(|n| n.children().find(|c| c.tag_name().name() == name));
        }
        current
            .and_then(|n| n.text())
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let mut sources: BTreeMap<String, Source> = BTreeMap::new();
    let (mut total, mut passed, mut blocked) = (0u64, 0u64, 0u64);
    for record in root.children().filter(|n| n.tag_name().name() == "record") {
        let count: u64 = find(record, "row/count").parse().unwrap_or(0);
        let ip = find(record, "row/source_ip");
        let (dkim, spf) = (
            find(record, "row/policy_evaluated/dkim"),
            find(record, "row/policy_evaluated/spf"),
        );
        let action = find(record, "row/policy_evaluated/disposition");
        let ok = dkim == "pass" || spf == "pass";
        total += count;
        let source = sources.entry(ip).or_default();
        source.count += count;
        *source
            .froms
            .entry(find(record, "identifiers/header_from"))
            .or_default() += count;
        if ok {
            passed += count;
            source.passed += count;
        }
        if action == "quarantine" || action == "reject" {
            blocked += count;
            *source
                .notes
                .entry(if action == "reject" {
                    "rejected".into()
                } else {
                    "sent to spam".into()
                })
                .or_default() += count;
        }
        if !ok {
            // The raw results tell a forwarder or forgotten service apart from a forgery.
            let mut seen = vec![];
            for result in record
                .children()
                .filter(|n| n.tag_name().name() == "auth_results")
                .flat_map(|n| n.children())
            {
                let kind = result.tag_name().name();
                if (kind == "dkim" || kind == "spf") && find(result, "result") == "pass" {
                    seen.push(format!(
                        "{} passed for {}, which doesn’t match",
                        kind.to_uppercase(),
                        find(result, "domain")
                    ));
                }
            }
            let note = if seen.is_empty() {
                "neither SPF nor DKIM passed".into()
            } else {
                seen.join("; ")
            };
            *source.notes.entry(note).or_default() += count;
        }
    }
    let domain = find(root, "policy_published/domain");
    let failed = total - passed;
    let policy = find(root, "policy_published/p");
    let percent = if total == 0 {
        100.0
    } else {
        passed as f64 * 100.0 / total as f64
    };
    let summary = if total == 0 {
        "The report lists no messages".into()
    } else if failed == 0 {
        format!(
            "All {} passed DMARC",
            count(total as usize, "message", "messages")
        )
    } else {
        format!("{failed} of {total} messages failed DMARC ({percent:.0}% passed)")
    };
    let mut finding = Finding::titled(
        "report.dmarc",
        "DMARC Report",
        &domain,
        if failed == 0 {
            Status::Pass
        } else {
            Status::Warn
        },
        summary,
    )
    .fact("Reported by", find(root, "report_metadata/org_name"))
    .fact(
        "Period",
        format!(
            "{} to {}",
            day(&find(root, "report_metadata/date_range/begin")),
            day(&find(root, "report_metadata/date_range/end"))
        ),
    )
    .fact("Published policy", &policy)
    .fact("Messages", total)
    .fact("Passed", passed)
    .fact("Failed", failed)
    .fact("Rejected or sent to spam", blocked)
    .fact("Sources", sources.len())
    .fact("Report ID", find(root, "report_metadata/report_id"));
    let mut list: Vec<_> = sources.into_iter().collect();
    list.sort_by_key(|(_, s)| (s.count == s.passed, std::cmp::Reverse(s.count)));
    for (ip, s) in list.into_iter().take(500) {
        let mut detail = vec![format!("{} of {} passed", s.passed, s.count)];
        detail.push(format!(
            "From {}",
            s.froms.keys().cloned().collect::<Vec<_>>().join(", ")
        ));
        detail.extend(s.notes.keys().cloned());
        finding = finding.row(
            if s.passed == s.count { "pass" } else { "fail" },
            ip,
            detail.join(" · "),
        );
    }
    if failed > 0 {
        finding = finding.advice("Look up each failing IP. If it’s a service you use, set up SPF or DKIM for it. If not, someone may be forging your domain.");
        if policy == "none" {
            finding = finding.advice("Your policy is “none”, so failing mail is still delivered. Move to quarantine once your own services pass.");
        }
    } else if policy == "none" && total > 0 {
        finding = finding.advice(
            "Everything passed. If other reports agree, you can move the policy to quarantine.",
        );
    }
    Ok(vec![finding])
}
fn tls_reason(kind: &str) -> &str {
    match kind {
        "starttls-not-supported" => "The server didn’t offer encryption",
        "certificate-host-mismatch" => "The certificate is for a different host name",
        "certificate-expired" => "The certificate expired",
        "certificate-not-trusted" => "The certificate isn’t from a trusted issuer",
        "validation-failure" => "Encryption failed for another reason",
        "tlsa-invalid" => "The DANE (TLSA) record is invalid",
        "dnssec-invalid" => "DNSSEC validation failed",
        "dane-required" => "DANE was required but not available",
        "sts-policy-fetch-error" => "The MTA-STS policy couldn’t be downloaded",
        "sts-policy-invalid" => "The MTA-STS policy is invalid",
        "sts-webpki-invalid" => "The MTA-STS website’s certificate is invalid",
        _ => "Unrecognized failure",
    }
}
fn tls(raw: &[u8]) -> Result<Finding> {
    let report: Value = serde_json::from_slice(raw).context("The report’s JSON is damaged")?;
    let policies = report["policies"]
        .as_array()
        .context("This JSON isn’t a TLS report")?;
    let text = |v: &Value| match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        v => v.to_string(),
    };
    let (mut good, mut bad) = (0, 0);
    let (mut rows, mut domains) = (vec![], vec![]);
    for policy in policies {
        let domain = text(&policy["policy"]["policy-domain"]);
        let s = &policy["summary"];
        let number = |key: &str| {
            s[key]
                .as_u64()
                .or_else(|| s[key].as_str()?.parse().ok())
                .unwrap_or(0)
        };
        let (ok, failed) = (
            number("total-successful-session-count"),
            number("total-failure-session-count"),
        );
        good += ok;
        bad += failed;
        rows.push((
            if failed > 0 { "fail" } else { "pass" },
            format!("{} ({})", domain, text(&policy["policy"]["policy-type"])),
            format!("{ok} encrypted, {failed} failed"),
        ));
        if !domains.contains(&domain) {
            domains.push(domain);
        }
        for detail in policy["failure-details"].as_array().into_iter().flatten() {
            let kind = text(&detail["result-type"]);
            let info: Vec<String> = [
                ("server ", "receiving-mx-hostname"),
                ("from ", "sending-mta-ip"),
                ("", "failure-reason-code"),
            ]
            .iter()
            .map(|(p, k)| (p, text(&detail[*k])))
            .filter(|(_, v)| !v.is_empty())
            .map(|(p, v)| format!("{p}{v}"))
            .collect();
            rows.push((
                "why",
                format!("{} ({kind})", tls_reason(&kind)),
                format!(
                    "{} · {}",
                    count(
                        detail["failed-session-count"].as_u64().unwrap_or(0) as usize,
                        "connection",
                        "connections"
                    ),
                    info.join(" · ")
                ),
            ));
        }
    }
    let date = |key: &str| {
        pattern!(r"^[^T]*")
            .find(report["date-range"][key].as_str().unwrap_or(""))
            .map(|m| m.as_str().to_string())
            .unwrap_or_default()
    };
    let mut finding = Finding::titled(
        "report.tls",
        "TLS Report",
        &domains.join(", "),
        if bad == 0 { Status::Pass } else { Status::Warn },
        if bad == 0 {
            format!(
                "All {} used encryption",
                count(good as usize, "connection", "connections")
            )
        } else {
            format!("{bad} of {} connections failed to encrypt", good + bad)
        },
    )
    .fact("Reported by", text(&report["organization-name"]))
    .fact(
        "Period",
        format!("{} to {}", date("start-datetime"), date("end-datetime")),
    )
    .fact("Report ID", text(&report["report-id"]));
    for (tag, value, detail) in rows {
        finding = finding.row(tag, value, detail);
    }
    if bad > 0 {
        finding =
            finding.advice("Check the certificate and STARTTLS on each mail server named here.");
    }
    Ok(finding)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    const DMARC: &str = r#"<?xml version="1.0"?><feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0"><report_metadata><org_name>Example Mail</org_name><report_id>7</report_id><date_range><begin>1796083200</begin><end>1796169599</end></date_range></report_metadata><policy_published><domain>example.com</domain><p>none</p></policy_published>
<record><row><source_ip>192.0.2.1</source_ip><count>8</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>example.com</header_from></identifiers></record>
<record><row><source_ip>192.0.2.9</source_ip><count>2</count><policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>example.com</header_from></identifiers><auth_results><spf><domain>vendor.example</domain><result>pass</result></spf></auth_results></record></feedback>"#;
    #[test]
    fn reads_dmarc_plain_gzip_zip_and_email() {
        let mut gz = flate2::write::GzEncoder::new(vec![], Default::default());
        gz.write_all(DMARC.as_bytes()).unwrap();
        let gz = gz.finish().unwrap();
        let mut zip = zip::ZipWriter::new(Cursor::new(vec![]));
        zip.start_file("r.xml", zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(DMARC.as_bytes()).unwrap();
        let zip = zip.finish().unwrap().into_inner();
        use base64::Engine;
        let mail = format!("From: r@example.net\r\nContent-Type: application/gzip; name=\"r.xml.gz\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n", base64::engine::general_purpose::STANDARD.encode(&gz));
        for raw in [DMARC.as_bytes(), &gz, &zip, mail.as_bytes()] {
            let f = &read(raw).unwrap()[0];
            assert_eq!(f.summary, "2 of 10 messages failed DMARC (80% passed)");
            assert_eq!(f.evidence["rows"][0]["value"], "192.0.2.9");
            assert!(f.evidence["rows"][0]["detail"]
                .as_str()
                .unwrap()
                .contains("vendor.example, which doesn’t match"));
        }
    }
    #[test]
    fn reads_tls_reports_and_rejects_noise() {
        let f = read(br#"{"organization-name":"X","date-range":{"start-datetime":"2026-12-01T00:00:00Z","end-datetime":"2026-12-01T23:59:59Z"},"policies":[{"policy":{"policy-type":"sts","policy-domain":"example.com"},"summary":{"total-successful-session-count":5,"total-failure-session-count":1},"failure-details":[{"result-type":"certificate-expired","failed-session-count":1,"receiving-mx-hostname":"mx.example.com"}]}]}"#).unwrap();
        assert_eq!(f[0].summary, "1 of 6 connections failed to encrypt");
        assert!(f[0].evidence["rows"]
            .to_string()
            .contains("The certificate expired"));
        for bad in [
            &b"<html></html>"[..],
            b"{}",
            b"From: a@b.c\r\n\r\nhi",
            b"",
            b"PK\x03\x04",
            b"\x1f\x8b\x00",
        ] {
            assert!(read(bad).is_err());
        }
    }
}
