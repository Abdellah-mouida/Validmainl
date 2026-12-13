use email_address::EmailAddress;
use idna::domain_to_ascii_strict;

use crate::validator::SyntaxReport;

const MAX_LOCAL_LEN: usize = 64;
const MAX_DOMAIN_LEN: usize = 253;
const MAX_EMAIL_LEN: usize = 254;
const MAX_LABEL_LEN: usize = 63;

/// Validates email syntax according to RFC 5321/5322 and IDNA (UTS #46) rules.
pub fn parse_and_validate_syntax(raw: &str) -> SyntaxReport {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return invalid_syntax("empty email address");
    }

    if trimmed.chars().any(char::is_control) {
        return invalid_syntax("contains control characters");
    }

    let Some((local_part, raw_domain)) = split_unquoted_at(trimmed) else {
        return invalid_syntax("must contain exactly one unquoted '@' separator");
    };

    if local_part.is_empty() {
        return invalid_syntax("missing local-part before '@'");
    }
    if raw_domain.is_empty() {
        return invalid_syntax("missing domain after '@'");
    }

    if local_part.len() > MAX_LOCAL_LEN {
        return invalid_syntax("local-part exceeds 64-byte RFC 5321 limit");
    }

    // Reject unquoted whitespace in local-part or domain.
    if !is_quoted_local(local_part) && local_part.chars().any(char::is_whitespace) {
        return invalid_syntax("local-part contains invalid whitespace");
    }
    if raw_domain.chars().any(char::is_whitespace) {
        return invalid_syntax("domain contains invalid whitespace");
    }

    // Unquoted local-part dot rules (RFC 5321): no leading, trailing, or consecutive dots.
    if !is_quoted_local(local_part)
        && (local_part.starts_with('.') || local_part.ends_with('.') || local_part.contains(".."))
    {
        return invalid_syntax("invalid dot placement in local-part");
    }

    // Normalize domain with IDNA2008 / UTS #46 when non-ASCII, or lowercase ASCII.
    let is_idn = !raw_domain.is_ascii();
    let ascii_domain = if raw_domain.starts_with('[') && raw_domain.ends_with(']') {
        raw_domain.to_string()
    } else {
        match domain_to_ascii_strict(raw_domain) {
            Ok(ascii) => ascii.to_ascii_lowercase(),
            Err(_) => {
                return invalid_syntax("invalid or malformed domain name");
            }
        }
    };

    if ascii_domain.len() > MAX_DOMAIN_LEN {
        return invalid_syntax("domain exceeds 253-byte limit");
    }

    // Validate normalized ASCII candidate length and RFC syntax via `email_address`.
    let candidate_len = local_part.len() + 1 + ascii_domain.len();
    if candidate_len > MAX_EMAIL_LEN {
        return invalid_syntax("email address exceeds 254-byte RFC 5321 limit");
    }

    if !ascii_domain.starts_with('[') && !validate_dns_domain_labels(&ascii_domain) {
        return invalid_syntax("domain must contain valid DNS labels and a top-level domain");
    }

    let mut ascii_candidate = String::with_capacity(candidate_len);
    ascii_candidate.push_str(local_part);
    ascii_candidate.push('@');
    ascii_candidate.push_str(&ascii_domain);

    // If local-part itself is UTF-8 (SMTPUTF8), check RFC structure on ASCII-replaced local or direct parse.
    let rfc_ok = if local_part.is_ascii() {
        EmailAddress::is_valid(&ascii_candidate)
    } else {
        validate_utf8_local_part(local_part)
            && EmailAddress::is_valid(&format!("utf8user@{ascii_domain}"))
    };

    if !rfc_ok {
        return invalid_syntax("invalid email syntax according to RFC 5322");
    }

    SyntaxReport {
        valid: true,
        local_part: Some(local_part.to_string()),
        domain: Some(raw_domain.to_string()),
        ascii_domain: Some(ascii_domain),
        is_idn,
        detail: if is_idn {
            "Valid RFC syntax (IDN Punycode normalized)".to_string()
        } else {
            "Valid RFC 5321/5322 syntax".to_string()
        },
    }
}

fn invalid_syntax(reason: &str) -> SyntaxReport {
    SyntaxReport {
        valid: false,
        local_part: None,
        domain: None,
        ascii_domain: None,
        is_idn: false,
        detail: reason.to_string(),
    }
}

fn is_quoted_local(local: &str) -> bool {
    local.len() >= 2 && local.starts_with('"') && local.ends_with('"')
}

/// Splits an email address at the single unquoted '@' separator.
fn split_unquoted_at(input: &str) -> Option<(&str, &str)> {
    let mut in_quotes = false;
    let mut escaped = false;
    let mut at_index: Option<usize> = None;

    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '@' if !in_quotes => {
                if at_index.is_some() {
                    return None;
                }
                at_index = Some(idx);
            }
            _ => {}
        }
    }

    if in_quotes {
        return None;
    }

    let idx = at_index?;
    Some((&input[..idx], &input[idx + 1..]))
}

fn validate_dns_domain_labels(domain: &str) -> bool {
    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > MAX_LABEL_LEN {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    // Reject all-numeric TLD per ICANN/DNS hostname convention.
    if let Some(tld) = labels.last()
        && tld.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    true
}

fn validate_utf8_local_part(local: &str) -> bool {
    if is_quoted_local(local) {
        return true;
    }
    !local.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(
                c,
                '(' | ')' | '<' | '>' | '[' | ']' | ':' | ';' | '@' | '\\' | ',' | '"'
            )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_standard_and_gmail_addresses() {
        for addr in [
            "alice@gmail.com",
            "alice.bob+tag123@gmail.com",
            "user_name-1%test@sub.domain.co.uk",
            "\"quoted.name\"@example.com",
            "\"a@b\"@example.com",
        ] {
            let report = parse_and_validate_syntax(addr);
            assert!(report.valid, "expected valid for {addr}, got: {:?}", report);
        }
    }

    #[test]
    fn accepts_and_normalizes_idn_domain() {
        let report = parse_and_validate_syntax("user@münchen.de");
        assert!(report.valid);
        assert!(report.is_idn);
        assert_eq!(report.ascii_domain.as_deref(), Some("xn--mnchen-3ya.de"));
    }

    #[test]
    fn rejects_malformed_addresses() {
        for bad in [
            "",
            "   ",
            "missing-at.com",
            "@gmail.com",
            "user@",
            "a@b@gmail.com",
            ".alice@gmail.com",
            "alice.@gmail.com",
            "ali..ce@gmail.com",
            "alice@.gmail.com",
            "alice@gmail..com",
            "alice@-gmail.com",
            "alice@gmail-.com",
            "alice@localhost",
            "alice@123.456",
            "ali ce@gmail.com",
            "alice\n@gmail.com",
        ] {
            let report = parse_and_validate_syntax(bad);
            assert!(!report.valid, "expected invalid for {bad:?}");
        }
    }

    #[test]
    fn enforces_rfc_length_limits() {
        let long_local = format!("{}@example.com", "a".repeat(65));
        assert!(!parse_and_validate_syntax(&long_local).valid);

        let long_label = format!("user@{}.com", "a".repeat(64));
        assert!(!parse_and_validate_syntax(&long_label).valid);

        let long_domain = format!(
            "user@{}.{}.{}.{}.com",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60),
            "d".repeat(65)
        );
        assert!(!parse_and_validate_syntax(&long_domain).valid);
    }
}
