use validmail::validator::syntax::parse_and_validate_syntax;

#[test]
fn validates_diverse_gmail_and_rfc_addresses() {
    for addr in [
        "alice@gmail.com",
        "alice.smith+newsletter@gmail.com",
        "user_123@googlemail.com",
        "contact@sub.domain.co.uk",
        "info@bücher.de",
    ] {
        let report = parse_and_validate_syntax(addr);
        assert!(
            report.valid,
            "expected valid syntax for {addr}: {}",
            report.detail
        );
    }
}

#[test]
fn rejects_invalid_gmail_and_malformed_addresses() {
    for addr in [
        "",
        "   ",
        "not-an-email",
        "two@@gmail.com",
        "alice@",
        "@gmail.com",
        "alice@gmail",
        ".alice@gmail.com",
        "alice.@gmail.com",
        "al..ice@gmail.com",
        "alice@-gmail.com",
        "alice@gmail-.com",
        "alice smith@gmail.com",
    ] {
        let report = parse_and_validate_syntax(addr);
        assert!(!report.valid, "expected invalid syntax for {addr}");
    }
}
