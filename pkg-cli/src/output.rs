pub fn report_error(err: &crate::cmd::Error, json: bool) {
    if json {
        let payload = serde_json::json!({
            "ok": false,
            "error": err.to_string(),
        });
        eprintln!("{}", payload);
    } else {
        eprintln!("error: {}", err);
    }
}
