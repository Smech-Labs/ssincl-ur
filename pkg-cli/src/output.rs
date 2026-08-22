pub fn report_error(err: &crate::cmd::Error, json: bool) {
    // The failure may well have come from the fetch the progress line is
    // reporting; the message goes on a clean line, not on top of it.
    crate::common::progress::clear();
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
