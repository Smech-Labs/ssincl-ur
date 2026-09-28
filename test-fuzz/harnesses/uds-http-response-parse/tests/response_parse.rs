// Fuzz target: uds_http::fuzz::response over adversarial bytes from the
// peer -- status line, headers, Content-Length / chunked / until-EOF
// framing and the trailer drain. The same code Client::request runs on a
// socket. A small max_body keeps a declared-huge body from reading as OOM.

const MAX_BODY: usize = 4096;

#[test]
fn response_parse() {
    bolero::check!().for_each(|input: &[u8]| {
        if let Ok(resp) = uds_http::fuzz::response(input, MAX_BODY) {
            assert!(resp.body.len() <= MAX_BODY);
        }
    });
}
