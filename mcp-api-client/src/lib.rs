//! The client half of an MCP server that talks to a sibling `*-api`, so
//! the session holds a socket and a role-checked token, never the journal.

pub mod cli;
#[cfg(test)]
mod client_tests;

use std::path::Path;
use std::time::Duration;

use mcp_stdio::{INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND, Request};
use serde_json::{Value, json};

/// One outbound call: what [`Surface::route`] turns a tool call into.
#[derive(Debug)]
pub struct Call {
    pub method: &'static str,
    pub path: String,
    pub body: Option<Value>,
}

#[derive(Debug)]
pub enum RouteError {
    /// No such tool.
    Unknown,
    /// A real tool with no endpoint behind it.
    NoEndpoint,
    /// The call is missing an argument the route needs.
    Arg(String),
}

/// What one component supplies on top of the shared plumbing.
pub struct Surface {
    pub server_name: &'static str,
    pub server_version: &'static str,
    pub protocol_version: &'static str,
    /// The full tool list; `unroutable` entries are hidden from clients.
    pub tools_list: fn() -> Value,
    pub unroutable: &'static [&'static str],
    pub route: fn(&str, &Value) -> Result<Call, RouteError>,
    /// Tools a single [`Call`] cannot express, e.g. a chunked upload;
    /// `None` falls through to `route`.
    pub custom: Option<Custom>,
    /// An authenticated read used once at startup to prove the token.
    pub probe: &'static str,
}

pub type Custom = fn(&ApiClient, &str, &Value) -> Option<Result<Value, String>>;

pub struct ApiClient {
    http: uds_http::Client,
    token: String,
}

impl ApiClient {
    /// Fails closed so a bad token dies at startup instead of failing
    /// every tool call later.
    pub fn connect(socket: &Path, token: String, probe: &str) -> Result<ApiClient, String> {
        let client = ApiClient {
            http: uds_http::Client::new(socket).timeout(Duration::from_secs(30)),
            token,
        };
        let resp = client
            .send("GET", probe, None)
            .map_err(|e| format!("api at {}: {e}", socket.display()))?;
        match resp.status {
            200 => Ok(client),
            401 => Err(format!(
                "{} rejected the token (401): expired, or minted from a \
                 different auth key",
                socket.display()
            )),
            403 => Err(format!(
                "{} rejected the token (403): {}",
                socket.display(),
                error_text(&resp.body)
            )),
            s => Err(format!("{} returned {s} on the startup probe", socket.display())),
        }
    }

    fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<uds_http::Response, uds_http::Error> {
        let auth = format!("Bearer {}", self.token);
        let encoded = body.map(|b| b.to_string());
        let mut headers: Vec<(&str, &str)> = vec![("authorization", auth.as_str())];
        if encoded.is_some() {
            headers.push(("content-type", "application/json"));
        }
        self.http.request(
            method,
            path,
            &headers,
            encoded.as_deref().map(|s| s.as_bytes()),
        )
    }

    pub fn call(&self, c: &Call) -> Result<Value, String> {
        let resp = self
            .send(c.method, &c.path, c.body.as_ref())
            .map_err(|e| format!("api: {e}"))?;
        if (200..300).contains(&resp.status) {
            serde_json::from_slice(&resp.body)
                .map_err(|_| format!("api {}: response is not JSON", resp.status))
        } else {
            Err(format!("api {}: {}", resp.status, error_text(&resp.body)))
        }
    }
}

fn error_text(body: &[u8]) -> String {
    serde_json::from_slice::<Value>(body)
        .map(|v| error_text_v(&v))
        .unwrap_or_else(|_| String::from_utf8_lossy(body).to_string())
}

fn error_text_v(v: &Value) -> String {
    v.get("error")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| v.to_string())
}

pub fn serve_stdio(client: &ApiClient, s: &Surface) -> std::io::Result<()> {
    mcp_stdio::serve_stdio(|req| handle_request(client, s, req))
}

fn handle_request(client: &ApiClient, s: &Surface, req: Request) -> Option<String> {
    let id = req.id?;
    let outcome = match req.method.as_str() {
        "initialize" => Ok(initialize_result(s)),
        "tools/list" => Ok(tools_list(s)),
        "tools/call" => tools_call(client, s, &req.params),
        "ping" => Ok(json!({})),
        "" => Err((INVALID_REQUEST, "missing method".to_string())),
        other => Err((METHOD_NOT_FOUND, format!("method not found: {other:?}"))),
    };
    Some(match outcome {
        Ok(result) => mcp_stdio::success_response(&id, result),
        Err((code, message)) => mcp_stdio::error_response(Some(&id), code, &message),
    })
}

fn initialize_result(s: &Surface) -> Value {
    json!({
        "protocolVersion": s.protocol_version,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": s.server_name, "version": s.server_version },
    })
}

/// The component's tool list minus what has no endpoint.
pub fn tools_list(s: &Surface) -> Value {
    let mut v = (s.tools_list)();
    if let Some(tools) = v.get_mut("tools").and_then(Value::as_array_mut) {
        tools.retain(|t| {
            t.get("name")
                .and_then(Value::as_str)
                .is_none_or(|n| !s.unroutable.contains(&n))
        });
    }
    v
}

fn tools_call(client: &ApiClient, s: &Surface, params: &Value) -> Result<Value, (i64, String)> {
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or((INVALID_PARAMS, "missing 'name'".to_string()))?;
    let args = params.get("arguments").cloned().unwrap_or(Value::Null);
    match run_tool(client, s, name, &args) {
        None => Err((METHOD_NOT_FOUND, format!("unknown tool: {name:?}"))),
        Some(payload) => Ok(wrap(payload)),
    }
}

/// One tool call, as `serve` and `call` both make it; `None` for a tool the
/// surface does not know.
pub fn run_tool(
    client: &ApiClient,
    s: &Surface,
    name: &str,
    args: &Value,
) -> Option<Result<Value, String>> {
    if let Some(custom) = s.custom
        && let Some(result) = custom(client, name, args)
    {
        return Some(result);
    }
    match (s.route)(name, args) {
        Ok(call) => Some(client.call(&call)),
        Err(RouteError::Unknown) => None,
        Err(RouteError::NoEndpoint) => Some(Err(format!(
            "{name} is not available over the API; it needs local state this \
             session does not have"
        ))),
        Err(RouteError::Arg(m)) => Some(Err(m)),
    }
}

/// Pretty JSON, except that an array holding no object or array prints on
/// one line: a journal_query row or a list of names is one line, not one
/// line per value, which is what decides whether a result fits.
pub fn render(v: &Value) -> String {
    let mut out = String::new();
    render_into(v, 0, &mut out);
    out
}

fn render_into(v: &Value, depth: usize, out: &mut String) {
    let pad = |n: usize| "  ".repeat(n);
    match v {
        Value::Object(m) if !m.is_empty() => {
            out.push_str("{\n");
            for (i, (k, val)) in m.iter().enumerate() {
                out.push_str(&pad(depth + 1));
                out.push_str(&Value::String(k.clone()).to_string());
                out.push_str(": ");
                render_into(val, depth + 1, out);
                out.push_str(if i + 1 < m.len() { ",\n" } else { "\n" });
            }
            out.push_str(&pad(depth));
            out.push('}');
        }
        Value::Array(a) if a.iter().any(|x| x.is_object() || x.is_array()) => {
            out.push_str("[\n");
            for (i, val) in a.iter().enumerate() {
                out.push_str(&pad(depth + 1));
                render_into(val, depth + 1, out);
                out.push_str(if i + 1 < a.len() { ",\n" } else { "\n" });
            }
            out.push_str(&pad(depth));
            out.push(']');
        }
        _ => out.push_str(&v.to_string()),
    }
}

/// One tool result in MCP's content envelope.
fn wrap(payload: Result<Value, String>) -> Value {
    match payload {
        Ok(v) => json!({
            "content": [
                {
                    "type": "text",
                    "text": render(&v)
                }
            ],
            "isError": false
        }),
        Err(msg) => json!({
            "content": [ { "type": "text", "text": msg } ],
            "isError": true
        }),
    }
}

/// A required string argument.
pub fn req(args: &Value, key: &str) -> Result<String, RouteError> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| RouteError::Arg(format!("missing required argument {key:?}")))
}

/// Percent-encode one path or query segment, so an id carrying a slash
/// cannot invent a route segment.
pub fn enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// `?a=1&b=2` from whichever of `keys` the call carries; bools and
/// numbers render too.
pub fn query(args: &Value, keys: &[&str]) -> String {
    let parts: Vec<String> = keys
        .iter()
        .filter_map(|k| {
            let v = match args.get(*k)? {
                Value::String(s) if s.is_empty() => return None,
                Value::String(s) => s.clone(),
                Value::Bool(b) => b.to_string(),
                Value::Number(n) => n.to_string(),
                _ => return None,
            };
            Some(format!("{k}={}", enc(&v)))
        })
        .collect();
    if parts.is_empty() {
        String::new()
    } else {
        format!("?{}", parts.join("&"))
    }
}

pub fn get(path: String) -> Result<Call, RouteError> {
    Ok(Call { method: "GET", path, body: None })
}

pub fn post(path: String, args: &Value) -> Result<Call, RouteError> {
    Ok(Call { method: "POST", path, body: Some(args.clone()) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_keeps_a_row_of_scalars_on_one_line() {
        let v = json!({ "columns": ["id", "state"], "rows": [["t1", "blocked"], ["t2", null]], "n": 2 });
        assert_eq!(
            render(&v),
            "{\n  \"columns\": [\"id\",\"state\"],\n  \"n\": 2,\n  \"rows\": [\n    [\"t1\",\"blocked\"],\n    [\"t2\",null]\n  ]\n}"
        );
    }

    #[test]
    fn render_is_json_that_parses_back_to_the_same_value() {
        let v = json!({ "a": [{ "b": [1, 2] }, []], "c": {}, "d": "x\ny", "e": [] });
        assert_eq!(serde_json::from_str::<Value>(&render(&v)).unwrap(), v);
    }

    fn surface() -> Surface {
        fn tools() -> Value {
            json!({ "tools": [
                { "name": "a_list" },
                { "name": "a_get" },
                { "name": "local_only" },
            ]})
        }
        fn route(name: &str, a: &Value) -> Result<Call, RouteError> {
            match name {
                "a_list" => get(format!("/v1/as{}", query(a, &["state"]))),
                "a_get" => get(format!("/v1/as/{}", enc(&req(a, "id")?))),
                "local_only" => Err(RouteError::NoEndpoint),
                _ => Err(RouteError::Unknown),
            }
        }
        Surface {
            server_name: "t",
            server_version: "0",
            protocol_version: "2025-03-26",
            tools_list: tools,
            unroutable: &["local_only"],
            route,
            custom: None,
            probe: "/v1/as",
        }
    }

    #[test]
    fn unroutable_tools_are_filtered_from_the_listing() {
        let names: Vec<String> = tools_list(&surface())["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(names, ["a_list", "a_get"]);
    }

    #[test]
    fn an_id_cannot_invent_a_route_segment() {
        let c = (surface().route)("a_get", &json!({ "id": "../../admin/promote" })).unwrap();
        assert_eq!(c.path, "/v1/as/..%2F..%2Fadmin%2Fpromote");
        assert!(!c.path.contains("/promote"));
    }

    #[test]
    fn query_is_escaped_and_omitted_when_absent() {
        assert_eq!(query(&json!({ "state": "needs review" }), &["state"]), "?state=needs%20review");
        assert_eq!(query(&json!({}), &["state"]), "");
        assert_eq!(query(&json!({ "state": "" }), &["state"]), "");
    }

    #[test]
    fn query_renders_flags_and_numbers_not_just_strings() {
        assert_eq!(query(&json!({ "include_retired": true }), &["include_retired"]), "?include_retired=true");
        assert_eq!(query(&json!({ "limit": 50 }), &["limit"]), "?limit=50");
        // A null or an object is not a query parameter.
        assert_eq!(query(&json!({ "limit": null }), &["limit"]), "");
        assert_eq!(query(&json!({ "limit": {} }), &["limit"]), "");
    }

    fn dec(s: &str) -> Vec<u8> {
        let b = s.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%' {
                out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
                i += 3;
            } else {
                out.push(b[i]);
                i += 1;
            }
        }
        out
    }

    fn only_unreserved(e: &str) -> bool {
        e.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.~%".contains(&b))
    }

    #[test]
    fn enc_escapes_every_delimiter_and_each_utf8_byte() {
        assert_eq!(enc(""), "");
        assert_eq!(enc("%2F"), "%252F");
        assert_eq!(enc("\r\n"), "%0D%0A");
        assert_eq!(enc("\0"), "%00");
        assert_eq!(enc("?#&=/+ "), "%3F%23%26%3D%2F%2B%20");
        assert_eq!(enc("\u{e9}"), "%C3%A9");
        assert_eq!(enc("a-Z_0.9~"), "a-Z_0.9~");
    }

    proptest::proptest! {
        #[test]
        fn enc_output_is_unreserved_and_round_trips(s in ".*") {
            let e = enc(&s);
            proptest::prop_assert!(only_unreserved(&e), "{}", e);
            proptest::prop_assert_eq!(dec(&e), s.as_bytes());
        }

        #[test]
        fn query_values_are_encoded(v in ".+") {
            let q = query(&json!({ "k": v }), &["k"]);
            let rest = q.strip_prefix("?k=").unwrap();
            proptest::prop_assert!(only_unreserved(rest), "{}", q);
            proptest::prop_assert_eq!(dec(rest), v.as_bytes());
        }
    }

    #[test]
    fn a_missing_required_argument_is_reported_by_name() {
        match req(&json!({}), "id") {
            Err(RouteError::Arg(m)) => assert!(m.contains("\"id\""), "{m}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn initialize_names_the_server() {
        let v = initialize_result(&surface());
        assert_eq!(v["serverInfo"]["name"], "t");
        assert_eq!(v["protocolVersion"], "2025-03-26");
    }

    #[test]
    fn get_carries_no_body_and_post_carries_the_arguments() {
        let g = get("/v1/x".into()).unwrap();
        assert_eq!(g.method, "GET");
        assert!(g.body.is_none());
        let p = post("/v1/x".into(), &json!({ "k": 1 })).unwrap();
        assert_eq!(p.method, "POST");
        assert_eq!(p.body.unwrap()["k"], 1);
    }
}
