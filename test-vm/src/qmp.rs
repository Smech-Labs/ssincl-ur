//! QMP (QEMU Machine Protocol) message codec.
//!
//! Reference: <https://qemu-project.gitlab.io/qemu/interop/qmp-spec.html>
//!
//! Module-internal: callers go through `vm.rs`. Kept as its own
//! module so the protocol logic can be unit-tested in isolation
//! from any actual qemu process.

// vm.rs wires these into boot/snapshot/restore/shutdown in the
// next pass; the codec lands first so the wire format is exercised
// independently of process spawning.
#![allow(dead_code)]

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Greeting {
    #[serde(rename = "QMP")]
    pub(crate) qmp: GreetingBody,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct GreetingBody {
    pub(crate) version: Value,
    #[serde(default)]
    pub(crate) capabilities: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct Execute {
    pub(crate) execute: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) arguments: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) id: Option<u64>,
}

impl Execute {
    pub(crate) fn new(name: &str) -> Self {
        Self {
            execute: name.to_string(),
            arguments: None,
            id: None,
        }
    }

    pub(crate) fn with_args<A: Serialize>(mut self, args: A) -> Result<Self, EncodeError> {
        self.arguments = Some(serde_json::to_value(args)?);
        Ok(self)
    }

    pub(crate) fn with_id(mut self, id: u64) -> Self {
        self.id = Some(id);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Response {
    pub(crate) id: Option<u64>,
    pub(crate) result: Result<Value, ErrorObject>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct ErrorObject {
    pub(crate) class: String,
    pub(crate) desc: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Event {
    pub(crate) event: String,
    #[serde(default)]
    pub(crate) data: Value,
    pub(crate) timestamp: Timestamp,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Timestamp {
    pub(crate) seconds: i64,
    pub(crate) microseconds: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Message {
    Greeting(Greeting),
    Response(Response),
    Event(Event),
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ParseError {
    #[error("malformed QMP JSON: {0}")]
    Json(#[from] serde_json::Error),

    #[error(
        "QMP message has no recognised top-level key (expected QMP, return, error, or event)"
    )]
    UnknownShape,

    #[error("QMP response carries both 'return' and 'error'; the spec requires exactly one")]
    AmbiguousResponse,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum EncodeError {
    #[error("failed to serialise QMP execute: {0}")]
    Json(#[from] serde_json::Error),
}

pub(crate) fn parse_message(json: &str) -> Result<Message, ParseError> {
    classify(serde_json::from_str(json)?)
}

/// Parse a contiguous span containing one or more JSON values
/// (concatenated and/or newline-delimited, as QEMU emits them on the
/// QMP socket). Returns one result per value, in stream order.
pub(crate) fn parse_stream(json: &str) -> Vec<Result<Message, ParseError>> {
    serde_json::Deserializer::from_str(json)
        .into_iter::<Value>()
        .map(|v| match v {
            Ok(v) => classify(v),
            Err(e) => Err(ParseError::Json(e)),
        })
        .collect()
}

pub(crate) fn encode_execute(cmd: &Execute) -> Result<String, EncodeError> {
    Ok(serde_json::to_string(cmd)?)
}

/// The mandatory first command after the greeting; QEMU rejects any
/// other command until capabilities have been negotiated.
pub(crate) fn negotiate_capabilities() -> Execute {
    Execute::new("qmp_capabilities")
}

fn classify(value: Value) -> Result<Message, ParseError> {
    let obj = match value {
        Value::Object(o) => o,
        _ => return Err(ParseError::UnknownShape),
    };

    if obj.contains_key("QMP") {
        return Ok(Message::Greeting(serde_json::from_value(Value::Object(
            obj,
        ))?));
    }

    if obj.contains_key("event") {
        return Ok(Message::Event(serde_json::from_value(Value::Object(obj))?));
    }

    let has_return = obj.contains_key("return");
    let has_error = obj.contains_key("error");
    if has_return && has_error {
        return Err(ParseError::AmbiguousResponse);
    }
    let id = obj.get("id").and_then(Value::as_u64);
    if has_return {
        let ret = obj.get("return").cloned().unwrap_or(Value::Null);
        return Ok(Message::Response(Response {
            id,
            result: Ok(ret),
        }));
    }
    if has_error {
        let raw = obj.get("error").cloned().unwrap_or(Value::Null);
        let err: ErrorObject = serde_json::from_value(raw)?;
        return Ok(Message::Response(Response {
            id,
            result: Err(err),
        }));
    }

    Err(ParseError::UnknownShape)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_greeting() {
        let raw = r#"{"QMP":{"version":{"qemu":{"major":9,"minor":0,"micro":0},"package":"v9.0.0"},"capabilities":["oob"]}}"#;
        let m = parse_message(raw).unwrap();
        match m {
            Message::Greeting(g) => {
                assert_eq!(g.qmp.capabilities.len(), 1);
                assert_eq!(g.qmp.capabilities[0], json!("oob"));
            }
            other => panic!("expected greeting, got {other:?}"),
        }
    }

    #[test]
    fn parses_greeting_without_capabilities_field() {
        let raw = r#"{"QMP":{"version":{}}}"#;
        let m = parse_message(raw).unwrap();
        let g = match m {
            Message::Greeting(g) => g,
            _ => panic!(),
        };
        assert!(g.qmp.capabilities.is_empty());
    }

    #[test]
    fn parses_empty_return() {
        let raw = r#"{"return":{}}"#;
        let m = parse_message(raw).unwrap();
        match m {
            Message::Response(r) => {
                assert!(r.id.is_none());
                let v = r.result.unwrap();
                assert!(v.as_object().is_some_and(|o| o.is_empty()));
            }
            other => panic!("expected response, got {other:?}"),
        }
    }

    #[test]
    fn parses_return_with_id() {
        let raw = r#"{"return":{"status":"running"},"id":42}"#;
        let m = parse_message(raw).unwrap();
        let r = match m {
            Message::Response(r) => r,
            _ => panic!(),
        };
        assert_eq!(r.id, Some(42));
        assert_eq!(r.result.unwrap()["status"], "running");
    }

    #[test]
    fn parses_error_response() {
        let raw = r#"{"error":{"class":"GenericError","desc":"unknown command"},"id":7}"#;
        let m = parse_message(raw).unwrap();
        let r = match m {
            Message::Response(r) => r,
            _ => panic!(),
        };
        assert_eq!(r.id, Some(7));
        let e = r.result.unwrap_err();
        assert_eq!(e.class, "GenericError");
        assert_eq!(e.desc, "unknown command");
    }

    #[test]
    fn parses_event() {
        let raw = r#"{"event":"STOP","timestamp":{"seconds":1700000000,"microseconds":500000}}"#;
        let m = parse_message(raw).unwrap();
        let e = match m {
            Message::Event(e) => e,
            _ => panic!(),
        };
        assert_eq!(e.event, "STOP");
        assert_eq!(e.timestamp.seconds, 1700000000);
        assert_eq!(e.timestamp.microseconds, 500000);
    }

    #[test]
    fn parses_event_with_data() {
        let raw = r#"{"event":"BLOCK_JOB_COMPLETED","data":{"device":"d0","len":1024},"timestamp":{"seconds":1,"microseconds":0}}"#;
        let m = parse_message(raw).unwrap();
        let e = match m {
            Message::Event(e) => e,
            _ => panic!(),
        };
        assert_eq!(e.data["device"], "d0");
        assert_eq!(e.data["len"], 1024);
    }

    #[test]
    fn rejects_malformed_json() {
        let err = parse_message("not json").unwrap_err();
        assert!(matches!(err, ParseError::Json(_)));
    }

    #[test]
    fn rejects_empty_object() {
        let err = parse_message("{}").unwrap_err();
        assert!(matches!(err, ParseError::UnknownShape));
    }

    #[test]
    fn rejects_non_object() {
        let err = parse_message("[1,2,3]").unwrap_err();
        assert!(matches!(err, ParseError::UnknownShape));
    }

    #[test]
    fn rejects_ambiguous_response() {
        let raw = r#"{"return":{},"error":{"class":"X","desc":"y"}}"#;
        let err = parse_message(raw).unwrap_err();
        assert!(matches!(err, ParseError::AmbiguousResponse));
    }

    #[test]
    fn encodes_execute_no_args() {
        let s = encode_execute(&Execute::new("query-status")).unwrap();
        assert_eq!(s, r#"{"execute":"query-status"}"#);
    }

    #[test]
    fn encodes_execute_with_args() {
        let cmd = Execute::new("snapshot-save")
            .with_args(json!({"job-id": "j1", "tag": "snap1"}))
            .unwrap();
        let v: Value = serde_json::from_str(&encode_execute(&cmd).unwrap()).unwrap();
        assert_eq!(v["execute"], "snapshot-save");
        assert_eq!(v["arguments"]["tag"], "snap1");
        assert_eq!(v["arguments"]["job-id"], "j1");
        assert!(v.get("id").is_none());
    }

    #[test]
    fn encodes_execute_with_id() {
        let cmd = Execute::new("quit").with_id(99);
        let v: Value = serde_json::from_str(&encode_execute(&cmd).unwrap()).unwrap();
        assert_eq!(v["execute"], "quit");
        assert_eq!(v["id"], 99);
    }

    #[test]
    fn negotiate_capabilities_emits_handshake_command() {
        let s = encode_execute(&negotiate_capabilities()).unwrap();
        assert_eq!(s, r#"{"execute":"qmp_capabilities"}"#);
    }

    #[test]
    fn parses_concatenated_stream() {
        let raw = r#"{"QMP":{"version":{},"capabilities":[]}}{"event":"STOP","timestamp":{"seconds":1,"microseconds":2}}"#;
        let messages = parse_stream(raw);
        assert_eq!(messages.len(), 2);
        assert!(matches!(messages[0], Ok(Message::Greeting(_))));
        assert!(matches!(messages[1], Ok(Message::Event(_))));
    }

    #[test]
    fn parses_newline_delimited_stream() {
        let raw = "{\"return\":{},\"id\":1}\n{\"return\":{},\"id\":2}\n";
        let messages = parse_stream(raw);
        assert_eq!(messages.len(), 2);
        let ids: Vec<_> = messages
            .into_iter()
            .map(|m| match m.unwrap() {
                Message::Response(r) => r.id,
                _ => panic!(),
            })
            .collect();
        assert_eq!(ids, vec![Some(1), Some(2)]);
    }

    #[test]
    fn stream_surfaces_per_message_errors() {
        let raw = r#"{"return":{}}{ malformed }"#;
        let messages = parse_stream(raw);
        assert_eq!(messages.len(), 2);
        assert!(messages[0].is_ok());
        assert!(matches!(messages[1], Err(ParseError::Json(_))));
    }
}
