//! Normalize SQL before sizing, splitting or queuing either form of span export.

use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue, any_value::Value};
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, span::SpanKind};

use crate::producer::normalize_sql;

/// Don't move a value out from under an operator's rule. Compute this once, before edge-core takes the rules.
#[derive(Default)]
pub(crate) struct Sql {
    redact_text: bool,
    redact_statement: bool,
    redact_template: bool,
    redact_name: bool,
}

impl Sql {
    pub(crate) fn new(rules: &str) -> Self {
        let redacts = |path: &str| {
            rules.split(|c: char| c == ',' || c.is_whitespace()).rev().find_map(|rule| {
                let pattern = rule.strip_prefix('!').unwrap_or(rule);
                matches_path(pattern, path).then_some(!rule.starts_with('!'))
            }).unwrap_or(false)
        };
        Self {
            redact_text: redacts("span.db.query.text"),
            redact_statement: redacts("span.db.statement"),
            redact_template: redacts("span.db.query.template"),
            redact_name: redacts("span.db.name"),
        }
    }

    pub(super) fn prepare(&self, mut spans: ResourceSpans) -> ResourceSpans {
        for span in spans.scope_spans.iter_mut().flat_map(|scope| &mut scope.spans) {
            if span.kind == SpanKind::Client as i32 {
                self.attributes(&mut span.attributes);
            }
        }
        spans
    }

    fn attributes(&self, attrs: &mut Vec<KeyValue>) {
        let mysql = match text(attrs, "db.system.name").or_else(|| text(attrs, "db.system")) {
            Some("postgresql") => false,
            Some("mysql" | "mariadb") => true,
            _ => return,
        };
        promote(attrs, "db.system", "db.system.name");
        promote(attrs, "db.operation", "db.operation.name");
        if !self.redact_name {
            promote(attrs, "db.name", "db.namespace");
        }

        let derive = text(attrs, "db.operation.name").is_none();
        let query = match text(attrs, "db.query.text") {
            Some(sql) => (!self.redact_text).then_some(sql),
            None if !self.redact_statement => text(attrs, "db.statement"),
            None => None,
        };
        let parsed = query.filter(|_| derive || !self.redact_template).and_then(|sql| {
            normalize_sql(sql, mysql, |command, template| {
                // The parser also returns unknown leading words. Selectors are readable, even without reveal.
                known(command).then(|| (
                    derive.then(|| attribute("db.operation.name", command)),
                    (!self.redact_template && !template.is_empty()).then(|| attribute("db.query.template", template)),
                ))
            }).flatten()
        });
        let source = attrs.iter().any(|a| matches!(a.key.as_str(), "db.query.text" | "db.statement"));
        attrs.retain(|a| match a.key.as_str() {
            "db.query.text" | "db.statement" => false,
            "db.query.template" => !source,
            "db.operation.name" => !derive,
            key => !key.starts_with("db.query.parameter."),
        });
        if let Some((operation, template)) = parsed {
            attrs.extend(operation);
            attrs.extend(template);
        }
    }
}

fn text<'a>(attrs: &'a [KeyValue], key: &str) -> Option<&'a str> {
    match attrs.iter().rev().find(|a| a.key == key)?.value.as_ref()?.value.as_ref()? {
        Value::StringValue(s) if !s.is_empty() => Some(s),
        _ => None,
    }
}

fn promote(attrs: &mut [KeyValue], legacy: &str, key: &str) {
    if !attrs.iter().any(|a| a.key == key) && let Some(a) = attrs.iter_mut().rev().find(|a| a.key == legacy) {
        a.key = key.into();
    }
}

fn attribute(key: &str, value: &str) -> KeyValue {
    let value = Some(AnyValue { value: Some(Value::StringValue(value.into())) });
    KeyValue { key: key.into(), value, ..Default::default() }
}

fn known(command: &str) -> bool {
    matches!(command,
        "SELECT" | "INSERT" | "UPDATE" | "DELETE" | "REPLACE" | "MERGE" | "WITH" | "TRUNCATE" | "COPY" |
        "CREATE" | "DROP" | "ALTER" | "BEGIN" | "START" | "COMMIT" | "ROLLBACK" | "SAVEPOINT" | "RELEASE" |
        "SHOW" | "DESCRIBE" | "EXPLAIN" | "SET" | "USE" | "CALL" | "EXECUTE" | "PREPARE" | "DEALLOCATE" |
        "GRANT" | "REVOKE" | "ANALYZE" | "VACUUM" | "LOCK" | "UNLOCK" | "LISTEN" | "NOTIFY" | "UNLISTEN" |
        "VALUES" | "DO" | "FETCH" | "DECLARE" | "CLOSE")
}

/// edge-core's case-insensitive `*` and `**.` on the fixed attribute paths above. Track reachable prefixes
/// instead of backtracking: `**.` can stop at its starting point or after any subsequent dot.
fn matches_path(pattern: &str, path: &str) -> bool {
    let mut pattern = pattern.as_bytes();
    let mut matched = [false; "span.db.query.template".len() + 1];
    matched[0] = true;
    let mut start = true;
    while !pattern.is_empty() {
        let segments = start && pattern.starts_with(b"**.");
        let byte = pattern[0];
        if byte == b'*' {
            let mut active = false;
            for (i, b) in path.bytes().enumerate() {
                active |= matched[i];
                matched[i + 1] |= active && (!segments || b == b'.');
            }
        } else {
            for (i, b) in path.bytes().enumerate().rev() {
                matched[i + 1] = matched[i] && b.eq_ignore_ascii_case(&byte);
            }
            matched[0] = false;
        }
        start = segments || byte == b'.';
        pattern = &pattern[if segments { 3 } else { 1 }..];
    }
    matched[path.len()]
}

#[cfg(test)]
mod tests {
    use opentelemetry::KeyValue as Attr;
    use opentelemetry::trace::{Span as _, SpanKind as Kind, Tracer as _};
    use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
    use prost::Message;

    use super::*;
    use crate::otel::{MAX_EXPORT_BYTES, encode, tests::Spans};
    use crate::{Client, Config};

    fn export(kind: Kind, rules: &str, attributes: Vec<Attr>) -> Vec<KeyValue> {
        let spans = Spans::default();
        let tracer = spans.tracer();
        let mut span = tracer.span_builder("call").with_kind(kind).start(&tracer);
        span.set_attributes(attributes);
        span.end();
        let client = Client::new(Config::new("shop").redact(rules)).unwrap();
        let mut result = None;
        encode(spans.take(), &Default::default(), &client.inner.sql, MAX_EXPORT_BYTES, &mut |otlp, _| {
            let mut export = ExportTraceServiceRequest::decode(otlp.as_slice()).unwrap();
            result = Some(export.resource_spans[0].scope_spans[0].spans.pop().unwrap().attributes);
        });
        result.unwrap()
    }

    #[test]
    fn postgres_keeps_driver_metadata_without_literals_or_parameters() {
        let attrs = export(Kind::Client, "", vec![
            Attr::new("db.system.name", "postgresql"),
            Attr::new("db.query.text", "delete from orders"),
            Attr::new("db.query.text", "select * from orders where email = $$private$$ and id = 44 /* private */"),
            Attr::new("db.statement", "select 'private'"),
            Attr::new("db.query.parameter.1", "private"),
            Attr::new("db.query.parameter.email", 123),
            Attr::new("db.namespace", "shop"),
            Attr::new("server.address", "orders.internal"),
            Attr::new("server.port", 5432),
            Attr::new("db.connection.id", "47"),
            Attr::new("db.response.returned_rows", 0),
        ]);
        assert_eq!(text(&attrs, "db.operation.name"), Some("SELECT"));
        assert_eq!(text(&attrs, "db.query.template"), Some("SELECT * FROM orders WHERE email = ? AND id = ?"));
        assert_eq!(text(&attrs, "db.namespace"), Some("shop"));
        assert_eq!(text(&attrs, "server.address"), Some("orders.internal"));
        assert_eq!(text(&attrs, "db.connection.id"), Some("47"));
        assert!(attrs.iter().all(|a| !a.key.starts_with("db.query.parameter.") && !matches!(a.key.as_str(), "db.query.text" | "db.statement")));
        for (key, value) in [("server.port", 5432), ("db.response.returned_rows", 0)] {
            let attr = attrs.iter().find(|a| a.key == key).unwrap();
            assert_eq!(attr.value.as_ref().unwrap().value, Some(Value::IntValue(value)));
        }
        assert!(!attrs.iter().any(|a| a.key == "db.response.affected_rows"));
    }

    #[test]
    fn legacy_mysql_keeps_the_instrumented_operation() {
        for system in ["mysql", "mariadb"] {
            let attrs = export(Kind::Client, "", vec![
                Attr::new("db.system", system),
                Attr::new("db.operation", "REPLACE"),
                Attr::new("db.name", "shop"),
                Attr::new("db.statement", "update `orders` set email = 'private' where id = 88"),
                Attr::new("db.response.affected_rows", 2),
            ]);
            assert_eq!(text(&attrs, "db.system.name"), Some(system));
            assert_eq!(text(&attrs, "db.operation.name"), Some("REPLACE"));
            assert_eq!(text(&attrs, "db.namespace"), Some("shop"));
            assert_eq!(text(&attrs, "db.query.template"), Some("UPDATE orders SET email = ? WHERE id = ?"));
            assert!(text(&attrs, "db.statement").is_none());
            let rows = attrs.iter().find(|a| a.key == "db.response.affected_rows").unwrap();
            assert_eq!(rows.value.as_ref().unwrap().value, Some(Value::IntValue(2)));
        }
    }

    #[test]
    fn invalid_and_oversize_queries_never_fall_back_to_input() {
        let limit = format!("select '{}'", "é".repeat(4091));
        assert_eq!(limit.len(), 8191);
        for (query, op, template) in [
            ("select 'bad", Some("SELECT"), None),
            ("private 'bad'", None, None),
            ("", None, None),
            (&format!("{limit}é"), None, None),
            (&format!("{limit} "), Some("SELECT"), Some("SELECT ?")),
            ("/* private */", None, None),
            ("select 12", Some("SELECT"), Some("SELECT ?")),
        ] {
            let mut attrs = vec![
                attribute("db.system.name", "postgresql"),
                attribute("db.query.text", "select 'old'"),
                attribute("db.query.text", query),
                attribute("db.query.template", "private"),
                attribute("db.query.parameter.1", "private"),
            ];
            Sql::default().attributes(&mut attrs);
            assert_eq!(text(&attrs, "db.operation.name"), op);
            assert_eq!(text(&attrs, "db.query.template"), template);
            assert_eq!(attrs.len(), 1 + usize::from(op.is_some()) + usize::from(template.is_some()));
        }
        let mut attrs = vec![attribute("db.system", "mysql"), attribute("db.query.parameter.1", "private")];
        Sql::default().attributes(&mut attrs);
        assert_eq!(attrs, [attribute("db.system.name", "mysql")]);
    }

    #[test]
    fn redaction_rules_follow_the_source_and_destination() {
        for (key, rule, allowed) in [
            ("db.query.text", "span.db.query.text", false),
            ("db.query.text", "SPAN.**.T*XT", false),
            ("db.statement", "span.db.statement", false),
            ("db.statement", "span.db.query.template", false),
            ("db.query.text", "span.db.query.*, !span.**.text", false),
            ("db.query.text", "span.db.query.*, !span.**.text !span.db.query.template", true),
            ("db.statement", "body.é, span.db.query.text", true),
        ] {
            let attrs = export(Kind::Client, rule, vec![
                Attr::new("db.system.name", "mysql"),
                Attr::new(key, "select 'private'"),
            ]);
            assert_eq!(text(&attrs, "db.query.template").is_some(), allowed, "{rule}");
            assert!(text(&attrs, key).is_none());
        }
        let mut attrs = vec![attribute("db.system", "mysql"), attribute("db.name", "private")];
        Sql::new("span.db.name").attributes(&mut attrs);
        assert!(text(&attrs, "db.namespace").is_none());
    }

    #[test]
    fn other_spans_keep_their_attributes() {
        for (kind, system) in [(Kind::Server, "postgresql"), (Kind::Client, "mongodb"), (Kind::Client, "")] {
            let attrs = export(kind, "", vec![
                Attr::new("db.system.name", system),
                Attr::new("db.query.text", "select 12"),
                Attr::new("db.query.parameter.1", "unchanged"),
            ]);
            assert_eq!(text(&attrs, "db.query.text"), Some("select 12"));
            assert_eq!(text(&attrs, "db.query.parameter.1"), Some("unchanged"));
            assert!(text(&attrs, "db.query.template").is_none());
        }
    }
}
