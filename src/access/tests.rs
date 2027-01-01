use super::*;
use crate::{Client, Config, RequestHead};
use pb::cell::Value::{Number, Text, Truth};

#[test]
fn configuration_and_statements() {
    for value in ["1", "on", "YES", " true ", ""] {
        assert!(enabled(value).unwrap());
    }
    for value in ["0", "Off", " no ", "false"] {
        assert!(!enabled(value).unwrap());
    }
    assert!(enabled("perhaps").is_err());
    let client = Client::new(Config::new("shop")).unwrap();
    let tables = client.settings().access.as_ref().unwrap();
    for sql in ["BEGIN", "EXPLAIN SELECT 1", "SELECTED x", "/* never closed", "-- transaction",
        "SELECT 'from orders' FROM public.\"SESSION\"", "DELETE FROM ONLY `sessions`", "UPDATE [session] SET a = 1",
        "INSERT INTO store /* comment */ . sessions VALUES (1)", "/*a /*b*/ c*/ (SELECT * FROM sessions)"] {
        assert_eq!(sql::classify(sql, false, tables), None, "{sql}");
    }
    for sql in ["SELECT 1", "( -- a\n SELECT * FROM order_sessions)", "WITH t AS (SELECT * FROM sessions) SELECT * FROM t"] {
        assert_eq!(sql::classify(sql, false, tables), Some(false));
    }
    for sql in ["INSERT INTO orders VALUES (0)", "UPDATE orders SET c = 1", "REPLACE INTO x VALUES (1)", "DELETE FROM t"] {
        assert_eq!(sql::classify(sql, false, tables), Some(true));
    }
    for sql in ["SELECT EXTRACT(epoch FROM expires_at) FROM sessions", "SELECT EXISTS(SELECT id FROM sessions)",
        "SELECT id, (SELECT count(*) FROM orders) FROM sessions", "DELETE FROM ONLY (sessions)",
        "DELETE s FROM orders o JOIN sessions AS s ON o.id = s.order_id"] {
        assert_eq!(sql::classify(sql, true, tables), None, "{sql}");
    }
    assert_eq!(sql::classify("SELECT (SELECT count(*) FROM sessions), id FROM orders", false, tables), Some(false));
    assert_eq!(sql::classify("DELETE o FROM sessions s JOIN orders o ON o.id=s.order_id", true, tables), Some(true));
    assert_eq!(sql::classify("# x\n SELECT * FROM items", true, tables), Some(false));
    assert_eq!(sql::classify("# x\n SELECT * FROM items", false, tables), None);
    let client = Client::new(Config::new("shop").framework_tables([" Jobs ", ""])).unwrap();
    let tables = client.settings().access.as_ref().unwrap();
    assert_eq!(sql::classify("SELECT * FROM jobs", false, tables), None);
    assert_eq!(sql::classify("SELECT * FROM sessions", false, tables), Some(false));
}

#[test]
fn identity_and_request_lifetime() {
    assert!(access().is_none());
    let client = Client::new(Config::new("shop").access(false)).unwrap();
    let request = client.begin(RequestHead {
        method: "GET", path: "/", query: None, authority: None, headers: std::iter::empty(), header_order: true,
        ja4: None, peer: None, route: Some("/"), body: false,
    });
    assert!(request.access().is_none());
    for matched in [true, false] {
        let scope = Scope::new(Some(Arc::default()));
        let handle = scope.access().unwrap();
        handle.claim("read", false, "");
        handle.set_person(&[("id", 9.into())]);
        let mut row = vec![("field", Value::Integer(1)); 2000];
        row.push(("ID", 42.into()));
        handle.set_person(&row);
        let (id, captured) = scope.finish(matched);
        assert_eq!(id.as_deref(), Some("42"));
        assert_eq!(captured.is_some(), matched);
        if let Some(captured) = captured {
            let who = captured.who.unwrap();
            assert_eq!(who.columns[0], "ID");
            assert!(who.cells[0].value == Some(Number(42)));
            assert!(captured.partial);
            assert!(!captured.claims[0].allowed);
        }
        handle.set_person(&[("id", 5.into())]);
        assert!(scope.finish(true).0.is_none());
        drop(scope);
        assert!(handle.0.upgrade().is_none());
    }
    for row in [&[][..], &[("sub", "42".into())], &[("id", true.into())], &[("id", "".into())]] {
        let scope = Scope::new(Some(Arc::default()));
        let a = scope.access().unwrap();
        a.set_person(&[("id", 7.into())]);
        a.set_person(row);
        a.claim("allowed", true, "");
        let (id, access) = scope.finish(true);
        assert!(id.is_none() && access.is_none());
    }
}

#[test]
fn bindings_results_and_claims() {
    let mut c = Capture::new(Arc::default());
    c.statement(Statement {
        text: "SELECT a.id, b.id FROM a JOIN b ON a.id=b.id WHERE a.id=:id AND b.active=?", mysql: true,
        bound: &[1.into(), true.into()], names: &["id", ""], columns: &["id", "id"],
        rows: &[&[1.into(), 2.into()][..]; 13], ..Default::default()
    });
    c.statement(Statement { text: "select * from a", columns: &["name", "id"], rows: &[&[1.into()]], ..Default::default() });
    c.statement(Statement { text: "select * from b", names: &["oops"], ..Default::default() });
    c.statement(Statement { text: "SELECT id FROM a WHERE user_id = ?", bound: &[42.into()], ..Default::default() });
    for _ in 0..40 {
        c.claim("orders.list", true, "orders");
    }
    c.claim("orders.list", false, "orders");
    c.claim("orders.list", false, "returns");
    c.claim("", false, "");
    c.claim(&"x".repeat(129), false, "");
    c.claim("bad\nname", false, "");
    assert_eq!(c.access.claims.len(), 3);
    for i in 0..40 {
        c.claim(&i.to_string(), true, "");
    }
    let a = c.finish();
    assert!(a.partial);
    assert_eq!(a.claims.len(), 32);
    assert_eq!(a.statements.len(), 3);
    let first = &a.statements[0];
    assert!(first.mysql && first.bound[0].value == Some(Truth(true)));
    assert_eq!(first.names, ["", "id"]);
    assert_eq!(first.count, 13);
    let rows = first.rows.as_ref().unwrap();
    assert_eq!(rows.columns, ["id", "id"]);
    assert_eq!(rows.cells.len(), 24);
    assert!(rows.cells[1].value == Some(Number(2)));
    assert!(a.statements[1].rows.is_none());
    assert_eq!(a.statements[2].count, 0);
    assert!(Value::from(None::<bool>).cell().value.is_none());
    assert!(Value::from(u64::MAX).cell().value == Some(Text(u64::MAX.to_string())));
    assert!(Value::from([0xab; 16]).cell().value == Some(Text("abababab-abab-abab-abab-abababababab".into())));
    assert!(Value::from(&"é".repeat(33)).cell().value == Value::Other.cell().value);
}

#[test]
fn incomplete_rows_never_shift_a_returned_id() {
    let mut c = Capture::new(Arc::default());
    c.statement(Statement {
        text: "INSERT INTO orders (team_id) VALUES (1), (2) RETURNING id",
        columns: &["id"], rows: &[&[], &[42.into()]], ..Default::default()
    });
    let a = c.finish();
    assert!(a.partial && a.statements[0].rows.is_none());
    assert_eq!(a.statements[0].count, 2);
    let mut c = Capture::new(Arc::default());
    c.statement(Statement {
        text: "SELECT id FROM orders", count: 13, columns: &["id"], rows: &[&[1.into()][..]; 12], ..Default::default()
    });
    assert!(c.finish().partial);
}

#[test]
fn limits_prioritize_changes_in_original_order() {
    let mut c = Capture::new(Arc::default());
    for _ in 0..50 {
        c.statement(Statement { text: "SELECT a FROM b", ..Default::default() });
    }
    for _ in 0..20 {
        c.statement(Statement { text: "DELETE FROM b", count: 1, ..Default::default() });
    }
    let a = c.finish();
    assert!(a.partial);
    assert_eq!(a.statements.len(), 64);
    assert_eq!(a.statements[48].text, "DELETE FROM b");
    let mut c = Capture::new(Arc::default());
    c.person(&[("id", 42.into())]);
    for sql in ["select * from a", &format!("SELECT {}", "x".repeat(60000)), "delete from a", "select b from c"] {
        c.statement(Statement { text: sql, count: 1, ..Default::default() });
    }
    c.statement(Statement { text: "UPDATE t SET a = ?", bound: &[Value::Integer(9999); 1025], count: 1, ..Default::default() });
    let a = c.finish();
    assert!(a.partial && a.encoded_len() <= 65536);
    assert_eq!(a.statements[3].bound.len(), 1024);
    let texts: Vec<_> = a.statements.iter().map(|s| s.text.as_str()).collect();
    assert_eq!(texts, ["select * from a", "delete from a", "select b from c", "UPDATE t SET a = ?"]);

    let mut c = Capture::new(Arc::default());
    c.person(&[("id", 7.into())]);
    let huge = format!("UPDATE t SET a = 1{}", " ".repeat(65526 - "UPDATE t SET a = 1".len()));
    c.statement(Statement { text: &huge, count: 1, ..Default::default() });
    c.statement(Statement { text: "DELETE FROM t", count: 1, ..Default::default() });
    let a = c.finish();
    assert!(a.partial);
    assert_eq!(a.statements[0].text, "DELETE FROM t");
}
