//! `cargo run --example access --features axum`. One in-process request, with no network or credentials.

use axum::{Router, body::Body, http::Request, routing::get};
use ember::{Client, Config, Statement};
use rusqlite::Connection;
use tower::ServiceExt as _;

async fn orders() -> String {
    // In a service, take these columns from the person authentication loaded, not from request parameters.
    let user_id = 7;
    ember::set_person(&[("id", user_id.into()), ("role", "manager".into())]);
    let access = ember::access();
    tokio::task::spawn_blocking(move || {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE memberships (user_id INTEGER, team_id INTEGER);
                          INSERT INTO memberships VALUES (7, 42);
                          CREATE TABLE orders (id INTEGER, team_id INTEGER, state TEXT);
                          INSERT INTO orders VALUES (19, 42, 'open');").unwrap();

        let sql = "SELECT team_id FROM memberships WHERE user_id = ?";
        let team_id: i64 = db.query_row(sql, [user_id], |r| r.get(0)).unwrap();
        if let Some(a) = &access {
            a.record_statement(Statement {
                text: sql, bound: &[user_id.into()], columns: &["team_id"], rows: &[&[team_id.into()]],
                ..Default::default()
            });
        }

        // The service decides. Record the result; don't ask Ember to authorize the request.
        let allowed = team_id == 42;
        if let Some(a) = &access {
            a.claim("orders.list", allowed, "orders");
        }
        if !allowed {
            return String::new();
        }
        let sql = "SELECT id, team_id, state FROM orders WHERE team_id = ? LIMIT 1";
        let (id, team, state): (i64, i64, String) = db.query_row(sql, [team_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        }).unwrap();
        if let Some(a) = &access {
            a.record_statement(Statement {
                text: sql, bound: &[team_id.into()], columns: &["id", "team_id", "state"],
                rows: &[&[id.into(), team.into(), (&state).into()]], ..Default::default()
            });
        }
        state
    }).await.unwrap()
}

#[tokio::main]
async fn main() {
    let client = Client::new(Config::new("shop")).unwrap();
    let app = Router::new().route("/orders", get(orders)).layer(client.layer());
    let req = Request::get("/orders").body(Body::empty()).unwrap();
    let response = app.oneshot(req).await.unwrap();
    assert_eq!(axum::body::to_bytes(response.into_body(), 1024).await.unwrap(), "open");
    assert_eq!(client.stats().events, 1);
}
