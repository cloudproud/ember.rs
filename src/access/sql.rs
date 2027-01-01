//! A cheap prefilter, not a second SQL parser. The producer decides what each statement means.

/// True for a write, false for a read, None for statements we don't collect.
pub(super) fn classify(text: &str, mysql: bool, ignored: &[String]) -> Option<bool> {
    let mut tokens = Tokens { rest: text.as_bytes(), mysql };
    let verb = tokens.find(|t| *t != b"(")?;
    // The producer uses WITH for alias redaction, even though it produces no records.
    if verb.eq_ignore_ascii_case(b"with") {
        return Some(false);
    }
    let read = verb.eq_ignore_ascii_case(b"select");
    let update = verb.eq_ignore_ascii_case(b"update");
    let delete = verb.eq_ignore_ascii_case(b"delete");
    if !read && !update && !delete && !verb.eq_ignore_ascii_case(b"insert") && !verb.eq_ignore_ascii_case(b"replace") {
        return None;
    }
    if !ignored.is_empty()
        && let Some(table) = target(tokens, read, delete)
        && ignored.iter().any(|name| table.eq_ignore_ascii_case(name.as_bytes()))
    {
        return None;
    }
    Some(!read)
}

fn unquote(token: &[u8]) -> &[u8] {
    if matches!(token.first(), Some(b'"' | b'`' | b'[')) && token.len() >= 2 {
        &token[1..token.len() - 1]
    } else {
        token
    }
}

// Ignore FROM in expressions and subqueries. A SELECT EXISTS with no outer FROM asks about the inner table.
fn target(tokens: Tokens<'_>, read: bool, delete: bool) -> Option<&[u8]> {
    let mut inner = tokens.clone();
    let exists = read && inner.next().is_some_and(|t| t.eq_ignore_ascii_case(b"exists"))
        && inner.next() == Some(b"(") && inner.next().is_some_and(|t| t.eq_ignore_ascii_case(b"select"));
    let mut depth = 0usize;
    let mut only = false;
    let mut outer = tokens.filter(|&t| {
        let parenthesized_table = only && t == b"(";
        only = depth == 0 && t.eq_ignore_ascii_case(b"only");
        match t {
            b"(" if parenthesized_table => false,
            b"(" => { depth += 1; false }
            b")" if depth != 0 => { depth -= 1; false }
            _ => depth == 0,
        }
    }).peekable();
    let mut deleted = None;
    if read || delete {
        let mut previous: &[u8] = b"";
        loop {
            let Some(t) = outer.next() else {
                // EXISTS alone is an answer about its first table, not a projected column.
                if exists && inner.any(|t| t.eq_ignore_ascii_case(b"from")) {
                    let mut table = inner.next()?;
                    while inner.next() == Some(b".") {
                        table = inner.next()?;
                    }
                    return Some(unquote(table));
                }
                return None;
            };
            if t.eq_ignore_ascii_case(b"from") && previous != b"." && !previous.eq_ignore_ascii_case(b"distinct") {
                break;
            }
            if delete && t != b"." && t != b"*" {
                deleted = Some(unquote(t));
            }
            previous = t;
        }
    }
    loop {
        let mut table = outer.find(|t| {
            ![b"only".as_slice(), b"into", b"ignore", b"low_priority", b"high_priority", b"delayed"]
                .iter().any(|word| t.eq_ignore_ascii_case(word))
        })?;
        while outer.next_if_eq(&b".".as_slice()).is_some() {
            table = outer.next()?;
        }
        let table = unquote(table);
        // DELETE c FROM posts p JOIN comments AS c deletes from comments, not posts.
        let Some(alias) = deleted else { return Some(table) };
        outer.next_if(|t| t.eq_ignore_ascii_case(b"as"));
        if table == alias || outer.peek().is_some_and(|t| unquote(t) == alias) {
            return Some(table);
        }
        outer.find(|&t| t == b"," || t.eq_ignore_ascii_case(b"join") || t.eq_ignore_ascii_case(b"straight_join"))?;
    }
}

#[derive(Clone)]
struct Tokens<'a> {
    rest: &'a [u8],
    mysql: bool,
}

impl<'a> Iterator for Tokens<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let s = self.rest.trim_ascii_start();
            let &first = s.first()?;
            if s.starts_with(b"--") || (self.mysql && first == b'#') {
                self.rest = &s[s.iter().position(|&b| b == b'\n' || b == b'\r')?..];
                continue;
            }
            if let Some(mut tail) = s.strip_prefix(b"/*") {
                let mut depth = 1;
                while depth > 0 {
                    if let Some(rest) = tail.strip_prefix(b"*/") {
                        depth -= 1;
                        tail = rest;
                    } else if !self.mysql && tail.starts_with(b"/*") {
                        depth += 1;
                        tail = &tail[2..];
                    } else {
                        tail = tail.get(1..)?;
                    }
                }
                self.rest = tail;
                continue;
            }
            let mut n = 1;
            if matches!(first, b'\'' | b'"' | b'`' | b'[') {
                let end = if first == b'[' { b']' } else { first };
                while let Some(&b) = s.get(n) {
                    n += 1;
                    if b == end {
                        if s.get(n) != Some(&end) {
                            break;
                        }
                        n += 1;
                    } else if self.mysql && b == b'\\' && n < s.len() {
                        n += 1;
                    }
                }
            } else if word(first) {
                while s.get(n).is_some_and(|&b| word(b)) {
                    n += 1;
                }
            }
            self.rest = &s[n..];
            return Some(&s[..n]);
        }
    }
}

fn word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$') || !b.is_ascii()
}
