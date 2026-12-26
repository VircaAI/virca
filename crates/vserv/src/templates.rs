// SPDX-License-Identifier: AGPL-3.0-only

//! Starter ActionBook and ActionFlow templates served to UI editors via `/api/syntax`.

pub const STARTER_BOOK: &str = r#"/**
 * @description = Greets and reports the time on this host
 * @param       = who: string, optional, "Name to greet"
 */
// To run commands, import a deployed function file (import disk;)
// and call its functions by bare name.

ACTION "Hello" {
  STEP "greet" {
    report({message: "hello " + param("who", "world"), at: format_time(now())});
    ok();
  }
}
"#;

pub const STARTER_FLOW: &str = r#"/**
 * @description = Runs the hello ActionBook on each host
 * @param       = hosts: hosts, required, "Hosts"
 */
ACTION "Hello on hosts" {
  STEP "run" {
    let out = [];
    for h in params.hosts {
      let r = book_run(h, "hello");
      arr_add(out, r.hostname + ": " + (r.ok ? "ok" : "failed " + r.err_msg));
    }
    report({checked: len(out), hosts: out});
    ok();
  }
}
"#;

#[cfg(test)]
mod tests {

    #[test]
    fn starter_templates_have_no_at_name() {
        assert!(!super::STARTER_BOOK.contains("@name") && !super::STARTER_FLOW.contains("@name"));
    }

    use super::{STARTER_BOOK, STARTER_FLOW};

    #[test]
    fn starter_templates_parse_and_validate() {
        let empty = actionbook::FunctionCatalog::new();
        for (key, src, mode) in
            [("book", STARTER_BOOK, actionbook::Mode::Book), ("flow", STARTER_FLOW, actionbook::Mode::Flow)]
        {
            let script = actionbook::parse(src).unwrap_or_else(|e| panic!("templates::{key} failed to parse: {e:?}"));
            let errs: Vec<_> = actionbook::validate(&script, &empty, mode)
                .into_iter()
                .filter(|d| d.severity == actionbook::DiagLevel::Error)
                .collect();
            assert!(errs.is_empty(), "templates::{key} has validation errors: {errs:?}");
        }
    }
}
