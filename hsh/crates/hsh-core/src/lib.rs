//! `hsh-core` — Capability-first, structured-pipeline shell engine.
//!
//! Combines Plan 9 `rc` predictability (no POSIX word splitting), Rust-style
//! control flow (`if ... { ... } else { ... }`, `for ... in ...`, `fn`),
//! Nushell-inspired structured `Table` pipes (`where`, `select`, `sort`,
//! `head`, `tail`, `count`, `grep`, `from-json`, `from-tsv`, `from-csv`,
//! `from-cols`, `to-json`, `to-tsv`, `to-csv`), and cross-platform `@caps(...)`
//! capability attenuation (`HuesOS` capability handles + `Linux` Landlock/Seccomp).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod ast;
pub mod eval;
pub mod lexer;
pub mod parser;
pub mod value;

pub use ast::{
    caps_bits, AudioAccess, BootfsAccess, BtlAccess, CapsSpec, ChainOp, CmpOp, DirGrant, FbAccess,
    FsAccess, HxfsAccess, NetAccess, Stmt, WlanAccess,
};
pub use eval::{
    EvalAction, EvalResult, ExecOutcome, HostPathKind, PipelineCommand, ShellEnv, ShellHost,
};
pub use lexer::{highlight_line, HighlightKind, HighlightSpan};
pub use parser::{parse_script, ParseError};
pub use value::{Table, Value};

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;

    use super::*;

    struct MockHost {
        files: BTreeMap<String, Vec<u8>>,
        exported: BTreeMap<String, String>,
        last_caps: Option<CapsSpec>,
        exec_log: Vec<(String, Vec<String>)>,
        pipeline_log: Vec<(Vec<eval::PipelineCommand>, bool, bool)>,
        handle_pipelines: bool,
    }

    impl MockHost {
        fn new() -> Self {
            Self {
                files: BTreeMap::new(),
                exported: BTreeMap::new(),
                last_caps: None,
                exec_log: Vec::new(),
                pipeline_log: Vec::new(),
                handle_pipelines: false,
            }
        }
    }

    impl ShellHost for MockHost {
        fn exec_command(
            &mut self,
            caps: Option<&CapsSpec>,
            name: &str,
            args: &[String],
            stdin: Option<&Value>,
        ) -> ExecOutcome {
            self.last_caps = caps.cloned();
            self.exec_log.push((String::from(name), args.to_vec()));
            match name {
                "cls" => ExecOutcome {
                    status: 0,
                    output: Value::Empty,
                    stderr: String::new(),
                    clear_screen: true,
                    exit_requested: false,
                    child_pid: None,
                },
                "json_sample" => ExecOutcome::ok_text(
                    r#"[{"pid":1,"name":"init","rss":2048},{"pid":42,"name":"hsh","rss":8192}]"#,
                ),
                "df_sample" => ExecOutcome::ok_text(
                    "Filesystem  Size  Used  Mount\n/dev/nvme0n1p1  2G  251M  /boot\n/dev/nvme0n1p5  198G  170G  /home/my games\n",
                ),
                "csv_sample" => {
                    ExecOutcome::ok_text("id,label,count\n1,\"alpha, one\",10\n2,beta,3\n")
                }
                "fdisk" => {
                    if let Some(c) = caps {
                        if matches!(c.fs(), FsAccess::ReadOnly | FsAccess::None)
                            && args.first().map(String::as_str) == Some("add")
                        {
                            return ExecOutcome::err(1, "AccessDenied");
                        }
                    }
                    let tsv = "part\ttype\tsize_mib\n1\tefi\t64\n2\thxfs\t512\n3\tswap\t128\n";
                    let tbl = Table::from_tsv(tsv)
                        .map(Value::Table)
                        .unwrap_or(Value::Empty);
                    ExecOutcome {
                        status: 0,
                        output: tbl,
                        stderr: String::new(),
                        clear_screen: false,
                        exit_requested: false,
                        child_pid: Some(42),
                    }
                }
                "cat_stdin" => ExecOutcome::ok_text(
                    stdin
                        .map(Value::into_text)
                        .unwrap_or_default()
                        .trim_end_matches('\n'),
                ),
                _ => ExecOutcome::err(127, format!("unknown command: {name}")),
            }
        }

        fn exec_pipeline(
            &mut self,
            stages: &[eval::PipelineCommand],
            background: bool,
            capture_output: bool,
        ) -> Option<ExecOutcome> {
            self.pipeline_log
                .push((stages.to_vec(), background, capture_output));
            self.handle_pipelines.then(|| ExecOutcome {
                status: 0,
                output: Value::Text(String::from("streamed")),
                stderr: String::new(),
                clear_screen: false,
                exit_requested: false,
                child_pid: Some(99),
            })
        }

        fn write_file(&mut self, path: &str, data: &[u8], append: bool) -> Result<(), String> {
            if append {
                let entry = self.files.entry(String::from(path)).or_default();
                entry.extend_from_slice(data);
            } else {
                self.files.insert(String::from(path), data.to_vec());
            }
            Ok(())
        }

        fn read_file(&mut self, path: &str) -> Result<Vec<u8>, String> {
            self.files
                .get(path)
                .cloned()
                .ok_or_else(|| format!("not found: {path}"))
        }

        fn set_exported_var(&mut self, key: &str, val: &str) {
            self.exported.insert(String::from(key), String::from(val));
        }
    }

    #[test]
    fn unified_fs_and_hxfs_caps_aliases_match() -> Result<(), String> {
        let canonical =
            CapsSpec::parse("fs=ro, sys=none, dir=./build:rw, net=none, btl=ro, block=ro")?;
        let legacy =
            CapsSpec::parse("hxfs=ro, bootfs=none, dir=./build:rw, net=none, btl=ro, block=ro")?;
        assert_eq!(canonical, legacy);
        assert_eq!(canonical.fs(), FsAccess::ReadOnly);
        assert_eq!(canonical.bootfs, BootfsAccess::None);
        assert!(!canonical.block_rw);
        assert_eq!(
            canonical.dir,
            Some(DirGrant {
                path: String::from("./build"),
                read_only: false,
            })
        );
        Ok(())
    }

    #[test]
    fn json_cols_and_csv_table_pipelines_round_trip() -> Result<(), String> {
        let mut env = ShellEnv::new();
        let mut host = MockHost::new();
        host.handle_pipelines = true;

        let r1 = env.eval_script(
            "json_sample | from-json | where rss > 4000 | select name rss",
            &mut host,
        )?;
        assert_eq!(r1.status, 0);
        assert!(r1.render_text().contains("hsh"));
        assert!(!r1.render_text().contains("init"));

        let r2 = env.eval_script("df_sample | from-cols | where Size == 198G", &mut host)?;
        assert_eq!(r2.status, 0);
        assert!(r2.render_text().contains("/home/my games"));

        let r3 = env.eval_script(
            "csv_sample | from-csv | to-json | from-json | count",
            &mut host,
        )?;
        assert_eq!(r3.render_text(), "2");
        Ok(())
    }

    #[test]
    fn export_notifies_host_environment() -> Result<(), String> {
        let mut env = ShellEnv::new();
        let mut host = MockHost::new();
        let _ = env.eval_script("export EDITOR=nano; let X = 42; export X", &mut host)?;
        assert_eq!(
            host.exported.get("EDITOR").map(String::as_str),
            Some("nano")
        );
        assert_eq!(host.exported.get("X").map(String::as_str), Some("42"));
        Ok(())
    }
}
