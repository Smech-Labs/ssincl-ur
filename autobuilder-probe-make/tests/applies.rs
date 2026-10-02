// The install phase is mandatory and fatal, so a Makefile with no
// `install` rule is a guaranteed failure. Detection is deliberately
// fail-open: it declines only when every reachable Makefile was read
// and none named `install`.

use autobuilder_core::Probe;
use autobuilder_probe_make::probe;
use tempfile::TempDir;

fn tree(files: &[(&str, &str)]) -> TempDir {
    let td = TempDir::new().unwrap();
    for (name, body) in files {
        let path = td.path().join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, body.as_bytes()).unwrap();
    }
    td
}

#[test]
fn declines_a_makefile_with_no_install_rule() {
    let td = tree(&[("Makefile", "all: prog\n\ncc -o prog prog.c\n")]);
    assert!(!probe().applies(td.path()));
}

#[test]
fn applies_when_install_has_prerequisites() {
    let td = tree(&[("Makefile", "all:\n\t@true\n\ninstall: all\n\tcp prog $(BIN)\n")]);
    assert!(probe().applies(td.path()));
}

#[test]
fn applies_for_a_double_colon_install_rule() {
    let td = tree(&[("Makefile", "install::\n\t@true\n")]);
    assert!(probe().applies(td.path()));
}

// A phony install with no recipe still resolves -- make just does
// nothing -- so it is not the failure this check exists to catch.
#[test]
fn applies_when_install_is_only_declared_phony() {
    let td = tree(&[("Makefile", ".PHONY: all install\n\nall:\n\t@true\n")]);
    assert!(probe().applies(td.path()));
}

#[test]
fn applies_when_install_arrives_through_an_include() {
    let td = tree(&[
        ("Makefile", "include rules.mk\n\nall:\n\t@true\n"),
        ("rules.mk", "install:\n\t@true\n"),
    ]);
    assert!(probe().applies(td.path()));
}

#[test]
fn applies_when_install_is_two_includes_deep() {
    let td = tree(&[
        ("Makefile", "include a.mk\n"),
        ("a.mk", "include b.mk\n"),
        ("b.mk", "install:\n\t@true\n"),
    ]);
    assert!(probe().applies(td.path()));
}

#[test]
fn declines_when_no_included_fragment_defines_install() {
    let td = tree(&[
        ("Makefile", "include rules.mk\n\nall:\n\t@true\n"),
        ("rules.mk", "clean:\n\t@true\n"),
    ]);
    assert!(!probe().applies(td.path()));
}

// Fail-open cases: we cannot settle these statically, so we must not
// refuse a tree that may well build.

#[test]
fn applies_when_an_include_path_is_computed() {
    let td = tree(&[("Makefile", "include $(TOPDIR)/rules.mk\n\nall:\n\t@true\n")]);
    assert!(probe().applies(td.path()));
}

#[test]
fn applies_when_a_target_name_is_computed() {
    let td = tree(&[("Makefile", "$(TARGETS):\n\t@true\n")]);
    assert!(probe().applies(td.path()));
}

#[test]
fn applies_when_a_mandatory_include_is_missing() {
    let td = tree(&[("Makefile", "include generated.mk\n\nall:\n\t@true\n")]);
    assert!(probe().applies(td.path()));
}

#[test]
fn a_cyclic_include_terminates() {
    let td = tree(&[
        ("Makefile", "include a.mk\n"),
        ("a.mk", "include Makefile\nclean:\n\t@true\n"),
    ]);
    assert!(!probe().applies(td.path()));
}

// Things that look like an install rule but are not.

#[test]
fn a_recipe_line_mentioning_install_is_not_a_rule() {
    let td = tree(&[("Makefile", "all:\n\tinstall: not a rule, shell text\n")]);
    assert!(!probe().applies(td.path()));
}

#[test]
fn a_commented_out_install_rule_does_not_count() {
    let td = tree(&[("Makefile", "all:\n\t@true\n# install:\n#\t@true\n")]);
    assert!(!probe().applies(td.path()));
}

#[test]
fn an_install_variable_assignment_is_not_a_rule() {
    let td = tree(&[
        ("Makefile", "install := /usr/bin/install\nall:\n\t@true\n"),
    ]);
    assert!(!probe().applies(td.path()));
}

#[test]
fn a_target_merely_prefixed_install_is_not_the_install_rule() {
    let td = tree(&[("Makefile", "install-data:\n\t@true\n")]);
    assert!(!probe().applies(td.path()));
}

#[test]
fn install_among_several_targets_on_one_rule_counts() {
    let td = tree(&[("Makefile", "install uninstall:\n\t@true\n")]);
    assert!(probe().applies(td.path()));
}

// A foreign marker still wins before any content is read.
#[test]
fn a_foreign_marker_still_backs_off_even_with_an_install_rule() {
    let td = tree(&[
        ("Makefile", "install:\n\t@true\n"),
        ("CMakeLists.txt", ""),
    ]);
    assert!(!probe().applies(td.path()));
}

#[test]
fn a_catch_all_rule_may_satisfy_install() {
    for body in [
        "%:\n\t@true\n",
        ".DEFAULT:\n\t@true\n",
        "inst%:\n\t@true\n",
        "%all:\n\t@true\n",
    ] {
        let td = tree(&[("Makefile", body)]);
        assert!(probe().applies(td.path()), "{body:?}");
    }
}

#[test]
fn a_pattern_rule_that_cannot_match_install_does_not_count() {
    for body in ["%.o: %.c\n\t@true\n", "lib%.a:\n\t@true\n", "install%x:\n\t@true\n"] {
        let td = tree(&[("Makefile", body)]);
        assert!(!probe().applies(td.path()), "{body:?}");
    }
}

#[test]
fn an_include_separated_by_a_tab_is_followed() {
    let td = tree(&[
        ("Makefile", "include\tinstall.mk\n\nall:\n\t@true\n"),
        ("install.mk", "install:\n\t@true\n"),
    ]);
    assert!(probe().applies(td.path()));
}

#[test]
fn optional_include_forms_separated_by_a_tab_are_followed() {
    for kw in ["-include", "sinclude"] {
        let td = tree(&[
            ("Makefile", &format!("{kw}\textra.mk\nall:\n\t@true\n")),
            ("extra.mk", "install:\n\t@true\n"),
        ]);
        assert!(probe().applies(td.path()), "{kw}");
    }
}

#[test]
fn a_missing_optional_include_separated_by_a_tab_fails_open() {
    let td = tree(&[("Makefile", "-include\tdeps.d\nall:\n\t@true\n")]);
    assert!(probe().applies(td.path()));
}

#[test]
fn a_word_merely_prefixed_include_is_not_an_include() {
    let td = tree(&[
        ("Makefile", "includes: rules.mk\n\t@true\n"),
        ("rules.mk", "install:\n\t@true\n"),
    ]);
    assert!(!probe().applies(td.path()));
}

fn include_chain(depth: usize) -> TempDir {
    let mut files = Vec::new();
    let names: Vec<String> = (0..depth).map(|i| format!("f{i}.mk")).collect();
    files.push(("Makefile".to_string(), format!("include {}\nall:\n\t@true\n", names[0])));
    for (i, name) in names.iter().enumerate() {
        let body = match names.get(i + 1) {
            Some(next) => format!("include {next}\n"),
            None => "clean:\n\t@true\n".to_string(),
        };
        files.push((name.clone(), body));
    }
    let refs: Vec<(&str, &str)> = files.iter().map(|(n, b)| (n.as_str(), b.as_str())).collect();
    tree(&refs)
}

#[test]
fn an_include_chain_at_the_depth_limit_is_read_to_the_end() {
    assert!(!probe().applies(include_chain(4).path()));
}

#[test]
fn an_include_chain_past_the_depth_limit_fails_open() {
    assert!(probe().applies(include_chain(5).path()));
}

#[test]
fn optional_include_forms_are_followed() {
    for kw in ["-include", "sinclude"] {
        let td = tree(&[
            ("Makefile", &format!("{kw} extra.mk\nall:\n\t@true\n")),
            ("extra.mk", "install:\n\t@true\n"),
        ]);
        assert!(probe().applies(td.path()), "{kw}");
    }
}

#[test]
fn every_file_of_a_multi_file_include_is_followed() {
    let td = tree(&[
        ("Makefile", "include a.mk b.mk\nall:\n\t@true\n"),
        ("a.mk", "clean:\n\t@true\n"),
        ("b.mk", "install:\n\t@true\n"),
    ]);
    assert!(probe().applies(td.path()));
}

// Pins today's fail-open answer; make itself would ignore the missing file.
#[test]
fn a_missing_optional_include_fails_open() {
    let td = tree(&[("Makefile", "-include deps.d\nall:\n\t@true\n")]);
    assert!(probe().applies(td.path()));
}

#[test]
fn scanner_edge_cases() {
    let rows: &[(&str, bool)] = &[
        ("install:\r\n\t@true\r\n", true),
        ("all:\r\n\t@true\r\n", false),
        ("install: ; @true\n", true),
        ("ifdef PREFIX\ninstall:\n\t@true\nendif\n", true),
        (".PHONY: all install clean\nall:\n\t@true\n", true),
        (".PHONY: all clean\nall:\n\t@true\n", false),
        ("all \\\n  install:\n\t@true\n", true),
        ("a\\#b install:\n\t@true\n", true),
        ("all: # install:\n\t@true\n", false),
    ];
    for (body, want) in rows {
        let td = tree(&[("Makefile", body)]);
        assert_eq!(probe().applies(td.path()), *want, "{body:?}");
    }
}

#[test]
fn a_non_utf8_makefile_fails_open() {
    let td = TempDir::new().unwrap();
    std::fs::write(td.path().join("Makefile"), b"all:\n\t@true\n\xff\xfe\n").unwrap();
    assert!(probe().applies(td.path()));
}

#[test]
fn an_include_naming_a_directory_fails_open() {
    let td = tree(&[("Makefile", "include sub\nall:\n\t@true\n"), ("sub/x", "")]);
    assert!(probe().applies(td.path()));
}

#[test]
fn a_symlinked_makefile_is_read() {
    let td = tree(&[("real.mk", "install:\n\t@true\n")]);
    std::os::unix::fs::symlink("real.mk", td.path().join("Makefile")).unwrap();
    assert!(probe().applies(td.path()));
}

#[test]
fn other_makefile_names_are_selected() {
    for name in ["GNUmakefile", "makefile"] {
        let td = tree(&[(name, "install:\n\t@true\n")]);
        assert!(probe().applies(td.path()), "{name}");
        let td = tree(&[(name, "all:\n\t@true\n")]);
        assert!(!probe().applies(td.path()), "{name}");
    }
}

#[test]
fn gnumakefile_is_read_before_a_stub_makefile() {
    let td = tree(&[
        ("GNUmakefile", "install:\n\t@true\n"),
        ("Makefile", "all:\n\t@true\n"),
    ]);
    assert!(probe().applies(td.path()));
}

#[test]
fn only_the_first_makefile_make_would_read_is_scanned() {
    let td = tree(&[
        ("GNUmakefile", "all:\n\t@true\n"),
        ("makefile", "install:\n\t@true\n"),
        ("Makefile", "install:\n\t@true\n"),
    ]);
    assert!(!probe().applies(td.path()));
    let td = tree(&[("makefile", "all:\n\t@true\n"), ("Makefile", "install:\n\t@true\n")]);
    assert!(!probe().applies(td.path()));
}

#[test]
fn a_foreign_marker_backs_off_a_gnumakefile_tree() {
    let td = tree(&[("GNUmakefile", "install:\n\t@true\n"), ("configure", "")]);
    assert!(!probe().applies(td.path()));
}

#[test]
fn an_include_of_a_device_fails_open_without_reading_it() {
    let td = tree(&[("Makefile", "include /dev/zero\nall:\n\t@true\n")]);
    assert!(probe().applies(td.path()));
}

#[test]
fn a_target_named_by_a_known_variable_is_expanded() {
    let rows: &[(&str, bool)] = &[
        ("BIN = prog\nOBJS = a.o\n$(BIN): $(OBJS)\n\tcc -o $@ $^\n", false),
        ("BIN := prog\n${BIN}:\n\t@true\n", false),
        ("BIN ::= prog\n$(BIN):\n\t@true\n", false),
        ("T = install\n$(T): x\n\t@true\n", true),
        ("T := inst\n$(T)all:\n\t@true\n", true),
        ("A = install\nT = $(A)\n$(T):\n\t@true\n", true),
        ("T = $(A)\nA = install\n$(T):\n\t@true\n", true),
        ("A = prog\nT := $(A)\nA = install\n$(T):\n\t@true\n", false),
        ("T = all install\n$(T):\n\t@true\n", true),
        ("T = install\nT = prog\n$(T):\n\t@true\n", false),
        ("PHONY = all install\n.PHONY: $(PHONY)\n", true),
        ("PHONY = all clean\n.PHONY: $(PHONY)\nall:\n\t@true\n", false),
    ];
    for (body, want) in rows {
        let td = tree(&[("Makefile", body)]);
        assert_eq!(probe().applies(td.path()), *want, "{body:?}");
    }
}

#[test]
fn a_target_variable_that_cannot_be_settled_fails_open() {
    for body in [
        "$(UNKNOWN):\n\t@true\n",
        "$(BIN):\n\t@true\nBIN = prog\n",
        "BIN ?= prog\n$(BIN):\n\t@true\n",
        "BIN = prog\nBIN += x\n$(BIN):\n\t@true\n",
        "BIN != echo prog\n$(BIN):\n\t@true\n",
        "ifdef X\nBIN = prog\nendif\n$(BIN):\n\t@true\n",
        "ifeq ($(X),1)\nBIN = a\nelse\nBIN = b\nendif\n$(BIN):\n\t@true\n",
        "export BIN = prog\n$(BIN):\n\t@true\n",
        "override BIN = prog\n$(BIN):\n\t@true\n",
        "define BIN\nprog\nendef\n$(BIN):\n\t@true\n",
        "BIN = prog\n$(N)_X = y\n$(BIN):\n\t@true\n",
        "BIN = $(BIN)\n$(BIN):\n\t@true\n",
        "BIN = prog \\\n  install\n$(BIN):\n\t@true\n",
        "BIN = $(shell echo prog)\n$(BIN):\n\t@true\n",
        "SRC = a.c\n$(SRC:.c=.o):\n\t@true\n",
        "$$(BIN):\n\t@true\n",
        ".PHONY: $(UNKNOWN)\nall:\n\t@true\n",
    ] {
        let td = tree(&[("Makefile", body)]);
        assert!(probe().applies(td.path()), "{body:?}");
    }
}

#[test]
fn a_variable_from_another_makefile_is_not_known() {
    let td = tree(&[
        ("Makefile", "BIN = prog\ninclude rules.mk\n"),
        ("rules.mk", "$(BIN):\n\t@true\n"),
    ]);
    assert!(probe().applies(td.path()));
}

#[test]
fn a_target_specific_variable_is_not_an_assignment() {
    let td = tree(&[("Makefile", "T = prog\nall: T = install\n$(T):\n\t@true\n")]);
    assert!(!probe().applies(td.path()));
}
