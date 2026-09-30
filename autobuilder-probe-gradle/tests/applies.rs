use std::fs;

use autobuilder_core::Probe;
use autobuilder_probe_gradle::probe;

fn touch(dir: &std::path::Path, name: &str) {
    fs::write(dir.join(name), b"").unwrap();
}

fn write(dir: &std::path::Path, name: &str, body: &str) {
    fs::write(dir.join(name), body.as_bytes()).unwrap();
}

const GROOVY_APP: &str = "plugins {\n    id 'java'\n    id 'application'\n}\n";
const KTS_APP: &str = "plugins {\n    java\n    application\n}\n";
const GROOVY_LIB: &str = "plugins {\n    id 'java-library'\n}\n";

#[test]
fn applies_with_build_gradle() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "build.gradle", GROOVY_APP);
    assert!(probe().applies(t.path()));
}

#[test]
fn applies_with_build_gradle_kts() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "build.gradle.kts", KTS_APP);
    assert!(probe().applies(t.path()));
}

#[test]
fn applies_with_settings_gradle() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "settings.gradle");
    write(t.path(), "build.gradle", GROOVY_APP);
    assert!(probe().applies(t.path()));
}

#[test]
fn applies_with_settings_gradle_kts() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "settings.gradle.kts");
    write(t.path(), "build.gradle.kts", KTS_APP);
    assert!(probe().applies(t.path()));
}

// The blocker: `assemble` succeeds as a no-op on a library, then
// `installDist` does not exist and the install phase dies.
#[test]
fn declines_a_library_only_project() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "build.gradle", GROOVY_LIB);
    assert!(!probe().applies(t.path()));
}

#[test]
fn declines_a_marker_file_with_no_build_script() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "settings.gradle");
    assert!(!probe().applies(t.path()));
}

#[test]
fn applies_via_apply_plugin_syntax() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "build.gradle", "apply plugin: 'application'\n");
    assert!(probe().applies(t.path()));
}

#[test]
fn applies_via_the_distribution_plugin() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "build.gradle", "apply plugin: \"distribution\"\n");
    assert!(probe().applies(t.path()));
}

// You cannot configure the extension without the plugin applied.
#[test]
fn applies_via_an_application_extension_block() {
    let t = tempfile::tempdir().unwrap();
    write(
        t.path(),
        "build.gradle.kts",
        "application {\n    mainClass.set(\"com.example.Main\")\n}\n",
    );
    assert!(probe().applies(t.path()));
}

#[test]
fn applies_via_a_single_line_plugins_block() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "build.gradle.kts", "plugins { application }\n");
    assert!(probe().applies(t.path()));
}

// A root aggregator with the app in a subproject: unqualified
// `gradle installDist` still finds the task.
#[test]
fn applies_when_a_subproject_is_the_application() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "settings.gradle", "include 'core', 'app'\n");
    fs::create_dir(t.path().join("app")).unwrap();
    write(&t.path().join("app"), "build.gradle", GROOVY_APP);
    assert!(probe().applies(t.path()));
}

#[test]
fn applies_when_a_kts_settings_includes_the_application_subproject() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "settings.gradle.kts", "include(\":app\")\n");
    fs::create_dir(t.path().join("app")).unwrap();
    write(&t.path().join("app"), "build.gradle", GROOVY_APP);
    assert!(probe().applies(t.path()));
}

// Root `gradle installDist` never sees a project that settings does not include.
#[test]
fn declines_an_application_subproject_that_settings_does_not_include() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "settings.gradle", "rootProject.name = 'lib'\n// include 'examples'\n");
    write(t.path(), "build.gradle", GROOVY_LIB);
    fs::create_dir(t.path().join("examples")).unwrap();
    write(&t.path().join("examples"), "build.gradle", GROOVY_APP);
    assert!(!probe().applies(t.path()));
}

#[test]
fn declines_an_application_subproject_with_no_settings_file() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "build.gradle", GROOVY_LIB);
    fs::create_dir(t.path().join("examples")).unwrap();
    write(&t.path().join("examples"), "build.gradle", GROOVY_APP);
    assert!(!probe().applies(t.path()));
}

#[test]
fn declines_when_only_buildsrc_applies_the_plugin() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "settings.gradle");
    fs::create_dir(t.path().join("buildSrc")).unwrap();
    write(&t.path().join("buildSrc"), "build.gradle", GROOVY_APP);
    assert!(!probe().applies(t.path()));
}

#[test]
fn declines_when_only_a_dotdir_or_the_gradle_dir_applies_the_plugin() {
    for dir in [".git", "gradle"] {
        let t = tempfile::tempdir().unwrap();
        write(t.path(), "settings.gradle", &format!("include '{dir}'\n"));
        fs::create_dir(t.path().join(dir)).unwrap();
        write(&t.path().join(dir), "build.gradle", GROOVY_APP);
        assert!(!probe().applies(t.path()), "{dir}");
    }
}

#[test]
fn applies_when_a_kts_only_subproject_is_the_application() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "settings.gradle.kts", "include(\"app\")\n");
    fs::create_dir(t.path().join("app")).unwrap();
    write(&t.path().join("app"), "build.gradle.kts", KTS_APP);
    assert!(probe().applies(t.path()));
}

// Documented false negative: the subproject scan is one level deep.
#[test]
fn declines_an_application_two_levels_down() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "settings.gradle", "include ':tools:cli'\n");
    fs::create_dir_all(t.path().join("tools/cli")).unwrap();
    write(&t.path().join("tools/cli"), "build.gradle", GROOVY_APP);
    assert!(!probe().applies(t.path()));
}

#[test]
fn declines_a_non_utf8_build_script() {
    let t = tempfile::tempdir().unwrap();
    let mut body = GROOVY_APP.as_bytes().to_vec();
    body.extend_from_slice(b"\xff\xfe\n");
    fs::write(t.path().join("build.gradle"), body).unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn declines_when_every_subproject_is_a_library() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "settings.gradle");
    for sub in ["core", "api"] {
        fs::create_dir(t.path().join(sub)).unwrap();
        write(&t.path().join(sub), "build.gradle", GROOVY_LIB);
    }
    assert!(!probe().applies(t.path()));
}

// `com.example.application` is a different plugin, and a commented-out
// line is not an applied plugin.
#[test]
fn does_not_match_a_plugin_id_that_merely_ends_in_application() {
    let t = tempfile::tempdir().unwrap();
    write(
        t.path(),
        "build.gradle",
        "plugins {\n    id 'com.example.application'\n}\n",
    );
    assert!(!probe().applies(t.path()));
}

#[test]
fn does_not_match_a_commented_out_plugin() {
    let t = tempfile::tempdir().unwrap();
    write(
        t.path(),
        "build.gradle",
        "plugins {\n    id 'java'\n}\n// id 'application'\n",
    );
    assert!(!probe().applies(t.path()));
}

#[test]
fn does_not_match_a_plugin_declared_apply_false() {
    let t = tempfile::tempdir().unwrap();
    write(
        t.path(),
        "build.gradle",
        "plugins {\n    id 'java'\n    id 'application' version '1.0' apply false\n}\n",
    );
    assert!(!probe().applies(t.path()));
}

#[test]
fn does_not_match_a_single_line_plugins_block_apply_false() {
    let t = tempfile::tempdir().unwrap();
    write(
        t.path(),
        "build.gradle.kts",
        "plugins { id(\"application\") apply false }\n",
    );
    assert!(!probe().applies(t.path()));
}

#[test]
fn does_not_match_a_plugin_inside_a_block_comment() {
    let t = tempfile::tempdir().unwrap();
    write(
        t.path(),
        "build.gradle",
        "plugins {\n    id 'java'\n    /* id 'application' */\n}\n/*\napply plugin: 'application'\n*/\n",
    );
    assert!(!probe().applies(t.path()));
}

#[test]
fn a_glob_string_does_not_open_a_block_comment() {
    let t = tempfile::tempdir().unwrap();
    write(
        t.path(),
        "build.gradle",
        "sourceSets { main { java { include '**/*.java' } } }\nplugins {\n    id 'application'\n}\n",
    );
    assert!(probe().applies(t.path()));
}

#[test]
fn does_not_match_application_named_outside_a_plugins_block() {
    let t = tempfile::tempdir().unwrap();
    write(
        t.path(),
        "build.gradle",
        "plugins {\n    id 'java-library'\n}\ndescription = 'a library, not an application'\n",
    );
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_empty_tree() {
    let t = tempfile::tempdir().unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_maven_tree() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "pom.xml");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_cargo_tree() {
    let t = tempfile::tempdir().unwrap();
    touch(t.path(), "Cargo.toml");
    assert!(!probe().applies(t.path()));
}

#[test]
fn rejects_build_gradle_as_directory() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("build.gradle")).unwrap();
    assert!(!probe().applies(t.path()));
}

#[test]
fn name_is_gradle() {
    assert_eq!(probe().name(), "gradle");
}
