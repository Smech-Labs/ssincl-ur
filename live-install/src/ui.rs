//! The window.
//!
//! A shell over [`crate::state::Wizard`]: it renders that value and calls
//! into it, and holds no rule of its own. Every decision this module appears
//! to make is a lookup.
//!
//! Single-threaded by construction. Both privileged calls are
//! [`gio::Subprocess`]es read asynchronously on the main context, so no
//! thread ever touches a widget and nothing blocks the loop on a read.

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

use gtk4 as gtk;
use libadwaita as adw;

use adw::prelude::*;
use gtk::gio;
use gtk::glib;

use crate::plan;
use crate::probe::{human, Disk};
use crate::state::{Step, Wizard};

pub const APP_ID: &str = "org.urproject.Installer";

/// `-vvv` is a per-item waterfall and deliberately unbounded. A text buffer
/// that grows with it slows the machine down as the install proceeds, which
/// is the wrong direction for a progress indicator.
const LOG_MAX_LINES: usize = 5000;

struct Ui {
    wizard: RefCell<Wizard>,
    nav: adw::NavigationView,
    window: adw::ApplicationWindow,
    disk_group: adw::PreferencesGroup,
    disk_rows: RefCell<Vec<adw::ActionRow>>,
    hostname: adw::EntryRow,
    user: adw::EntryRow,
    password: adw::PasswordEntryRow,
    confirm: adw::PasswordEntryRow,
    continue_disk: gtk::Button,
    continue_identity: gtk::Button,
    log: gtk::TextView,
    log_scroll: gtk::ScrolledWindow,
    status: gtk::Label,
    spinner: gtk::Spinner,
    /// Set once the compose starts; the window then refuses to close.
    installing: RefCell<bool>,
}

pub fn run() -> Result<(), String> {
    let app = adw::Application::builder().application_id(APP_ID).build();
    app.connect_activate(build);
    // Not passing our own argv: the subcommands are parsed in main, and GTK
    // would reject them. The exit code is propagated rather than dropped --
    // an installer that cannot open a display must not exit 0.
    let none: [&str; 0] = [];
    match app.run_with_args(&none) {
        code if code == glib::ExitCode::SUCCESS => Ok(()),
        code => Err(format!("the window could not be shown (exit {code:?})")),
    }
}

fn build(app: &adw::Application) {
    let nav = adw::NavigationView::new();
    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title("Install to Disk")
        .default_width(720)
        .default_height(560)
        .content(&nav)
        .build();

    let log = gtk::TextView::builder()
        .editable(false)
        .cursor_visible(false)
        .monospace(true)
        .left_margin(12)
        .right_margin(12)
        .top_margin(12)
        .build();
    let log_scroll = gtk::ScrolledWindow::builder()
        .vexpand(true)
        .child(&log)
        .build();

    let ui = Rc::new(Ui {
        wizard: RefCell::new(Wizard::default()),
        nav: nav.clone(),
        window: window.clone(),
        disk_group: adw::PreferencesGroup::new(),
        disk_rows: RefCell::new(Vec::new()),
        hostname: adw::EntryRow::builder().title("Host name").build(),
        user: adw::EntryRow::builder().title("User name").build(),
        password: adw::PasswordEntryRow::builder().title("Password").build(),
        confirm: adw::PasswordEntryRow::builder().title("Confirm password").build(),
        continue_disk: suggested("Continue"),
        continue_identity: suggested("Install"),
        log,
        log_scroll,
        status: gtk::Label::builder().label("").xalign(0.0).build(),
        spinner: gtk::Spinner::new(),
        installing: RefCell::new(false),
    });

    nav.add(&profile_page(&ui));
    nav.add(&disk_page(&ui));
    nav.add(&identity_page(&ui));
    nav.add(&install_page(&ui));

    // There is no honest way to undo a compose that is part way through a
    // disk. The design says so; this is where it is true.
    let guard = ui.clone();
    window.connect_close_request(move |win| {
        if !*guard.installing.borrow() {
            return glib::Propagation::Proceed;
        }
        let d = adw::AlertDialog::new(
            Some("Stop installing?"),
            Some(
                "The disk is part way through being written. Closing now leaves it \
                 unbootable. It can be installed onto again from the start.",
            ),
        );
        d.add_response("keep", "Keep Installing");
        d.add_response("stop", "Stop");
        d.set_response_appearance("stop", adw::ResponseAppearance::Destructive);
        d.set_default_response(Some("keep"));
        let parent = win.clone();
        let win = win.clone();
        d.connect_response(None, move |_, response| {
            if response == "stop" {
                win.destroy();
            }
        });
        d.present(Some(parent.upcast_ref::<gtk::Widget>()));
        glib::Propagation::Stop
    });

    window.present();
}

fn suggested(label: &str) -> gtk::Button {
    let b = gtk::Button::with_label(label);
    b.add_css_class("suggested-action");
    b.set_sensitive(false);
    b
}

fn page(tag: &str, title: &str, content: &impl IsA<gtk::Widget>) -> adw::NavigationPage {
    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&adw::HeaderBar::new());
    toolbar.set_content(Some(content));
    let p = adw::NavigationPage::new(&toolbar, title);
    p.set_tag(Some(tag));
    p
}

fn column(children: &[&gtk::Widget]) -> gtk::Box {
    let b = gtk::Box::new(gtk::Orientation::Vertical, 18);
    b.set_margin_top(18);
    b.set_margin_bottom(18);
    b.set_margin_start(18);
    b.set_margin_end(18);
    for c in children {
        b.append(*c);
    }
    b
}

fn footer(button: &gtk::Button) -> gtk::Box {
    let b = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    b.set_halign(gtk::Align::End);
    b.append(button);
    b
}

// ------------------------------------------------------------ 1. profile

fn profile_page(ui: &Rc<Ui>) -> adw::NavigationPage {
    let group = adw::PreferencesGroup::builder()
        .title("What to install")
        .build();
    let next = suggested("Continue");
    let body = column(&[group.clone().upcast_ref(), footer(&next).upcast_ref()]);

    let dir = std::env::var("LIVE_INSTALL_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(crate::profile::DEFAULT_DIR));
    match crate::profile::profiles(&dir) {
        Ok(list) => {
            *ui.wizard.borrow_mut() = Wizard::with_profiles(list.clone());
            let mut first: Option<gtk::CheckButton> = None;
            for (i, p) in list.iter().enumerate() {
                let check = gtk::CheckButton::new();
                match &first {
                    None => first = Some(check.clone()),
                    Some(f) => check.set_group(Some(f)),
                }
                check.set_active(p.default);
                let row = adw::ActionRow::builder()
                    .title(&p.name)
                    .subtitle(&p.description)
                    .activatable_widget(&check)
                    .build();
                row.add_prefix(&check);
                let ui = ui.clone();
                check.connect_toggled(move |c| {
                    if c.is_active() {
                        ui.wizard.borrow_mut().chosen_profile = Some(i);
                    }
                });
                group.add(&row);
            }
            next.set_sensitive(ui.wizard.borrow().can_advance());
        }
        Err(e) => {
            group.add(&adw::ActionRow::builder()
                .title("This medium has no installable profiles")
                .subtitle(e.to_string())
                .build());
        }
    }

    let ui2 = ui.clone();
    next.connect_clicked(move |_| begin_dry_run(&ui2));
    page("profile", "Install to Disk", &body)
}

/// Resolve the chosen profile's closure. One call, two answers: whether the
/// repos are reachable at all, and the size floor the disk list needs.
fn begin_dry_run(ui: &Rc<Ui>) {
    let Some(composition) = ui
        .wizard
        .borrow()
        .profile()
        .map(|p| p.composition.clone())
    else {
        return;
    };
    ui.nav.push_by_tag("disk");
    ui.wizard.borrow_mut().step = Step::Disk;
    set_disk_message(ui, "Resolving what to install...");

    let argv = plan::dry_run_command(&composition);
    let ui = ui.clone();
    spawn_collect(&argv, move |result| match result {
        Ok(stdout) => {
            let floor = plan::floor_from_dry_run(&stdout).unwrap_or(0);
            ui.wizard.borrow_mut().floor_bytes = floor;
            begin_probe(&ui);
        }
        Err(e) => set_disk_message(
            &ui,
            &format!("Could not reach the package repositories.\n\n{e}"),
        ),
    });
}

// --------------------------------------------------------------- 2. disk

fn disk_page(ui: &Rc<Ui>) -> adw::NavigationPage {
    ui.disk_group.set_title("Choose a disk");
    ui.disk_group
        .set_description(Some("The disk you choose is erased completely."));
    let body = column(&[
        ui.disk_group.clone().upcast_ref(),
        footer(&ui.continue_disk).upcast_ref(),
    ]);
    let ui2 = ui.clone();
    ui.continue_disk.connect_clicked(move |_| {
        ui2.wizard.borrow_mut().step = Step::Identity;
        ui2.nav.push_by_tag("identity");
        update_identity(&ui2);
    });
    page("disk", "Choose a Disk", &body)
}

fn begin_probe(ui: &Rc<Ui>) {
    let floor = ui.wizard.borrow().floor_bytes;
    let argv = vec![
        plan::PKEXEC.to_string(),
        std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "live-install".into()),
        "probe".into(),
        "--json".into(),
        "--floor".into(),
        floor.to_string(),
    ];
    let ui = ui.clone();
    spawn_collect(&argv, move |result| match result {
        Ok(stdout) => match serde_json::from_str::<Vec<Disk>>(&stdout) {
            Ok(disks) => show_disks(&ui, disks),
            Err(e) => set_disk_message(&ui, &format!("Could not read the disk list: {e}")),
        },
        Err(e) => set_disk_message(&ui, &format!("Could not scan the disks.\n\n{e}")),
    });
}

fn clear_disk_rows(ui: &Rc<Ui>) {
    for row in ui.disk_rows.borrow_mut().drain(..) {
        ui.disk_group.remove(&row);
    }
}

fn set_disk_message(ui: &Rc<Ui>, text: &str) {
    clear_disk_rows(ui);
    let row = adw::ActionRow::builder().title(text).build();
    ui.disk_group.add(&row);
    ui.disk_rows.borrow_mut().push(row);
    ui.continue_disk.set_sensitive(false);
}

fn show_disks(ui: &Rc<Ui>, disks: Vec<Disk>) {
    clear_disk_rows(ui);
    ui.wizard.borrow_mut().set_disks(disks);
    let disks = ui.wizard.borrow().disks.clone();
    if disks.is_empty() {
        set_disk_message(ui, "No disks found.");
        return;
    }

    let mut first: Option<gtk::CheckButton> = None;
    for (i, d) in disks.iter().enumerate() {
        let row = adw::ActionRow::builder()
            .title(format!("{}  --  {}", d.model, human(d.bytes)))
            .subtitle(format!("{}  --  {}", d.node.display(), d.verdict))
            .build();
        if d.eligible() {
            let check = gtk::CheckButton::new();
            match &first {
                None => first = Some(check.clone()),
                Some(f) => check.set_group(Some(f)),
            }
            row.add_prefix(&check);
            row.set_activatable_widget(Some(&check));
            let ui = ui.clone();
            check.connect_toggled(move |c| {
                if c.is_active() {
                    ui.wizard.borrow_mut().choose_disk(i);
                    ui.continue_disk
                        .set_sensitive(ui.wizard.borrow().can_advance());
                }
            });
        } else {
            // Deliberately NOT set_sensitive(false): that dims the subtitle,
            // and the subtitle is the reason. Refusing to activate is the
            // whole of what "disabled" has to mean here.
            let icon = gtk::Image::from_icon_name("dialog-warning-symbolic");
            icon.add_css_class("dim-label");
            row.add_prefix(&icon);
            row.set_activatable(false);
        }
        ui.disk_group.add(&row);
        ui.disk_rows.borrow_mut().push(row);
    }
    ui.continue_disk
        .set_sensitive(ui.wizard.borrow().can_advance());
}

// ----------------------------------------------------------- 3. identity

fn identity_page(ui: &Rc<Ui>) -> adw::NavigationPage {
    let group = adw::PreferencesGroup::builder()
        .title("Set up your account")
        .build();
    for row in [
        ui.hostname.clone().upcast::<gtk::Widget>(),
        ui.user.clone().upcast(),
    ] {
        group.add(&row);
    }
    group.add(&ui.password);
    group.add(&ui.confirm);

    let hint = gtk::Label::builder()
        .xalign(0.0)
        .wrap(true)
        .build();
    hint.add_css_class("dim-label");

    let body = column(&[
        group.upcast_ref(),
        hint.clone().upcast_ref(),
        footer(&ui.continue_identity).upcast_ref(),
    ]);

    for entry in [
        ui.hostname.clone().upcast::<gtk::Widget>(),
        ui.user.clone().upcast(),
        ui.password.clone().upcast(),
        ui.confirm.clone().upcast(),
    ] {
        let ui = ui.clone();
        let hint = hint.clone();
        entry.connect_notify_local(Some("text"), move |_, _| {
            read_identity(&ui);
            hint.set_label(
                &ui.wizard
                    .borrow()
                    .blocker()
                    .map(|b| b.to_string())
                    .unwrap_or_default(),
            );
            ui.continue_identity
                .set_sensitive(ui.wizard.borrow().can_advance());
        });
    }

    let ui2 = ui.clone();
    ui.continue_identity.connect_clicked(move |_| confirm(&ui2));
    page("identity", "Your Account", &body)
}

fn read_identity(ui: &Rc<Ui>) {
    let mut w = ui.wizard.borrow_mut();
    w.identity.hostname = ui.hostname.text().to_string();
    w.identity.user = ui.user.text().to_string();
    w.identity.password = ui.password.text().to_string();
    w.identity.confirm = ui.confirm.text().to_string();
}

fn update_identity(ui: &Rc<Ui>) {
    read_identity(ui);
    ui.continue_identity
        .set_sensitive(ui.wizard.borrow().can_advance());
}

/// The point of no return, and the only dialog in the program.
fn confirm(ui: &Rc<Ui>) {
    let Some(disk) = ui.wizard.borrow().disk().cloned() else {
        return;
    };
    let d = adw::AlertDialog::new(
        Some("Erase this disk?"),
        Some(&format!(
            "{}\n{}  --  {}\n\nEverything on it is destroyed. This cannot be undone.",
            disk.model,
            disk.node.display(),
            human(disk.bytes)
        )),
    );
    d.add_response("cancel", "Cancel");
    d.add_response("erase", "Erase and Install");
    d.set_response_appearance("erase", adw::ResponseAppearance::Destructive);
    d.set_default_response(Some("cancel"));
    let parent = ui.window.clone();
    let ui = ui.clone();
    d.connect_response(None, move |_, response| {
        if response == "erase" {
            begin_install(&ui);
        }
    });
    d.present(Some(parent.upcast_ref::<gtk::Widget>()));
}

// ------------------------------------------------------------ 4. install

fn install_page(ui: &Rc<Ui>) -> adw::NavigationPage {
    let bar = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    bar.set_margin_top(6);
    bar.set_margin_bottom(6);
    bar.set_margin_start(12);
    bar.set_margin_end(12);
    bar.append(&ui.spinner);
    bar.append(&ui.status);

    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&adw::HeaderBar::new());
    toolbar.set_content(Some(&ui.log_scroll));
    toolbar.add_bottom_bar(&bar);
    let p = adw::NavigationPage::new(&toolbar, "Installing");
    p.set_tag(Some("install"));
    // Back out of an install in progress is the same refusal as closing.
    p.set_can_pop(false);
    p
}

fn begin_install(ui: &Rc<Ui>) {
    let (composition, identity, target) = {
        let w = ui.wizard.borrow();
        let Some(p) = w.profile() else { return };
        let Some(d) = w.disk() else { return };
        (p.composition.clone(), w.identity.clone(), d.node.clone())
    };

    ui.wizard.borrow_mut().step = Step::Install;
    ui.nav.push_by_tag("install");
    *ui.installing.borrow_mut() = true;
    ui.spinner.start();
    ui.status.set_label("Preparing...");

    let work = match tempdir() {
        Ok(d) => d,
        Err(e) => return finish(ui, Err(e)),
    };
    let staged = match plan::stage(&composition, &identity, &work) {
        Ok(s) => s,
        Err(e) => return finish(ui, Err(e.to_string())),
    };

    ui.status.set_label(&format!("Installing to {}", target.display()));
    let argv = plan::install_command(&staged, &target);
    append(ui, &format!("$ {}\n", argv.join(" ")));
    let done = ui.clone();
    spawn_streaming(
        &argv,
        {
            let ui = ui.clone();
            move |line| append(&ui, &line)
        },
        move |result| finish(&done, result),
    );
}

/// A private directory for the seed and the repointed descriptor. It holds a
/// password hash, so it is not world-readable and it is not `/tmp`.
fn tempdir() -> Result<PathBuf, String> {
    let base = PathBuf::from("/run/live-install");
    let dir = base.join(format!("{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let perms = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    std::fs::set_permissions(&dir, perms).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(dir)
}

fn finish(ui: &Rc<Ui>, result: Result<(), String>) {
    ui.spinner.stop();
    *ui.installing.borrow_mut() = false;
    match result {
        Ok(()) => ui.status.set_label("Installed. Remove the medium and restart."),
        Err(e) => {
            append(ui, &format!("\n{e}\n"));
            ui.status.set_label("Install failed. The log above says where.");
        }
    }
}

fn append(ui: &Rc<Ui>, text: &str) {
    let buf = ui.log.buffer();
    buf.insert(&mut buf.end_iter(), text);
    trim(&buf);
    let adj = ui.log_scroll.vadjustment();
    // Only follow the tail when the reader is already at it; scrolling up to
    // read something must not be undone by the next line.
    if adj.value() + adj.page_size() >= adj.upper() - 64.0 {
        adj.set_value(adj.upper());
    }
}

fn trim(buf: &gtk::TextBuffer) {
    let over = buf.line_count() - LOG_MAX_LINES as i32;
    if over <= 0 {
        return;
    }
    let start = buf.start_iter();
    if let Some(cut) = buf.iter_at_line(over) {
        buf.delete(&mut start.clone(), &mut cut.clone());
    }
}

// ---------------------------------------------------------- subprocesses

/// Run to completion and hand back stdout. Used for the two calls whose
/// output is a value rather than a narrative.
fn spawn_collect<F>(argv: &[String], done: F)
where
    F: FnOnce(Result<String, String>) + 'static,
{
    let args: Vec<&std::ffi::OsStr> = argv.iter().map(|s| s.as_ref()).collect();
    let proc = match gio::Subprocess::newv(
        &args,
        gio::SubprocessFlags::STDOUT_PIPE | gio::SubprocessFlags::STDERR_MERGE,
    ) {
        Ok(p) => p,
        Err(e) => return done(Err(e.to_string())),
    };
    proc.communicate_utf8_async(None, gio::Cancellable::NONE, move |res| match res {
        Ok((out, _)) => done(Ok(out.map(|s| s.to_string()).unwrap_or_default())),
        Err(e) => done(Err(e.to_string())),
    });
}

/// Run and stream stderr a line at a time onto the main context.
///
/// No thread is spawned and no read blocks the loop: each line arrives in a
/// callback that is already on the main context, which is what makes it safe
/// to touch the buffer from here.
fn spawn_streaming<L, F>(argv: &[String], line: L, done: F)
where
    L: FnMut(String) + 'static,
    F: FnOnce(Result<(), String>) + 'static,
{
    let args: Vec<&std::ffi::OsStr> = argv.iter().map(|s| s.as_ref()).collect();
    let proc = match gio::Subprocess::newv(
        &args,
        gio::SubprocessFlags::STDERR_PIPE | gio::SubprocessFlags::STDOUT_SILENCE,
    ) {
        Ok(p) => p,
        Err(e) => return done(Err(e.to_string())),
    };
    if let Some(stderr) = proc.stderr_pipe() {
        let reader = gio::DataInputStream::new(&stderr);
        pump(reader, line);
    }
    proc.wait_check_async(gio::Cancellable::NONE, move |res| {
        done(res.map_err(|e| e.to_string()))
    });
}

fn pump<L>(reader: gio::DataInputStream, line: L)
where
    L: FnMut(String) + 'static,
{
    let line = Rc::new(RefCell::new(line));
    read_one(reader, line);
}

fn read_one<L>(reader: gio::DataInputStream, line: Rc<RefCell<L>>)
where
    L: FnMut(String) + 'static,
{
    let next = reader.clone();
    reader.read_line_async(glib::Priority::DEFAULT, gio::Cancellable::NONE, move |res| {
        match res {
            Ok(bytes) if !bytes.is_empty() => {
                (line.borrow_mut())(format!("{}\n", String::from_utf8_lossy(&bytes)));
                read_one(next, line);
            }
            _ => {}
        }
    });
}

#[cfg(test)]
mod tests {
    /// The app id is a reverse-DNS identifier and not a user-facing string;
    /// the window and the desktop entry both say "Install to Disk".
    #[test]
    fn the_app_id_is_reverse_dns() {
        assert_eq!(super::APP_ID.matches('.').count(), 2);
        assert!(!super::APP_ID.contains(' '));
    }
}
