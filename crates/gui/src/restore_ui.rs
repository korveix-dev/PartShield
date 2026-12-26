//! Pantallas de «Restaurar»: elegir la copia, elegir el disco, confirmar
//! con su número de serie y ver el progreso.

use std::rc::Rc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use adw::prelude::*;
use gtk::{gio, glib};
use partshield_core::detect::devices::{human_size, Disk};

use crate::progress::{self, Meter, Part};
use crate::restore::{self, FoundSet, RestoreEvent, SetVerdict};
use crate::{error_status, group, header, model, plain_row};

const NOTED_LOOK: (&str, &str, &str) = (
    "object-select-symbolic",
    "verdict-soft",
    "Identical to the original · with a note",
);

fn verdict_look(v: SetVerdict) -> (&'static str, &'static str, &'static str) {
    match v {
        SetVerdict::Valid => ("object-select-symbolic", "verdict-ok", "Verified"),
        SetVerdict::Reduced => (
            "dialog-warning-symbolic",
            "verdict-warn",
            "Not fully verified",
        ),
        SetVerdict::Invalid => ("dialog-error-symbolic", "verdict-bad", "Not valid"),
    }
}

fn part_look(p: &restore::SetPart) -> (&'static str, &'static str, &'static str) {
    if p.noted() {
        NOTED_LOOK
    } else {
        verdict_look(p.verdict)
    }
}

fn set_look(set: &restore::BackupSet) -> (&'static str, &'static str, &'static str) {
    if set.only_noted() {
        NOTED_LOOK
    } else {
        verdict_look(set.verdict())
    }
}

/// «27 nov 2026, 22:15» a partir de la fecha RFC 3339 del conjunto.
fn when(created: &str) -> String {
    const SHOWN: &str = "%d/%m/%Y %H:%M";
    chrono::DateTime::parse_from_rfc3339(created)
        .map(|d| d.format(SHOWN).to_string())
        .or_else(|_| {
            // Las copias sin conjunto solo guardan fecha y hora locales.
            chrono::NaiveDateTime::parse_from_str(created, "%Y-%m-%dT%H:%M:%S")
                .map(|d| d.format(SHOWN).to_string())
        })
        .unwrap_or_else(|_| created.to_string())
}

fn disk_name(set: &restore::BackupSet) -> String {
    match &set.disk.model {
        Some(m) => format!("{} · {}", m.trim(), human_size(set.disk.size)),
        None => format!("{} disk", human_size(set.disk.size)),
    }
}

// ------------------------------------------------------------ elegir copia

pub fn restore_page(app: &adw::Application, nav: &adw::NavigationView) -> adw::NavigationPage {
    let toolbar = adw::ToolbarView::new();
    let head = header(app);
    let refresh = gtk::Button::builder()
        .child(
            &adw::ButtonContent::builder()
                .icon_name("view-refresh-symbolic")
                .label("Refresh disks")
                .build(),
        )
        .tooltip_text("Search for backups again: use it after connecting a disk")
        .build();
    head.pack_start(&refresh);
    toolbar.add_top_bar(&head);
    let page = adw::NavigationPage::builder()
        .title("Restore")
        .child(&toolbar)
        .build();
    search(app, nav, &toolbar);
    {
        let (app, nav, toolbar) = (app.clone(), nav.clone(), toolbar.clone());
        refresh.connect_clicked(move |_| search(&app, &nav, &toolbar));
    }
    page
}

/// Busca copias en los discos conectados y las lista en `toolbar`.
fn search(app: &adw::Application, nav: &adw::NavigationView, toolbar: &adw::ToolbarView) {
    let spinner = gtk::Spinner::new();
    spinner.start();
    spinner.set_size_request(32, 32);
    toolbar.set_content(Some(
        &adw::StatusPage::builder()
            .title("Looking for backups…")
            .description("On the connected disks, without writing anything to them.")
            .child(&spinner)
            .build(),
    ));
    let (tb, app, nav) = (toolbar.clone(), app.clone(), nav.clone());
    glib::spawn_future_local(async move {
        let res = gio::spawn_blocking(|| {
            model::list_disks().map(|(disks, _)| {
                let found = restore::find_sets(&disks);
                (disks, found)
            })
        })
        .await;
        let w = match res {
            Ok(Ok((disks, found))) => sets_view(&app, &nav, Rc::new(disks), found),
            Ok(Err(e)) => error_status("Could not read the disks", &format!("{e:#}")),
            Err(_) => error_status("The search was interrupted", "Internal PartShield error."),
        };
        tb.set_content(Some(&w));
    });
}

fn sets_view(
    app: &adw::Application,
    nav: &adw::NavigationView,
    disks: Rc<Vec<Disk>>,
    found: Vec<FoundSet>,
) -> gtk::Widget {
    if found.is_empty() {
        return adw::StatusPage::builder()
            .icon_name("drive-removable-media-symbolic")
            .title("No backups found")
            .description(
                "Connect the disk where you saved them (partshield-copias folder) and press \
                 \"Refresh disks\" at the top.\nBackups of single partitions are \
                 restored from the command line: partshield restore.",
            )
            .build()
            .upcast();
    }
    let page = adw::PreferencesPage::new();
    let list = group(
        "1 · Which backup should I restore?",
        Some("Most recent first."),
    );
    for f in found {
        let (icon, class, word) = set_look(&f.set);
        let n = f.set.parts.len();
        let mut sub = format!(
            "{} · {n} {} · {word}",
            disk_name(&f.set),
            if n == 1 { "partition" } else { "partitions" }
        );
        let blocked = f.not_restorable();
        if let Some(why) = &blocked {
            sub.push_str(&format!(" · Cannot be restored as a whole: {why}"));
        }
        let row = plain_row(&format!("Backup from {}", when(&f.set.created)), &sub);
        let img = gtk::Image::from_icon_name(icon);
        img.add_css_class(class);
        row.add_prefix(&img);
        if blocked.is_none() {
            row.set_activatable(true);
            row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
            let (app, nav, disks, f) = (app.clone(), nav.clone(), disks.clone(), Rc::new(f));
            row.connect_activated(move |_| nav.push(&target_page(&app, &nav, &disks, f.clone())));
        } else {
            row.add_css_class("dim-label");
        }
        list.add(&row);
    }
    page.add(&list);
    page.upcast()
}

// ------------------------------------------------------------ elegir disco

fn target_page(
    app: &adw::Application,
    nav: &adw::NavigationView,
    disks: &[Disk],
    found: Rc<FoundSet>,
) -> adw::NavigationPage {
    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&header(app));
    let page = adw::PreferencesPage::new();
    let set = &found.set;

    let what = group(
        &format!("Backup from {}", when(&set.created)),
        Some(&disk_name(set)),
    );
    for p in &set.parts {
        let (icon, class, word) = part_look(p);
        let row = plain_row(&p.title, word);
        let img = gtk::Image::from_icon_name(icon);
        img.add_css_class(class);
        row.add_prefix(&img);
        what.add(&row);
    }
    page.add(&what);
    if set.only_noted() {
        let note = adw::PreferencesGroup::new();
        let row = plain_row(
            "Backup identical to the original",
            "It can be restored. One part already carried a flag in the original; the backup \
             did not set it, and it will come back as it was when restored.",
        );
        let img = gtk::Image::from_icon_name("object-select-symbolic");
        img.add_css_class("verdict-soft");
        row.add_prefix(&img);
        note.add(&row);
        page.add(&note);
    } else if set.verdict() != SetVerdict::Valid {
        let warn = adw::PreferencesGroup::new();
        let row = plain_row(
            "This backup is not fully verified",
            "Some part did not pass the full verification. It can be restored, but there is \
             no guarantee that the result will boot or be complete.",
        );
        let img = gtk::Image::from_icon_name("dialog-warning-symbolic");
        img.add_css_class("verdict-warn");
        row.add_prefix(&img);
        warn.add(&row);
        page.add(&warn);
    }

    let loops = std::env::var_os("PARTSHIELD_SANDBOX").is_some();
    let targets: Vec<Disk> = restore::restore_targets(disks, &found, loops)
        .into_iter()
        .cloned()
        .collect();
    let dest = group(
        "2 · Onto which disk?",
        Some(
            "The whole disk is erased and left as it was when the backup was made. Only disks \
             where it fits are listed; never the one holding the backup or the PartShield USB.",
        ),
    );
    let anchor = gtk::CheckButton::new();
    let mut radios: Vec<(Disk, gtk::CheckButton)> = Vec::new();
    for d in &targets {
        let radio = gtk::CheckButton::new();
        radio.set_valign(gtk::Align::Center);
        radio.set_group(Some(&anchor));
        let original = d.serial.is_some() && d.serial == set.disk.serial;
        let mut sub = vec![d.path.display().to_string()];
        if let Some(s) = &d.serial {
            sub.push(format!("serial number {s}"));
        }
        if original {
            sub.push("this is the original disk".into());
        }
        let row = plain_row(&model::disk_title(d), &sub.join(" · "));
        row.add_prefix(&radio);
        row.set_activatable_widget(Some(&radio));
        dest.add(&row);
        radios.push((d.clone(), radio));
    }
    // Marcado al abrir: el disco original si está; si no, el único que haya.
    let pick = radios
        .iter()
        .position(|(d, _)| d.serial.is_some() && d.serial == set.disk.serial)
        .or((radios.len() == 1).then_some(0));
    if let Some((_, r)) = pick.and_then(|i| radios.get(i)) {
        r.set_active(true);
    }
    if targets.is_empty() {
        let row = plain_row(
            "There is no disk where it fits",
            &format!(
                "A disk of at least {} is needed, other than the one holding the backup.",
                human_size(found.min_size)
            ),
        );
        row.add_prefix(&gtk::Image::from_icon_name("dialog-warning-symbolic"));
        dest.add(&row);
    }
    page.add(&dest);

    let go = gtk::Button::builder()
        .label("Restore…")
        .halign(gtk::Align::Center)
        .margin_top(12)
        .build();
    go.add_css_class("pill");
    go.add_css_class("destructive-action");
    let radios = Rc::new(radios);
    let refresh = {
        let (go, radios) = (go.clone(), radios.clone());
        move || go.set_sensitive(radios.iter().any(|(_, r)| r.is_active()))
    };
    refresh();
    for (_, r) in radios.iter() {
        let refresh = refresh.clone();
        r.connect_toggled(move |_| refresh());
    }
    let gg = adw::PreferencesGroup::new();
    gg.add(&go);
    page.add(&gg);

    {
        let (app, nav, found, radios) = (app.clone(), nav.clone(), found.clone(), radios.clone());
        go.connect_clicked(move |button| {
            let Some((disk, _)) = radios.iter().find(|(_, r)| r.is_active()) else {
                return;
            };
            confirm(button, &app, &nav, found.clone(), disk.clone());
        });
    }

    toolbar.set_content(Some(&page));
    adw::NavigationPage::builder()
        .title("Restore")
        .child(&toolbar)
        .build()
}

/// Pide teclear el final del número de serie del disco que se va a borrar.
fn confirm(
    parent: &gtk::Button,
    app: &adw::Application,
    nav: &adw::NavigationView,
    found: Rc<FoundSet>,
    disk: Disk,
) {
    let word = restore::confirmation_word(&disk);
    let mut body = format!(
        "EVERYTHING on this disk will be erased:\n\n{}\n{}",
        model::disk_title(&disk),
        disk.path.display()
    );
    if let Some(s) = &disk.serial {
        body.push_str(&format!("\nSerial number: {s}"));
    }
    body.push_str(&if disk.serial.is_some() && word != "ERASE" {
        format!("\n\nTo confirm, type the last 4 characters of the serial number: {word}")
    } else {
        "\n\nThis disk has no serial number. To confirm, type: ERASE".to_string()
    });
    let dialog =
        adw::AlertDialog::new(Some("Erase this disk and restore the backup?"), Some(&body));
    let entry = gtk::Entry::builder()
        .activates_default(true)
        .placeholder_text(&word)
        .build();
    dialog.set_extra_child(Some(&entry));
    dialog.add_responses(&[("cancel", "Cancel"), ("go", "Erase and restore")]);
    dialog.set_response_appearance("go", adw::ResponseAppearance::Destructive);
    dialog.set_default_response(Some("go"));
    dialog.set_close_response("cancel");
    dialog.set_response_enabled("go", false);
    {
        let (dialog, word) = (dialog.clone(), word.clone());
        entry.connect_changed(move |e| {
            dialog.set_response_enabled("go", e.text().trim().eq_ignore_ascii_case(&word));
        });
    }
    let (app, nav) = (app.clone(), nav.clone());
    dialog.connect_response(None, move |_, response| {
        if response == "go" {
            nav.push(&progress_page(&app, &nav, found.clone(), disk.clone()));
        }
    });
    dialog.present(Some(parent));
}

// ---------------------------------------------------------------- progreso

fn progress_page(
    app: &adw::Application,
    nav: &adw::NavigationView,
    found: Rc<FoundSet>,
    disk: Disk,
) -> adw::NavigationPage {
    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&header(app));
    let page = adw::NavigationPage::builder()
        .title("Restoring")
        .child(&toolbar)
        .can_pop(false)
        .build();

    let bar = gtk::ProgressBar::builder().show_text(true).build();
    let step = gtk::Label::new(Some("Checking the backup files…"));
    step.add_css_class("step-title");
    step.set_wrap(true);
    // Bytes de la fase en curso y velocidad.
    let bytes = gtk::Label::new(None);
    bytes.add_css_class("numeric");
    bytes.set_wrap(true);
    let elapsed = gtk::Label::new(Some("0:00:00"));
    elapsed.add_css_class("numeric");
    elapsed.add_css_class("dim-label");
    let log = gtk::TextView::builder()
        .editable(false)
        .cursor_visible(false)
        .monospace(true)
        .wrap_mode(gtk::WrapMode::WordChar)
        .top_margin(8)
        .bottom_margin(8)
        .left_margin(8)
        .right_margin(8)
        .build();
    let scroll = gtk::ScrolledWindow::builder()
        .child(&log)
        .min_content_height(220)
        .build();
    scroll.add_css_class("card");
    let details = gtk::Expander::builder()
        .label("Show details")
        .child(&scroll)
        .margin_top(12)
        .build();
    let col = gtk::Box::new(gtk::Orientation::Vertical, 8);
    col.append(&step);
    col.append(&bar);
    col.append(&bytes);
    col.append(&elapsed);
    col.append(&details);
    let status = adw::StatusPage::builder()
        .icon_name("document-revert-symbolic")
        .title("Restoring")
        .description("Do not turn off the computer or disconnect any disk.")
        .child(&adw::Clamp::builder().maximum_size(640).child(&col).build())
        .vexpand(true)
        .build();
    toolbar.set_content(Some(&status));

    let total = restore::restore_steps(&found);
    let (tx, rx) = mpsc::channel::<RestoreEvent>();
    // Parte 0: comprobar los archivos de la copia. Después, los pasos. Hasta
    // que llega el plan no se sabe cuánto pesa cada cosa.
    let mut meter = Meter::new(vec![Part::new(1, progress::CHECK_FILES)]);
    meter.start(0);
    let start = Instant::now();
    {
        let (tb, nav, page2) = (toolbar.clone(), nav.clone(), page.clone());
        let target = disk.path.clone();
        glib::timeout_add_local(Duration::from_millis(250), move || {
            let buf = log.buffer();
            let mut finished = None;
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    RestoreEvent::Plan { check_bytes, steps } => {
                        meter = Meter::new(restore_parts(check_bytes, &steps));
                        meter.start(0);
                    }
                    RestoreEvent::Step(i, title) => {
                        meter.start(i + 1);
                        step.set_text(&format!("Step {} of {total} · {title}", i + 1));
                    }
                    RestoreEvent::Command(c) => {
                        buf.insert(&mut buf.end_iter(), &progress::log_line(&c));
                        let adj = scroll.vadjustment();
                        adj.set_value(adj.upper());
                    }
                    RestoreEvent::Bytes(p) => meter.on(p, Instant::now()),
                    RestoreEvent::Finished(r) => finished = Some(r),
                }
            }
            if matches!(finished, Some(Ok(_))) {
                meter.finish();
            }
            // Por bytes: la comprobación previa y cada partición pesan lo
            // que hay que leer y escribir.
            let frac = meter.fraction();
            bar.set_fraction(frac);
            bar.set_text(Some(&progress::bar_text(
                frac,
                meter.remaining(start.elapsed()),
            )));
            bytes.set_text(&meter.detail().unwrap_or_default());
            let secs = start.elapsed().as_secs();
            elapsed.set_text(&format!(
                "{}:{:02}:{:02}",
                secs / 3600,
                secs / 60 % 60,
                secs % 60
            ));
            match finished {
                Some(r) => {
                    tb.set_content(Some(&result_view(&nav, &target, r)));
                    page2.set_can_pop(true);
                    page2.set_title("Result");
                    glib::ControlFlow::Break
                }
                None => glib::ControlFlow::Continue,
            }
        });
    }
    let (found, target) = ((*found).clone(), disk.path.clone());
    gio::spawn_blocking(move || restore::run_restore(&found, &target, tx));
    page
}

/// Las partes de la barra de una restauración: primero comprobar los
/// archivos de la copia (pesa lo que ocupan) y después cada paso (pesa lo
/// que escribe; la tabla de particiones, nada).
fn restore_parts(check_bytes: u64, steps: &[u64]) -> Vec<Part> {
    let mut parts = vec![Part::new(check_bytes, progress::CHECK_FILES)];
    parts.extend(steps.iter().map(|&bytes| {
        if bytes == 0 {
            Part::new(1, progress::NO_BYTES)
        } else {
            Part::new(bytes, progress::RESTORE_PART)
        }
    }));
    parts
}

/// El texto de una restauración fallida. Si falló en las comprobaciones
/// previas, el disco de destino no se ha tocado y hay que decirlo; el aviso
/// de «a medias» es solo para un fallo posterior, ya escribiendo.
fn failure_text(error: &str) -> String {
    if error.contains(restore::NOTHING_WRITTEN) {
        format!("{error}\n\nThe destination disk has not been touched: it is as it was.")
    } else {
        format!("{error}\n\nThe disk may have been left half-written: do not rely on it.")
    }
}

fn result_view(
    nav: &adw::NavigationView,
    target: &std::path::Path,
    result: Result<Vec<String>, String>,
) -> gtk::Widget {
    let page = adw::PreferencesPage::new();
    let (icon, title, desc, css) = match &result {
        Ok(_) => (
            "object-select-symbolic",
            "Restored",
            format!(
                "{} is now as it was when the backup was made. Shut down, remove the \
                 PartShield USB and boot from the disk.",
                target.display()
            ),
            "success",
        ),
        Err(e) => (
            "dialog-error-symbolic",
            "The restore did NOT finish",
            failure_text(e),
            "error",
        ),
    };
    let head = adw::StatusPage::builder()
        .icon_name(icon)
        .title(title)
        .description(glib::markup_escape_text(&desc).as_str())
        .build();
    head.add_css_class(css);
    head.add_css_class("compact");
    let hg = adw::PreferencesGroup::new();
    hg.add(&head);
    page.add(&hg);
    if let Ok(done) = &result {
        let g = group("What was done", None);
        for line in done {
            let row = plain_row(line, "");
            let img = gtk::Image::from_icon_name("object-select-symbolic");
            img.add_css_class("verdict-ok");
            row.add_prefix(&img);
            g.add(&row);
        }
        page.add(&g);
    }
    let back = gtk::Button::builder()
        .label("Back to start")
        .halign(gtk::Align::Center)
        .build();
    back.add_css_class("pill");
    {
        let nav = nav.clone();
        back.connect_clicked(move |_| {
            nav.pop_to_tag("inicio");
        });
    }
    let g = adw::PreferencesGroup::new();
    g.add(&back);
    page.add(&g);
    page.upcast()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_before_writing_says_the_disk_is_untouched() {
        let e = "\"Boot (EFI) · 100 MiB\": nothing has been written to the disk: \
                 reading /copias/p1.raw.zst: Input/output error (os error 5)";
        let text = failure_text(e);
        assert!(text.contains("has not been touched"), "{text}");
        assert!(!text.contains("half-written"), "{text}");
    }

    #[test]
    fn a_failure_while_writing_warns_about_a_half_written_disk() {
        let text = failure_text("writing /dev/loop9p2: No space left on device");
        assert!(text.contains("half-written"), "{text}");
        assert!(!text.contains("has not been touched"), "{text}");
    }
}
