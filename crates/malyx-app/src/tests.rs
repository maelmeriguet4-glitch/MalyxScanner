//! Uses the pages like a person: looks at the texts, and clicks on them.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use egui::epaint::Shape;
use egui::{Event, Key, Modifiers, PointerButton, Pos2, Rect, Theme, vec2};
use malyx_core::{Coverage, Evidence, FileType, Gap, Report, Strength, Verdict};
use malyx_service::{Background, Entry, History, Quarantine, Settings};

use crate::app::{App, Page};
use crate::paint::{Canvas, Painter};
use crate::tasks::{ListState, Problem, Scan, ScanState, Tasks};
use crate::text::Language;

const WIDTH: f32 = 1040.0;
const HEIGHT: f32 = 720.0;

struct Screen {
    context: egui::Context,
    app: App,
    painter: Painter,
    size: egui::Vec2,
    theme: Theme,
    /// A file is held above the window.
    held: bool,
    texts: Vec<(String, Rect)>,
    pixels: Vec<u32>,
}

impl Screen {
    fn new(folder: &Path, page: Page, language: Language) -> Self {
        let tasks = Tasks::start(Some(folder.to_owned()), Arc::new(|| ())).unwrap();
        let app = App::new(tasks, page, Some(language.code().into()));
        let context = egui::Context::default();
        app.prepare(&context);
        let mut screen = Self {
            context,
            app,
            painter: Painter::default(),
            size: vec2(WIDTH, HEIGHT),
            theme: Theme::Light,
            held: false,
            texts: vec![],
            pixels: vec![],
        };
        screen.wait(|screen| screen.app.tasks.lock().list.state != ListState::Unknown);
        screen
    }

    fn frame(&mut self, events: Vec<Event>, dropped: Option<PathBuf>) {
        let mut input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, self.size)),
            system_theme: Some(self.theme),
            events,
            ..Default::default()
        };
        if self.held {
            input.hovered_files.push(egui::HoveredFile::default());
        }
        if let Some(path) = dropped {
            input.dropped_files.push(Arc::new(Dropped(path)));
        }
        let app = &mut self.app;
        let output = self.context.run_ui(input, |ui| app.draw(ui));
        self.texts.clear();
        for one in &output.shapes {
            read(&one.shape, one.clip_rect, &mut self.texts);
        }
        let shapes = self.context.tessellate(output.shapes, 1.0);
        self.painter.update(output.textures_delta);
        let (width, height) = (self.size.x as usize, self.size.y as usize);
        self.pixels = vec![0; width * height];
        let mut canvas = Canvas {
            pixels: &mut self.pixels,
            width,
            height,
        };
        self.painter.paint(&mut canvas, 1.0, &shapes);
    }

    /// Two frames: the first one can still change sizes.
    fn look(&mut self) {
        self.frame(vec![], None);
        self.frame(vec![], None);
    }

    fn wait(&mut self, is_done: impl Fn(&Self) -> bool) {
        let start = Instant::now();
        while !is_done(self) {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "{:?}",
                self.all()
            );
            std::thread::sleep(Duration::from_millis(10));
            self.look();
        }
        self.look();
    }

    fn all(&self) -> Vec<&str> {
        self.texts.iter().map(|(text, _)| text.as_str()).collect()
    }

    fn shows(&self, text: &str) -> bool {
        self.texts.iter().any(|(shown, _)| shown.contains(text))
    }

    fn click(&mut self, text: &str) {
        self.look();
        let mut found = self.texts.iter().filter(|(shown, _)| shown == text);
        let Some((_, area)) = found.next_back() else {
            panic!("{text} is not in {:?}", self.all());
        };
        let pos = area.center();
        let button = |pressed| Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        self.frame(vec![Event::PointerMoved(pos)], None);
        self.frame(vec![button(true)], None);
        self.frame(vec![button(false)], None);
        self.look();
    }

    /// Writes what is shown, to look at it: `MALYX_SCREENS=folder cargo test`.
    fn save(&self, name: &str) {
        let Some(folder) = std::env::var_os("MALYX_SCREENS") else {
            return;
        };
        let mut image = format!("P6\n{} {}\n255\n", self.size.x, self.size.y).into_bytes();
        let pixels = self.pixels.iter();
        image.extend(pixels.flat_map(|pixel| pixel.to_be_bytes().into_iter().skip(1)));
        std::fs::write(Path::new(&folder).join(format!("{name}.ppm")), image).unwrap();
    }
}

fn read(shape: &Shape, clip: Rect, texts: &mut Vec<(String, Rect)>) {
    match shape {
        Shape::Text(text) => {
            let area = text.visual_bounding_rect().intersect(clip);
            if area.is_positive() {
                texts.push((text.galley.text().to_owned(), area));
            }
        }
        Shape::Vec(shapes) => shapes.iter().for_each(|shape| read(shape, clip, texts)),
        _ => {}
    }
}

#[derive(Debug)]
struct Dropped(PathBuf);

impl egui::DroppedFile for Dropped {
    fn path(&self) -> &Path {
        &self.0
    }

    fn bytes(&self) -> Result<Vec<u8>, String> {
        std::fs::read(&self.0).map_err(|error| error.to_string())
    }
}

fn found(strength: Strength, id: &str, summary: &str) -> Evidence {
    Evidence {
        id: id.into(),
        strength,
        summary: summary.into(),
        inside: None,
    }
}

fn report(path: &Path, evidence: Vec<Evidence>, gaps: Vec<Gap>) -> Report {
    let kind = FileType {
        name: "Portable Executable".into(),
        media_type: "application/vnd.microsoft.portable-executable".into(),
        extension: "exe".into(),
        executable: true,
        container: false,
    };
    let sha256 = Some("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f".into());
    let coverage = Coverage::new(10, 10, 28, gaps);
    Report::new(path.into(), sha256, Some(kind), evidence, coverage)
}

/// One result of each kind.
fn results(folder: &Path) -> Vec<Report> {
    let proof = found(Strength::Proof, "malyx/known-malware", "Known malware: X.");
    let hint = found(Strength::Hint, "malyx_script_dropper", "Script that…");
    let long = "un-nom-de-fichier-vraiment-très-long-".repeat(6);
    vec![
        report(&folder.join("facture.exe"), vec![proof], vec![]),
        report(&folder.join(format!("{long}.js")), vec![hint], vec![]),
        report(
            &folder.join("coffre.zip"),
            vec![],
            vec![Gap::PasswordProtected],
        ),
        report(&folder.join("photo.jpg"), vec![], vec![]),
    ]
}

fn show_results(screen: &Screen, results: Vec<Report>) {
    let mut shared = screen.app.tasks.lock();
    shared.scan = Scan::default();
    shared.scan.state = ScanState::Finished;
    for report in results {
        shared.scan.add(report);
    }
}

#[test]
fn every_page_is_written_in_both_languages() {
    let folder = tempfile::tempdir().unwrap();
    for (language, texts) in [
        (
            Language::English,
            ["Scan", "History", "Settings", "Choose files"],
        ),
        (
            Language::French,
            ["Analyse", "Historique", "Réglages", "Choisir des fichiers"],
        ),
    ] {
        let mut screen = Screen::new(folder.path(), Page::Scan, language);
        if language == Language::French {
            screen.theme = Theme::Dark;
            screen.look();
        }
        for text in texts {
            assert!(screen.shows(text), "{text} is not in {:?}", screen.all());
        }
        screen.save(&format!("{}-first", language.code()));
        show_results(&screen, results(folder.path()));
        for page in ["Scan", "Protection", "History", "Quarantine", "Settings"] {
            let texts = language.texts();
            let name = match page {
                "Scan" => texts.scan,
                "Protection" => texts.protection,
                "History" => texts.history,
                "Quarantine" => texts.quarantine,
                _ => texts.settings,
            };
            screen.click(name);
            screen.save(&format!("{}-{page}", language.code()));
        }
    }
}

#[test]
fn results_are_explained_from_the_worst() {
    let folder = tempfile::tempdir().unwrap();
    let mut screen = Screen::new(folder.path(), Page::Scan, Language::French);
    screen.size.y = 1500.0;
    show_results(&screen, results(folder.path()));
    screen.look();
    let place = |text: &str| {
        let mut texts = screen.texts.iter();
        let found = texts.find(|(shown, _)| shown.contains(text));
        found
            .unwrap_or_else(|| panic!("{text}: {:?}", screen.all()))
            .1
            .min
            .y
    };
    let places = [
        "facture.exe",
        "Malware connu : X.",
        "Script qui télécharge un fichier, l'enregistre et le lance.",
        "coffre.zip",
        "• il faut un mot de passe pour l'ouvrir.",
        "photo.jpg",
    ]
    .map(place);
    assert!(places.is_sorted(), "{places:?}");
    // Never "safe" nor "clean".
    assert!(screen.shows("Aucun outil ne peut promettre"));
    for word in ["sain", "propre", "sans danger"] {
        assert!(!screen.shows(word), "{word}");
    }
    screen.save("results");
}

/// Texts that are too long for their place would hide the buttons.
#[test]
fn nothing_leaves_the_window_even_when_it_is_small() {
    let folder = tempfile::tempdir().unwrap();
    for language in Language::ALL {
        let mut screen = Screen::new(folder.path(), Page::Scan, language);
        screen.size = vec2(760.0, 2400.0);
        show_results(&screen, results(folder.path()));
        screen.app.tasks.lock().problems.push(Problem::NoDialog);
        for page in [
            Page::Scan,
            Page::Protection,
            Page::History,
            Page::Quarantine,
            Page::Settings,
        ] {
            screen.app.open(page);
            screen.look();
            for (text, area) in &screen.texts {
                assert!(area.max.x <= 760.0 - 20.0, "{page:?}: {text} {area}");
            }
            screen.save(&format!("small-{}-{page:?}", language.code()));
        }
    }
}

#[test]
fn regression_22_dropped_files_are_scanned() {
    let folder = tempfile::tempdir().unwrap();
    let mut screen = Screen::new(folder.path(), Page::Settings, Language::English);
    screen.held = true;
    screen.look();
    assert!(screen.shows("Drop them to scan them"));
    screen.save("held");
    screen.held = false;
    screen.frame(vec![], Some(folder.path().join("a.exe")));
    screen.look();
    // The program of the tests cannot scan, but it was asked to.
    assert!(!screen.shows("Colours"), "{:?}", screen.all());
    screen.wait(|screen| {
        let shared = screen.app.tasks.lock();
        matches!(shared.scan.state, ScanState::Failed(_))
    });
    assert!(screen.shows("The scan cannot start."));
}

#[test]
fn regression_30_the_window_answers_during_a_quarantine() {
    let folder = tempfile::tempdir().unwrap();
    let file = folder.path().join("big.exe");
    std::fs::write(&file, vec![7; 100_000_000]).unwrap();
    let mut screen = Screen::new(&folder.path().join("data"), Page::Scan, Language::English);
    let proof = found(Strength::Proof, "a", "A proof.");
    let coverage = Coverage::new(1, 1, 1, vec![]);
    let report = Report::new(file.clone(), None, None, vec![proof], coverage);
    assert_eq!(report.verdict(), Verdict::Malicious);
    show_results(&screen, vec![report]);
    screen.click("Put in quarantine");
    let mut longest = Duration::ZERO;
    let start = Instant::now();
    while !screen.shows("In quarantine") {
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "{:?}",
            screen.all()
        );
        let frame = Instant::now();
        screen.frame(vec![], None);
        longest = longest.max(frame.elapsed());
        assert!(screen.shows("In progress…") || screen.shows("In quarantine"));
    }
    assert!(!file.exists());
    // Slow computers draw slowly, but never as long as the copy lasts.
    assert!(longest < Duration::from_millis(1_000), "{longest:?}");
}

#[test]
fn a_file_is_restored_only_after_a_confirmation() {
    let folder = tempfile::tempdir().unwrap();
    let data = folder.path().join("data");
    let file = folder.path().join("a.exe");
    std::fs::write(&file, "dangerous").unwrap();
    let quarantine = Quarantine::new(data.join("quarantine"));
    let proof = [found(Strength::Proof, "a", "A proof.")];
    quarantine.add(&file, None, &proof).unwrap();
    assert!(!file.exists());

    let mut screen = Screen::new(&data, Page::Quarantine, Language::English);
    screen.wait(|screen| screen.shows("a.exe"));
    screen.click("Restore");
    screen.save("confirm");
    assert!(
        screen.shows("It was found malicious."),
        "{:?}",
        screen.all()
    );
    screen.click("Cancel");
    assert!(!screen.shows("It was found malicious."));
    assert!(!file.exists());

    screen.click("Restore");
    screen.click("Restore");
    screen.wait(|screen| screen.shows("The quarantine is empty."));
    assert_eq!(std::fs::read(&file).unwrap(), b"dangerous");
    assert!(screen.shows("Restored: "), "{:?}", screen.all());
}

#[test]
fn a_file_is_destroyed_only_after_a_confirmation() {
    let folder = tempfile::tempdir().unwrap();
    let data = folder.path().join("data");
    let file = folder.path().join("a.exe");
    std::fs::write(&file, "dangerous").unwrap();
    let quarantine = Quarantine::new(data.join("quarantine"));
    quarantine.add(&file, None, &[]).unwrap();
    let mut screen = Screen::new(&data, Page::Quarantine, Language::French);
    screen.wait(|screen| screen.shows("a.exe"));
    screen.click("Détruire");
    let escape = Event::Key {
        key: Key::Escape,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: Modifiers::NONE,
    };
    screen.frame(vec![escape], None);
    screen.look();
    assert!(!screen.shows("Détruire ce fichier ?"));
    assert_eq!(quarantine.list().unwrap().len(), 1);
    screen.click("Détruire");
    screen.click("Détruire");
    screen.wait(|screen| screen.shows("La quarantaine est vide."));
    assert!(quarantine.list().unwrap().is_empty() && !file.exists());
}

#[test]
fn what_the_watch_found_is_announced() {
    let folder = tempfile::tempdir().unwrap();
    let file = folder.path().join("a.exe");
    std::fs::write(&file, "dangerous").unwrap();
    let mut screen = Screen::new(folder.path(), Page::Scan, Language::English);
    screen.app.open(Page::History);
    screen.wait(|screen| screen.shows("Nothing found so far."));
    screen.app.open(Page::Scan);
    let proof = found(Strength::Proof, "a", "A proof.");
    let entry = Entry::new(&report(&file, vec![proof], vec![]), None);
    // The first look must be over: it does not announce what is old.
    std::thread::sleep(Duration::from_millis(1_500));
    History::new(folder.path().join("history.jsonl"))
        .add(&entry)
        .unwrap();
    screen.wait(|screen| screen.app.tasks.lock().news == 1);
    assert!(screen.shows("1"));
    screen.click("History");
    assert!(screen.shows("A proof.") && screen.shows("just now"));
    screen.wait(|screen| screen.shows("Still in its folder"));
    assert_eq!(screen.app.tasks.lock().news, 0);
    screen.save("history");
    std::fs::remove_file(&file).unwrap();
    screen.wait(|screen| screen.shows("No longer in its folder"));
}

#[test]
fn choices_are_written_at_once() {
    let folder = tempfile::tempdir().unwrap();
    let file = Background::new(folder.path().into()).settings();
    let first = Settings {
        folders: vec!["/one".into(), "/two".into()],
        ..Settings::default()
    };
    first.save(&file).unwrap();
    let mut screen = Screen::new(folder.path(), Page::Settings, Language::English);
    screen.click("Français");
    assert!(screen.shows("Langue"));
    screen.click("Sombres");
    screen.click("Protection");
    assert!(screen.shows("Protection arrêtée"));
    screen.click("Retirer");
    screen.click("Les nouveaux fichiers ne démarrent pas avant la fin de leur analyse");
    screen.click("Mettre tout seul les fichiers malveillants en quarantaine");
    let expected = Settings {
        watch: false,
        folders: vec!["/one".into()],
        quarantine: false,
        hold: false,
        language: Some("fr".into()),
        theme: Some("dark".into()),
    };
    assert_eq!(Settings::load(&file).unwrap(), expected);
}

#[test]
fn damaged_settings_are_told() {
    let folder = tempfile::tempdir().unwrap();
    let file = Background::new(folder.path().into()).settings();
    std::fs::write(&file, "{").unwrap();
    let mut screen = Screen::new(folder.path(), Page::Scan, Language::English);
    assert!(screen.shows("Your settings could not be read."));
    screen.click("Close");
    assert!(!screen.shows("Your settings could not be read."));
    // Kept until the user chooses something.
    assert_eq!(std::fs::read(&file).unwrap(), b"{");
}
