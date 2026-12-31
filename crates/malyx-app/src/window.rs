//! Opens the window, and joins the toolkit to the system.

use std::cell::RefCell;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use malyx_service::{Background, data_folder};
use winit::application::ApplicationHandler;
use winit::dpi::LogicalSize;
use winit::event::{StartCause, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
use winit::window::{Icon, UserAttentionType, Window, WindowId};

use crate::app::{App, Page};
use crate::paint::{Canvas, Painter};
use crate::style::Palette;
use crate::tasks::{Attention, Tasks, Wake};

/// The shield of the project, 96 pixels wide and high, as red, green, blue and
/// opacity. Made from `packaging/malyx.svg`.
const ICON: &[u8] = include_bytes!("../icon-96.rgba");
const ICON_SIZE: u32 = 96;

/// What the other threads tell the window.
pub(crate) enum Message {
    /// Draw again, at this time.
    Draw(Instant),
    /// The colours that the desktop prefers.
    #[cfg(not(windows))]
    Theme(egui::Theme),
    #[cfg(windows)]
    ScreenReader(egui_winit::accesskit_winit::Event),
}

#[cfg(windows)]
impl From<egui_winit::accesskit_winit::Event> for Message {
    fn from(event: egui_winit::accesskit_winit::Event) -> Self {
        Self::ScreenReader(event)
    }
}

/// Opens the window on this page, and scans these files. If there is already a
/// window, it does it instead.
pub(crate) fn open(page: Page, paths: Vec<PathBuf>) -> anyhow::Result<()> {
    let folder = data_folder();
    let background = folder.clone().map(Background::new);
    let _lock = match &background {
        None => None,
        Some(background) => match background.lock("window")? {
            Some(lock) => {
                // An installation that failed is over.
                background.resume()?;
                Some(lock)
            }
            None => {
                background.ask(&paths)?;
                return Ok(());
            }
        },
    };

    let events = EventLoop::<Message>::with_user_event();
    let events = { events }.build().context("no screen was found")?;
    let context = egui::Context::default();
    let proxy = events.create_proxy();
    context.set_request_repaint_callback(move |request| {
        let when = Instant::now().checked_add(request.delay);
        if let Some(when) = when {
            // Only fails at the end of the program.
            let _ = proxy.send_event(Message::Draw(when));
        }
    });
    let wake: Wake = {
        let context = context.clone();
        Arc::new(move || context.request_repaint())
    };
    let tasks = Tasks::start(folder, wake)?;
    tasks.scan(paths);
    let app = App::new(tasks, page, malyx_sys::language());
    app.prepare(&context);
    #[cfg(not(windows))]
    let desktop = {
        let (sender, desktop) = std::sync::mpsc::channel();
        std::thread::spawn(move || crate::theme::of_the_desktop().map(|theme| sender.send(theme)));
        desktop
    };
    let mut handler = Handler {
        #[cfg(not(windows))]
        desktop,
        proxy: events.create_proxy(),
        context,
        app,
        shown: None,
        frame: None,
        clipboard: RefCell::new(None),
        next: None,
        failure: None,
    };
    events.run_app(&mut handler)?;
    match handler.failure {
        Some(failure) => Err(failure),
        None => Ok(()),
    }
}

/// A window on the screen.
struct Shown {
    window: Rc<Window>,
    surface: softbuffer::Surface<Rc<Window>, Rc<Window>>,
    state: egui_winit::State,
    painter: Painter,
}

struct Handler {
    /// The colours that the desktop prefers, at the start.
    #[cfg(not(windows))]
    desktop: std::sync::mpsc::Receiver<egui::Theme>,
    proxy: winit::event_loop::EventLoopProxy<Message>,
    context: egui::Context,
    app: App,
    shown: Option<Shown>,
    /// The colours asked for the title of the window.
    frame: Option<Option<egui::Theme>>,
    /// Kept open: on Linux, what is copied disappears with it.
    clipboard: RefCell<Option<arboard::Clipboard>>,
    /// When to draw again.
    next: Option<Instant>,
    failure: Option<anyhow::Error>,
}

impl ApplicationHandler<Message> for Handler {
    fn resumed(&mut self, events: &ActiveEventLoop) {
        if self.shown.is_some() {
            return;
        }
        match self.show(events) {
            Ok(shown) => self.shown = Some(shown),
            Err(error) => self.fail(events, error),
        }
    }

    fn new_events(&mut self, _: &ActiveEventLoop, cause: StartCause) {
        if matches!(cause, StartCause::ResumeTimeReached { .. }) {
            self.draw_at(Instant::now());
        }
    }

    fn user_event(&mut self, events: &ActiveEventLoop, message: Message) {
        match message {
            Message::Draw(when) => {
                self.draw_at(when);
                self.ask_attention(events);
            }
            #[cfg(not(windows))]
            Message::Theme(theme) => {
                if let Some(shown) = &mut self.shown {
                    shown.state.egui_input_mut().system_theme = Some(theme);
                    self.draw_at(Instant::now());
                }
            }
            #[cfg(windows)]
            Message::ScreenReader(event) => {
                use egui_winit::accesskit_winit::WindowEvent;
                let Some(shown) = &mut self.shown else {
                    return;
                };
                match event.window_event {
                    WindowEvent::InitialTreeRequested => self.context.enable_accesskit(),
                    WindowEvent::ActionRequested(request) => {
                        shown.state.on_accesskit_action_request(request);
                    }
                    WindowEvent::AccessibilityDeactivated => self.context.disable_accesskit(),
                }
                self.draw_at(Instant::now());
            }
        }
    }

    fn window_event(&mut self, events: &ActiveEventLoop, _: WindowId, event: WindowEvent) {
        let Some(shown) = &mut self.shown else {
            return;
        };
        match event {
            // Nothing can prevent it: the scan in progress belongs to this
            // process, and the watch to another one.
            WindowEvent::CloseRequested => events.exit(),
            WindowEvent::RedrawRequested => {
                if let Err(error) = self.draw() {
                    self.fail(events, error);
                }
            }
            event => {
                // The desktop may have other colours now. Windows also gives them to
                // the title, whatever was asked.
                if matches!(
                    event,
                    WindowEvent::Focused(true) | WindowEvent::ThemeChanged(_)
                ) {
                    self.frame = None;
                }
                #[cfg(not(windows))]
                if event == WindowEvent::Focused(true) {
                    ask_theme(self.proxy.clone());
                }
                let answer = shown.state.on_window_event(&shown.window, &event);
                if answer.repaint {
                    shown.window.request_redraw();
                }
            }
        }
    }

    fn about_to_wait(&mut self, events: &ActiveEventLoop) {
        events.set_control_flow(match self.next {
            Some(when) => ControlFlow::WaitUntil(when),
            None => ControlFlow::Wait,
        });
    }
}

impl Handler {
    fn show(&self, events: &ActiveEventLoop) -> anyhow::Result<Shown> {
        let attributes = Window::default_attributes()
            .with_title("Malyx")
            .with_inner_size(LogicalSize::new(1040.0, 720.0))
            .with_min_inner_size(LogicalSize::new(760.0, 480.0))
            .with_window_icon(Icon::from_rgba(ICON.to_vec(), ICON_SIZE, ICON_SIZE).ok())
            // Shown once it is ready: the screen readers ask for it.
            .with_visible(false);
        let attributes = name(attributes);
        let window = Rc::new(events.create_window(attributes)?);
        let error = |error: softbuffer::SoftBufferError| anyhow::anyhow!("{error}");
        let screen = softbuffer::Context::new(Rc::clone(&window)).map_err(error)?;
        let surface = softbuffer::Surface::new(&screen, Rc::clone(&window)).map_err(error)?;
        let scale = Some(window.scale_factor() as f32);
        let theme = window.theme();
        #[cfg(not(windows))]
        let theme = {
            // Without it, the window would be light for an instant. An answer that
            // comes later is asked again.
            let wait = Duration::from_millis(250);
            theme.or_else(|| self.desktop.recv_timeout(wait).ok().map(frame_theme))
        };
        let root = egui::ViewportId::ROOT;
        #[allow(unused_mut, reason = "changed on Windows only")]
        let mut state =
            egui_winit::State::new(self.context.clone(), root, events, scale, theme, None);
        #[cfg(windows)]
        state.init_accesskit(events, &window, self.proxy.clone());
        window.set_visible(true);
        window.request_redraw();
        Ok(Shown {
            window,
            surface,
            state,
            painter: Painter::default(),
        })
    }

    fn fail(&mut self, events: &ActiveEventLoop, error: anyhow::Error) {
        self.failure = Some(error);
        events.exit();
    }

    fn draw_at(&mut self, when: Instant) {
        if when <= Instant::now() {
            self.next = None;
            if let Some(shown) = &self.shown {
                shown.window.request_redraw();
            }
        } else {
            self.next = Some(self.next.map_or(when, |next| next.min(when)));
        }
    }

    fn ask_attention(&self, events: &ActiveEventLoop) {
        let Some(shown) = &self.shown else {
            return;
        };
        match self.app.tasks.take_attention() {
            None => {}
            // Never above what the user is doing.
            Some(Attention::Signal) => {
                let critical = Some(UserAttentionType::Critical);
                shown.window.request_user_attention(critical);
            }
            Some(Attention::Show) => {
                shown.window.set_minimized(false);
                shown.window.focus_window();
            }
            Some(Attention::Close) => events.exit(),
        }
    }

    fn draw(&mut self) -> anyhow::Result<()> {
        let Some(shown) = &mut self.shown else {
            return Ok(());
        };
        let size = shown.window.inner_size();
        let (Some(width), Some(height)) =
            (NonZeroU32::new(size.width), NonZeroU32::new(size.height))
        else {
            // Reduced.
            return Ok(());
        };
        let started = Instant::now();
        let input = shown.state.take_egui_input(&shown.window);
        let app = &mut self.app;
        let output = self.context.run_ui(input, |ui| app.draw(ui));

        self.color_frame();

        for command in &output.platform_output.commands {
            if let egui::OutputCommand::CopyText(text) = command {
                self.copy(text);
            }
        }
        let Some(shown) = &mut self.shown else {
            return Ok(());
        };
        let system = output.platform_output;
        shown.state.handle_platform_output(&shown.window, system);

        let scale = output.pixels_per_point;
        let shapes = self.context.tessellate(output.shapes, scale);
        shown.painter.update(output.textures_delta);
        let error = |error: softbuffer::SoftBufferError| anyhow::anyhow!("{error}");
        shown.surface.resize(width, height).map_err(error)?;
        let mut pixels = shown.surface.buffer_mut().map_err(error)?;
        let page = Palette::of(self.context.theme()).page;
        pixels.fill(u32::from_be_bytes([0, page.r(), page.g(), page.b()]));
        let mut canvas = Canvas {
            pixels: &mut pixels,
            width: size.width as usize,
            height: size.height as usize,
        };
        shown.painter.paint(&mut canvas, scale, &shapes);
        shown.window.pre_present_notify();
        pixels.present().map_err(error)?;
        if std::env::var_os("MALYX_TIMES").is_some() {
            eprintln!("drawn in {:?}", started.elapsed());
        }
        Ok(())
    }

    /// The title of the window follows the colours of the page.
    fn color_frame(&mut self) {
        let choice = self.context.options(|options| options.theme_preference);
        // Windows does it alone, and then tells when they change.
        let is_known = cfg!(windows) && choice == egui::ThemePreference::System;
        let theme = (!is_known).then(|| self.context.theme());
        if self.frame != Some(theme)
            && let Some(shown) = &self.shown
        {
            shown.window.set_theme(theme.map(frame_theme));
            self.frame = Some(theme);
        }
    }

    fn copy(&self, text: &str) {
        let mut clipboard = self.clipboard.borrow_mut();
        if clipboard.is_none() {
            *clipboard = arboard::Clipboard::new().ok();
        }
        if let Some(clipboard) = &mut *clipboard {
            // Nothing is lost: the text is still on the screen.
            let _ = clipboard.set_text(text);
        }
    }
}

fn frame_theme(theme: egui::Theme) -> winit::window::Theme {
    match theme {
        egui::Theme::Light => winit::window::Theme::Light,
        egui::Theme::Dark => winit::window::Theme::Dark,
    }
}

/// The answer comes as a message.
#[cfg(not(windows))]
fn ask_theme(proxy: winit::event_loop::EventLoopProxy<Message>) {
    std::thread::spawn(move || {
        if let Some(theme) = crate::theme::of_the_desktop() {
            // Only fails at the end of the program.
            let _ = proxy.send_event(Message::Theme(theme));
        }
    });
}

/// Joins the window to the icon of the application in the desktops of Linux.
#[cfg(not(windows))]
fn name(attributes: winit::window::WindowAttributes) -> winit::window::WindowAttributes {
    use winit::platform::x11::WindowAttributesExtX11;
    attributes.with_name("malyx-app", "malyx-app")
}

#[cfg(windows)]
fn name(attributes: winit::window::WindowAttributes) -> winit::window::WindowAttributes {
    attributes
}

/// Shortest time between two windows opened by the background watch.
pub(crate) const PAUSE: Duration = Duration::from_secs(3);
