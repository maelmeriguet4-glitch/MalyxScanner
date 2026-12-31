//! Speaks to the X11 screen.

use std::path::Path;
use std::time::Duration;

use x11rb::connection::Connection as _;
use x11rb::protocol::Event;
use x11rb::protocol::xproto::{
    AtomEnum, ClientMessageEvent, ConnectionExt as _, CreateWindowAux, EventMask, ImageFormat,
    MapState, PropMode, SELECTION_NOTIFY_EVENT, SelectionNotifyEvent, WindowClass,
};
use x11rb::rust_connection::RustConnection;
use x11rb::wrapper::ConnectionExt as _;
use x11rb::{COPY_FROM_PARENT, CURRENT_TIME};

use crate::{Picture, wait};

pub(crate) struct Screen {
    connection: RustConnection,
    root: u32,
    window: u32,
}

impl Screen {
    /// Waits for the window of this process.
    pub(crate) fn of(process: u32) -> Self {
        Self::find(|screen, window| {
            screen.number(window, "_NET_WM_PID", AtomEnum::CARDINAL.into()) == Some(process)
        })
    }

    pub(crate) fn named(name: &str) -> Self {
        Self::find(|screen, window| {
            let (property, kind) = (AtomEnum::WM_NAME, AtomEnum::ANY);
            let connection = &screen.connection;
            let answer = connection.get_property(false, window, property, kind, 0, 64);
            let answer = answer.unwrap().reply();
            answer.is_ok_and(|answer| answer.value == name.as_bytes())
        })
    }

    fn find(is_it: impl Fn(&Self, u32) -> bool) -> Self {
        let (connection, number) = x11rb::connect(None).unwrap();
        let root = connection.setup().roots[number].root;
        let mut screen = Self {
            connection,
            root,
            window: root,
        };
        wait("there is no window", || {
            let tree = screen.connection.query_tree(root).unwrap().reply().unwrap();
            let mut windows = tree.children.into_iter();
            let found =
                windows.find(|window| screen.is_visible(*window) && is_it(&screen, *window));
            screen.window = found.unwrap_or(root);
            found.is_some()
        });
        screen
    }

    fn is_visible(&self, window: u32) -> bool {
        let state = self.connection.get_window_attributes(window);
        let state = state.unwrap().reply();
        state.is_ok_and(|state| state.map_state == MapState::VIEWABLE)
    }

    fn atom(&self, name: &str) -> u32 {
        let atom = self.connection.intern_atom(false, name.as_bytes());
        atom.unwrap().reply().unwrap().atom
    }

    fn number(&self, window: u32, property: &str, kind: u32) -> Option<u32> {
        let property = self.atom(property);
        let connection = &self.connection;
        let answer = connection.get_property(false, window, property, kind, 0, 1);
        answer.unwrap().reply().ok()?.value32()?.next()
    }

    pub(crate) fn look(&self) -> Picture {
        let area = self.connection.get_geometry(self.window).unwrap();
        let area = area.reply().unwrap();
        let (width, height) = (area.width, area.height);
        let format = ImageFormat::Z_PIXMAP;
        let connection = &self.connection;
        let image = connection.get_image(format, self.window, 0, 0, width, height, u32::MAX);
        let image = image.unwrap().reply().unwrap().data;
        let pixels = image.as_chunks().0.iter().map(|[b, g, r, _]| [*r, *g, *b]);
        Picture {
            width: width.into(),
            pixels: pixels.collect(),
        }
    }

    fn send(&self, kind: &str, data: [u32; 5]) {
        let message = ClientMessageEvent::new(32, self.window, self.atom(kind), data);
        let connection = &self.connection;
        connection
            .send_event(false, self.window, EventMask::NO_EVENT, message)
            .unwrap();
        connection.flush().unwrap();
    }

    /// What the cross of the window does.
    pub(crate) fn close(&self) {
        let delete = self.atom("WM_DELETE_WINDOW");
        self.send("WM_PROTOCOLS", [delete, CURRENT_TIME, 0, 0, 0]);
    }

    /// What file managers do: <https://freedesktop.org/wiki/Specifications/XDND>.
    pub(crate) fn drop_file(&self, file: &Path) {
        let connection = &self.connection;
        assert_eq!(
            self.number(self.window, "XdndAware", AtomEnum::ATOM.into()),
            Some(5)
        );
        let source = connection.generate_id().unwrap();
        let options = CreateWindowAux::new();
        let class = WindowClass::INPUT_ONLY;
        connection
            .create_window(
                0,
                source,
                self.root,
                0,
                0,
                1,
                1,
                0,
                class,
                COPY_FROM_PARENT,
                &options,
            )
            .unwrap();
        let selection = self.atom("XdndSelection");
        connection
            .set_selection_owner(source, selection, CURRENT_TIME)
            .unwrap();
        let mut address = String::from("file://");
        for byte in file.to_str().unwrap().bytes() {
            match byte {
                b'/' | b'.' | b'-' | b'_' => address.push(byte.into()),
                _ if byte.is_ascii_alphanumeric() => address.push(byte.into()),
                _ => address.push_str(&format!("%{byte:02X}")),
            }
        }
        address.push_str("\r\n");

        let list = self.atom("text/uri-list");
        let copy = self.atom("XdndActionCopy");
        self.send("XdndEnter", [source, 5 << 24, list, 0, 0]);
        self.send(
            "XdndPosition",
            [source, 0, 300 << 16 | 300, CURRENT_TIME, copy],
        );
        self.answer(&address, "XdndStatus");
        // To see what the window shows meanwhile.
        std::thread::sleep(Duration::from_millis(500));
        self.look().save("dragging");
        self.send("XdndDrop", [source, 0, CURRENT_TIME, 0, 0]);
        self.answer(&address, "XdndFinished");
    }

    /// Gives the address of the file until this message comes.
    fn answer(&self, address: &str, last: &str) {
        let last = self.atom(last);
        let connection = &self.connection;
        wait("the window does not want the file", || {
            while let Some(event) = connection.poll_for_event().unwrap() {
                match event {
                    Event::ClientMessage(message) if message.type_ == last => return true,
                    Event::SelectionRequest(request) => {
                        let (window, property) = (request.requestor, request.property);
                        let (mode, kind) = (PropMode::REPLACE, request.target);
                        connection
                            .change_property8(mode, window, property, kind, address.as_bytes())
                            .unwrap();
                        let answer = SelectionNotifyEvent {
                            response_type: SELECTION_NOTIFY_EVENT,
                            sequence: 0,
                            time: request.time,
                            requestor: window,
                            selection: request.selection,
                            target: kind,
                            property,
                        };
                        connection
                            .send_event(false, window, EventMask::NO_EVENT, answer)
                            .unwrap();
                        connection.flush().unwrap();
                    }
                    _ => {}
                }
            }
            false
        });
    }
}
