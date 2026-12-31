//! The dashboard: our own GTK window, opened by a left click on the tray icon.

pub mod model;
mod placement;

use crate::commands::{Command, DISARM_PRESETS};
use crate::poll::Update;
use crate::settings::Settings;
use gtk::prelude::*;
use gtk::{gdk, glib};
use gtk4_layer_shell::{Edge, KeyboardMode, Layer, LayerShell};
use model::{Body, Lamp};
use placement::Rect;
use std::cell::{Cell, RefCell};
use std::f64::consts::PI;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

const WIDTH: i32 = 352;

// The padding and the border of `.dashboard` and the padding of `.well` and
// of `.tile` in style.css, on each side. A test reads them there.
const CARD_PADDING: i32 = 14;
const CARD_BORDER: i32 = 1;
const WELL_PADDING: i32 = 5;
const TILE_PADDING: i32 = 8;

const COLUMN_GAP: i32 = 6;
const TILE_GAP: i32 = 6;
const LAMP: i32 = 7;
const ICON: i32 = 14;

/// The width of a column of tiles, 153 px: the window less the padding and
/// the border of the card, the padding of the well and the gap between the
/// columns, split in two.
const COLUMN: i32 = (WIDTH - 2 * (CARD_PADDING + CARD_BORDER) - 2 * WELL_PADDING - COLUMN_GAP) / 2;

/// What a tile leaves its name and its reading side by side, 98 px: a column
/// less the tile's padding, the lamp, the icon and the three gaps between
/// the lamp, the icon, the name and the reading.
const TILE_TEXT: i32 = COLUMN - 2 * TILE_PADDING - LAMP - ICON - 3 * TILE_GAP;

type TileWidgets = (
    gtk::Box,
    gtk::Box,
    gtk::Image,
    gtk::Label,
    gtk::Label,
    gtk::Label,
);

pub struct Dashboard {
    window: gtk::Window,
    layer_shell: bool,
    icon: gtk::Image,
    title: gtk::Label,
    detail: gtk::Label,
    pill: gtk::Label,
    pill_class: RefCell<&'static str>,
    /// Why the last command did not run. Hidden until one does not, and it
    /// never moves the state above it.
    notice: gtk::Label,
    mode_row: gtk::Box,
    enforce: gtk::ToggleButton,
    learn: gtk::ToggleButton,
    /// Set while `update` moves the mode toggles, so the move is not sent
    /// back to the daemon as a command.
    syncing: Rc<Cell<bool>>,
    body: gtk::Stack,
    ring: gtk::DrawingArea,
    ring_fraction: Rc<Cell<f64>>,
    /// What the ring measures against, latched when a disarm starts. The
    /// daemon only reports what is left, so recomputing it every second would
    /// refill the ring each time the remainder crosses a preset.
    ring_total: Cell<u64>,
    ring_label: gtk::Label,
    pending_title: gtk::Label,
    pending_reason: gtk::Label,
    down_message: gtk::Label,
    watching: gtk::Label,
    /// Holds the tiles. Hidden with them, so its well does not show up empty.
    grid: gtk::Grid,
    tiles: Vec<TileWidgets>,
    footer: gtk::Label,
    /// Takes the keyboard focus on every open, so a stray Enter or Space
    /// cannot switch the mode or disarm.
    close: gtk::Button,
    /// Set by the first key press, which is when a focus ring is wanted.
    typed: Rc<Cell<bool>>,
}

fn label(classes: &[&str]) -> gtk::Label {
    let l = gtk::Label::builder().xalign(0.0).build();
    for class in classes {
        l.add_css_class(class);
    }
    l
}

fn command_button(
    text: &str,
    command: Command,
    commands: &async_channel::Sender<Command>,
) -> gtk::Button {
    let button = gtk::Button::with_label(text);
    let commands = commands.clone();
    button.connect_clicked(move |_| {
        let _ = commands.try_send(command);
    });
    button
}

impl Dashboard {
    /// `open` follows the window: the poller only asks the daemon to walk the
    /// buses while the dashboard is on screen.
    pub fn new(
        app: &gtk::Application,
        commands: async_channel::Sender<Command>,
        open: Arc<AtomicBool>,
        settings: Rc<Settings>,
    ) -> Rc<Self> {
        let window = gtk::Window::builder()
            .application(app)
            .title("plugkill")
            .resizable(false)
            .default_width(WIDTH)
            .build();
        window.add_css_class("plugkill-dashboard");
        // Every show and hide goes through the property, so this is the one place.
        window.connect_visible_notify(move |w| open.store(w.is_visible(), Ordering::Relaxed));
        let layer_shell = gtk4_layer_shell::is_supported();
        if layer_shell {
            window.init_layer_shell();
            window.set_layer(Layer::Overlay);
            window.set_namespace(Some("plugkill-dashboard"));
            window.set_keyboard_mode(KeyboardMode::OnDemand);
        }

        let root = gtk::Box::new(gtk::Orientation::Vertical, 12);
        root.add_css_class("dashboard");
        window.set_child(Some(&root));

        let header = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        let icon = gtk::Image::new();
        icon.set_pixel_size(30);
        let titles = gtk::Box::new(gtk::Orientation::Vertical, 0);
        titles.set_hexpand(true);
        let title = label(&["state-title"]);
        let detail = label(&["state-detail"]);
        // A wrapping label asks for its whole text on one line; without a cap
        // the non-resizable window grows to fit it.
        detail.set_wrap(true);
        detail.set_max_width_chars(1);
        titles.append(&title);
        titles.append(&detail);
        let pill = label(&["pill"]);
        pill.set_valign(gtk::Align::Center);
        header.append(&icon);
        header.append(&titles);
        header.append(&pill);
        root.append(&header);

        // A command the daemon refused, under the header where the state is.
        let notice = label(&["notice"]);
        notice.set_wrap(true);
        notice.set_max_width_chars(1);
        notice.set_visible(false);
        root.append(&notice);

        let mode_row = gtk::Box::new(gtk::Orientation::Horizontal, 3);
        mode_row.add_css_class("segm");
        mode_row.set_homogeneous(true);
        let enforce = gtk::ToggleButton::with_label("Enforce");
        let learn = gtk::ToggleButton::with_label("Learn");
        enforce.add_css_class("seg");
        learn.add_css_class("seg");
        enforce.set_hexpand(true);
        learn.set_hexpand(true);
        learn.set_group(Some(&enforce));
        mode_row.append(&enforce);
        mode_row.append(&learn);
        root.append(&mode_row);
        let syncing = Rc::new(Cell::new(false));
        for (button, command) in [(&enforce, Command::Enforce), (&learn, Command::Learn)] {
            let syncing = syncing.clone();
            let commands = commands.clone();
            button.connect_toggled(move |b| {
                if b.is_active() && !syncing.get() {
                    let _ = commands.try_send(command);
                }
            });
        }

        let body = gtk::Stack::new();
        // Size the body by the visible page only. A homogeneous stack also measures
        // hidden pages, and when the window shrinks GTK measures its width for the
        // new height, so a squeezed kill-pending reason would widen the window.
        body.set_vhomogeneous(false);
        body.set_hhomogeneous(false);

        let presets = gtk::Box::new(gtk::Orientation::Vertical, 10);
        let presets_title = label(&["section"]);
        presets_title.set_label("DISARM FOR");
        presets.append(&presets_title);
        let preset_row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        preset_row.add_css_class("presets");
        preset_row.set_homogeneous(true);
        for (secs, _, short) in DISARM_PRESETS {
            preset_row.append(&command_button(short, Command::Disarm(secs), &commands));
        }
        presets.append(&preset_row);
        body.add_named(&presets, Some("presets"));

        let countdown = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        countdown.add_css_class("countdown");
        let ring_fraction = Rc::new(Cell::new(1.0));
        let ring = gtk::DrawingArea::builder()
            .content_width(74)
            .content_height(74)
            .build();
        ring.add_css_class("ring");
        {
            let fraction = ring_fraction.clone();
            ring.set_draw_func(move |area, cr, w, h| {
                let colour = gtk::prelude::WidgetExt::color(area);
                draw_ring(cr, colour, w, h, fraction.get());
            });
        }
        let ring_overlay = gtk::Overlay::new();
        ring_overlay.set_child(Some(&ring));
        let ring_label = label(&["ring-label"]);
        ring_label.set_halign(gtk::Align::Center);
        ring_overlay.add_overlay(&ring_label);
        let countdown_text = gtk::Box::new(gtk::Orientation::Vertical, 4);
        countdown_text.set_valign(gtk::Align::Center);
        let unprotected = label(&["box-title"]);
        unprotected.set_label("Unprotected");
        let rearms = label(&["state-detail"]);
        rearms.set_label("re-arms automatically");
        let arm = command_button("Arm now", Command::Arm, &commands);
        arm.add_css_class("bigbtn");
        arm.add_css_class("suggested-action");
        arm.set_halign(gtk::Align::Start);
        countdown_text.append(&unprotected);
        countdown_text.append(&rearms);
        countdown_text.append(&arm);
        countdown.append(&ring_overlay);
        countdown.append(&countdown_text);
        body.add_named(&countdown, Some("countdown"));

        let pending = gtk::Box::new(gtk::Orientation::Vertical, 6);
        pending.add_css_class("pending");
        let pending_title = label(&["box-title"]);
        let pending_reason = label(&[]);
        pending_reason.set_wrap(true);
        pending_reason.set_max_width_chars(1);
        let disarm = command_button("Disarm 5 min", Command::Disarm(300), &commands);
        disarm.add_css_class("bigbtn");
        disarm.add_css_class("destructive-action");
        disarm.set_halign(gtk::Align::Start);
        pending.append(&pending_title);
        pending.append(&pending_reason);
        pending.append(&disarm);
        body.add_named(&pending, Some("pending"));

        let down_message = label(&["down"]);
        down_message.set_wrap(true);
        down_message.set_max_width_chars(1);
        body.add_named(&down_message, Some("down"));
        root.append(&body);

        let watching = label(&["section"]);
        root.append(&watching);
        let grid = gtk::Grid::builder()
            .row_spacing(6)
            .column_spacing(COLUMN_GAP)
            .column_homogeneous(true)
            .build();
        grid.add_css_class("well");
        let mut tiles = Vec::new();
        for i in 0..plugkill_core::ipc::BUSES.len() {
            let tile = gtk::Box::new(gtk::Orientation::Horizontal, TILE_GAP);
            tile.add_css_class("tile");
            // The lamp says watched or not; the size request is the whole widget.
            let lamp = gtk::Box::new(gtk::Orientation::Horizontal, 0);
            lamp.add_css_class("lamp");
            lamp.set_size_request(LAMP, LAMP);
            lamp.set_halign(gtk::Align::Center);
            lamp.set_valign(gtk::Align::Center);
            let icon = gtk::Image::new();
            // 2 px under the usual 16, to give the name and its reading more
            // room beside each other.
            icon.set_pixel_size(ICON);
            icon.add_css_class("tile-icon");
            let name = label(&["tile-name"]);
            // The name is never cut. Under it go an amber tile's state, and a
            // reading too wide to go beside it: `update` measures both texts.
            // Only a reading too wide even there is cut.
            let note = label(&["tile-value"]);
            note.set_ellipsize(gtk::pango::EllipsizeMode::End);
            note.set_visible(false);
            let names = gtk::Box::new(gtk::Orientation::Vertical, 0);
            names.set_hexpand(true);
            names.set_valign(gtk::Align::Center);
            names.append(&name);
            names.append(&note);
            let value = label(&["tile-value"]);
            tile.append(&lamp);
            tile.append(&icon);
            tile.append(&names);
            tile.append(&value);
            grid.attach(&tile, (i % 2) as i32, (i / 2) as i32, 1, 1);
            tiles.push((tile, lamp, icon, name, note, value));
        }
        root.append(&grid);

        let foot = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        foot.add_css_class("foot");
        let footer = label(&["state-detail"]);
        footer.set_hexpand(true);
        // Uptime over the violation count: beside three buttons, the two on
        // one line were cut off. Each line still gives way, or a long one
        // would widen a window the placement math assumes is WIDTH.
        footer.set_ellipsize(gtk::pango::EllipsizeMode::End);
        let close = gtk::Button::with_label("Close");
        {
            let window = window.clone();
            close.connect_clicked(move |_| window.set_visible(false));
        }
        // The second way in, beside the tray menu (A2).
        let settings_button = gtk::Button::with_label("Settings");
        settings_button.connect_clicked(move |_| settings.open());
        foot.append(&footer);
        foot.append(&settings_button);
        foot.append(&command_button("Reload", Command::Reload, &commands));
        foot.append(&close);
        root.append(&foot);

        // Esc closes. The first key press is also what earns a focus ring: GTK
        // turns focus-visible back on by itself once the compositor hands the
        // layer surface its keyboard, which drew a ring on Close while the
        // pointer was somewhere else entirely.
        let typed = Rc::new(Cell::new(false));
        let keys = gtk::EventControllerKey::new();
        {
            let window = window.clone();
            let typed = typed.clone();
            keys.connect_key_pressed(move |_, key, _, _| {
                typed.set(true);
                if key == gdk::Key::Escape {
                    window.set_visible(false);
                    glib::Propagation::Stop
                } else {
                    glib::Propagation::Proceed
                }
            });
        }
        window.add_controller(keys);
        {
            let typed = typed.clone();
            window.connect_focus_visible_notify(move |w| {
                if w.gets_focus_visible() && !typed.get() {
                    w.set_focus_visible(false);
                }
            });
        }

        Rc::new(Self {
            window,
            layer_shell,
            icon,
            title,
            detail,
            pill,
            pill_class: RefCell::new("pill-down"),
            notice,
            mode_row,
            enforce,
            learn,
            syncing,
            body,
            ring,
            ring_fraction,
            ring_total: Cell::new(0),
            ring_label,
            pending_title,
            pending_reason,
            down_message,
            watching,
            grid,
            tiles,
            footer,
            close,
            typed,
        })
    }

    pub fn update(&self, update: &Update) {
        follow_theme(&self.window);
        let m = model::build(&update.state, update.status.as_ref());

        self.icon.set_icon_name(Some(m.icon));
        self.title.set_label(&m.title);
        self.detail.set_label(&m.detail);
        self.pill.set_label(m.pill.0);
        let old = self.pill_class.replace(m.pill.1);
        self.pill.remove_css_class(old);
        self.pill.add_css_class(m.pill.1);

        match m.mode_learn {
            Some(learn) => {
                self.mode_row.set_visible(true);
                self.syncing.set(true);
                if learn {
                    self.learn.set_active(true);
                } else {
                    self.enforce.set_active(true);
                }
                self.syncing.set(false);
            }
            None => self.mode_row.set_visible(false),
        }

        if !matches!(m.body, Body::Countdown { .. }) {
            self.ring_total.set(0);
        }
        match &m.body {
            Body::Presets => self.body.set_visible_child_name("presets"),
            Body::Countdown {
                secs_left,
                total_secs,
            } => {
                // Only a new or extended disarm raises what is left, so the
                // total is captured once and the ring drains from there.
                if *secs_left > self.ring_total.get() {
                    self.ring_total.set(*total_secs);
                }
                self.ring_fraction
                    .set(*secs_left as f64 / self.ring_total.get().max(1) as f64);
                self.ring_label.set_label(&model::clock(*secs_left));
                self.ring.queue_draw();
                self.body.set_visible_child_name("countdown");
            }
            Body::KillPending {
                secs_left,
                reason,
                hint,
            } => {
                self.pending_title
                    .set_label(&format!("Kill in {secs_left} s"));
                self.pending_reason.set_label(&format!("{reason}. {hint}"));
                self.body.set_visible_child_name("pending");
            }
            Body::Down { message } => {
                self.down_message.set_label(message);
                self.body.set_visible_child_name("down");
            }
        }

        self.watching.set_label(&m.watching.to_uppercase());
        self.watching.set_visible(!m.tiles.is_empty());
        self.grid.set_visible(!m.tiles.is_empty());
        for (i, (tile, lamp, icon, name, note, value)) in self.tiles.iter().enumerate() {
            match m.tiles.get(i) {
                Some(t) => {
                    tile.set_visible(true);
                    icon.set_icon_name(Some(t.icon));
                    name.set_label(t.name);
                    // A label that neither wraps nor ellipsizes has its whole
                    // text in its layout, shown or hidden.
                    value.set_label(&t.value);
                    let width = |l: &gtk::Label| l.layout().pixel_size().0;
                    let (shown, hidden) = if beside(t.lamp, width(name), width(value)) {
                        (value, note)
                    } else {
                        (note, value)
                    };
                    shown.set_label(&t.value);
                    shown.set_visible(true);
                    hidden.set_visible(false);
                    let (off, lit) = match t.lamp {
                        Lamp::On => (false, Some("on")),
                        Lamp::Warn => (false, Some("warn")),
                        Lamp::Off => (true, None),
                    };
                    if off {
                        tile.add_css_class("off");
                    } else {
                        tile.remove_css_class("off");
                    }
                    for class in ["on", "warn"] {
                        if lit == Some(class) {
                            lamp.add_css_class(class);
                        } else {
                            lamp.remove_css_class(class);
                        }
                    }
                }
                None => tile.set_visible(false),
            }
        }
        // None on the ticks that skip the walk: the last list stays on the tiles.
        if let Some(devices) = &update.devices {
            for ((tile, ..), (key, name)) in self.tiles.iter().zip(plugkill_core::ipc::BUSES) {
                // Only on a change: setting the text re-queries the tooltip,
                // and the hover is the one case where the pointer is on the
                // widget being re-queried.
                let text = model::bus_tooltip(key, name, devices);
                if tile.tooltip_text().as_deref() != Some(text.as_str()) {
                    tile.set_tooltip_text(Some(&text));
                }
            }
        }
        self.footer.set_label(&m.footer);
    }

    /// Why the last command did not run, or None once one did. The header,
    /// the body and the tiles are the daemon's word and are not touched here:
    /// a refused disarm leaves the dashboard showing armed, because it is.
    pub fn set_notice(&self, text: Option<&str>) {
        self.notice.set_label(text.unwrap_or_default());
        self.notice.set_visible(text.is_some());
    }

    /// Left click on the tray icon: close if open, otherwise open by the click.
    pub fn toggle(&self, x: i32, y: i32) {
        if self.window.is_visible() {
            self.window.set_visible(false);
        } else {
            self.show_at(x, y);
        }
    }

    /// "Open dashboard" from the menu. The tray's left click uses `toggle`.
    pub fn open(&self) {
        if !self.window.is_visible() {
            self.show_at(0, 0);
        }
        self.window.present();
    }

    fn show_at(&self, x: i32, y: i32) {
        if self.layer_shell {
            self.place(x, y);
        }
        follow_theme(&self.window);
        // Set before showing: GTK only picks the first focusable widget (the
        // Enforce toggle) when the window has no focus widget, and a click on
        // another button while open moves the focus there.
        GtkWindowExt::set_focus(&self.window, Some(&self.close));
        // Focus set by us is not the user asking to see a focus ring: GTK would
        // draw one on Close as soon as the pointer enters the window. A key press
        // turns it back on.
        self.typed.set(false);
        self.window.set_focus_visible(false);
        self.window.present();
    }

    fn place(&self, x: i32, y: i32) {
        let Some(display) = gdk::Display::default() else {
            return;
        };
        let list = display.monitors();
        let monitors: Vec<gdk::Monitor> = (0..list.n_items())
            .filter_map(|i| list.item(i).and_downcast::<gdk::Monitor>())
            .collect();
        let rects: Vec<Rect> = monitors
            .iter()
            .map(|m| {
                let g = m.geometry();
                Rect {
                    x: g.x(),
                    y: g.y(),
                    width: g.width(),
                    height: g.height(),
                }
            })
            .collect();
        let Some(p) = placement::place(x, y, &rects, WIDTH) else {
            return;
        };
        self.window.set_monitor(monitors.get(p.monitor));
        self.window.set_anchor(Edge::Top, p.top);
        self.window.set_anchor(Edge::Bottom, !p.top);
        self.window.set_anchor(Edge::Right, true);
        self.window.set_anchor(Edge::Left, false);
        let edge = if p.top { Edge::Top } else { Edge::Bottom };
        self.window.set_margin(edge, placement::INSET);
        self.window.set_margin(Edge::Right, p.right_margin);
    }
}

/// Sets the class `light` on the window under a light theme and takes it off
/// under a dark one. The class picks no colour: the stylesheet reads it for
/// how strong the shadows are and which way the accent keys' face moves. The
/// window keeps the theme's text colour, and dark text means a light theme.
/// GTK's `prefers-color-scheme` was light here on a dark desktop, so it is not
/// used. Both windows call this when they open and on every update, so a
/// theme change reaches a window that is open, and the class only changes
/// when the theme does.
pub fn follow_theme(window: &gtk::Window) {
    let light = light_theme(WidgetExt::color(window));
    if light != window.has_css_class("light") {
        if light {
            window.add_css_class("light");
        } else {
            window.remove_css_class("light");
        }
    }
}

/// Whether a theme with this text colour is a light one. Alpha is left out,
/// so libadwaita's black at 80% counts as dark text.
fn light_theme(text: gdk::RGBA) -> bool {
    0.2126 * text.red() + 0.7152 * text.green() + 0.0722 * text.blue() <= 0.5
}

/// Whether a tile's reading goes beside its name, from the widths the two
/// texts are drawn at. An amber tile's state always goes under the name.
fn beside(lamp: Lamp, name_px: i32, value_px: i32) -> bool {
    lamp != Lamp::Warn && name_px + value_px <= TILE_TEXT
}

/// The disarm countdown: a faint full track, and the remaining time over it,
/// both in the area's CSS colour, which is the theme's warning colour.
fn draw_ring(cr: &gtk::cairo::Context, colour: gdk::RGBA, width: i32, height: i32, fraction: f64) {
    let (cx, cy) = (f64::from(width) / 2.0, f64::from(height) / 2.0);
    let radius = cx.min(cy) - 4.0;
    cr.set_line_width(6.0);
    cr.set_line_cap(gtk::cairo::LineCap::Round);
    cr.set_source_color(&colour.with_alpha(colour.alpha() / 4.0));
    cr.arc(cx, cy, radius, 0.0, 2.0 * PI);
    let _ = cr.stroke();
    cr.set_source_color(&colour);
    let end = -PI / 2.0 + 2.0 * PI * fraction.clamp(0.0, 1.0);
    cr.arc(cx, cy, radius, -PI / 2.0, end);
    let _ = cr.stroke();
}

#[cfg(test)]
mod tests {
    use super::{
        CARD_BORDER, CARD_PADDING, Lamp, TILE_PADDING, TILE_TEXT, WELL_PADDING, beside, light_theme,
    };
    use gtk::gdk::RGBA;
    use std::collections::BTreeSet;

    const STYLE: &str = include_str!("style.css");
    const FALLBACK: &str = include_str!("theme-fallback.css");

    /// The CSS without its comments, which name colours no rule uses.
    fn code(css: &str) -> String {
        let mut out = String::new();
        let mut rest = css;
        while let Some((before, after)) = rest.split_once("/*") {
            out.push_str(before);
            rest = after.split_once("*/").map_or("", |(_, tail)| tail);
        }
        out.push_str(rest);
        out
    }

    /// Every `@name` the CSS reads. A name `@define-color` gives a value to
    /// is not read, so it is not in the set.
    fn references(css: &str) -> BTreeSet<String> {
        code(css)
            .split('@')
            .skip(1)
            .map(|s| {
                s.chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                    .collect::<String>()
            })
            .filter(|name| name != "define-color")
            .collect()
    }

    fn fallbacks() -> BTreeSet<String> {
        code(FALLBACK)
            .lines()
            .filter_map(|line| line.trim().strip_prefix("@define-color "))
            .filter_map(|rest| rest.split_whitespace().next())
            .map(str::to_string)
            .collect()
    }

    /// Every declaration as (selector, property, value).
    fn declarations(css: &str) -> Vec<(String, String, String)> {
        code(css)
            .split('}')
            .filter_map(|block| block.split_once('{'))
            .flat_map(|(selector, body)| {
                let selector = selector.trim().to_string();
                body.split(';')
                    .filter_map(|declaration| declaration.split_once(':'))
                    .map(move |(property, value)| {
                        let (property, value) = (property.trim(), value.trim());
                        (selector.clone(), property.to_string(), value.to_string())
                    })
            })
            .collect()
    }

    /// Whether `keep` holds for each selector of a comma separated list.
    fn every(selector: &str, keep: impl Fn(&str) -> bool) -> bool {
        selector.split(',').all(|part| keep(part.trim()))
    }

    /// `value` with each call to `function` taken out, arguments and all.
    fn without(value: &str, function: &str) -> String {
        let mut out = String::new();
        let mut rest = value;
        while let Some(at) = rest.find(function) {
            out.push_str(&rest[..at]);
            let call = &rest[at..];
            let mut depth = 0;
            let end = call
                .char_indices()
                .find_map(|(i, c)| {
                    match c {
                        '(' => depth += 1,
                        ')' => {
                            depth -= 1;
                            if depth == 0 {
                                return Some(i + 1);
                            }
                        }
                        _ => {}
                    }
                    None
                })
                .unwrap_or(call.len());
            rest = &call[end..];
        }
        out.push_str(rest);
        out
    }

    /// GTK's own theme and Dracula define none of the libadwaita names, so a
    /// name without a fallback line leaves its rule with no colour there.
    #[test]
    fn test_every_colour_the_stylesheet_reads_has_a_fallback() {
        let defined = fallbacks();
        let read = references(STYLE);
        assert!(read.contains("window_fg_color"), "{read:?}");
        for name in &read {
            assert!(
                defined.contains(name),
                "@{name} has no line in theme-fallback.css"
            );
        }
    }

    #[test]
    fn test_the_fallback_file_defines_only_colours_the_stylesheet_reads() {
        for line in code(FALLBACK).lines().map(str::trim) {
            assert!(
                line.is_empty() || line.starts_with("@define-color "),
                "not a colour definition: {line}"
            );
        }
        let read = references(STYLE);
        for name in fallbacks() {
            assert!(read.contains(&name), "nothing reads @{name}");
        }
    }

    /// Colours come from the theme. Custom properties and color-mix() are out
    /// as well: they need GTK 4.16, and the crate builds against 4.10.
    #[test]
    fn test_the_stylesheet_has_no_colour_of_its_own() {
        let style = code(STYLE).to_lowercase();
        for banned in ["rgb(", "rgba(", "hsl(", "hsla(", "color-mix(", "var(", "--"] {
            assert!(!style.contains(banned), "style.css uses {banned}");
        }
        for (at, _) in style.match_indices('#') {
            let digits = style[at + 1..]
                .chars()
                .take_while(char::is_ascii_hexdigit)
                .count();
            assert!(
                digits < 3,
                "a colour literal: {}",
                &style[at..at + 1 + digits]
            );
        }
    }

    /// Themes do not choose their status colours to carry text: Nordic's
    /// success is 1.6:1 on its own window. Two rules may still set one as
    /// `color`: the ring's, which holds no text and is read by the draw
    /// function, and a syntax colour's, where it sits inside `mix()`.
    /// Under text a status fill is translucent. A lamp holds no text, so it
    /// may be solid.
    #[test]
    fn test_no_text_is_in_a_status_hue() {
        let all = declarations(STYLE);
        assert!(all.iter().any(|(_, property, _)| property == "color"));
        for (selector, property, value) in &all {
            let fill = matches!(property.as_str(), "background-color" | "background");
            let left = match property.as_str() {
                "color" if every(selector, |s| s == ".ring") => String::new(),
                "color" if every(selector, |s| s.starts_with(".syn-")) => without(value, "mix("),
                "color" => value.clone(),
                _ if fill && every(selector, |s| s.starts_with(".lamp")) => String::new(),
                _ if fill => without(value, "alpha("),
                _ => String::new(),
            };
            for hue in ["success_color", "warning_color", "error_color"] {
                assert!(
                    !left.contains(hue),
                    "@{hue} in {selector} {{ {property}: {value} }}"
                );
            }
        }
    }

    /// GTK's own light theme has dark text, and libadwaita's text is black at
    /// 80%: both are light themes. Catppuccin Mocha's light text is a dark one.
    #[test]
    fn test_dark_text_means_a_light_theme() {
        assert!(light_theme(RGBA::new(0.180, 0.204, 0.212, 1.0)));
        assert!(light_theme(RGBA::new(0.0, 0.0, 0.0, 0.8)));
        assert!(!light_theme(RGBA::new(0.937, 0.945, 0.961, 1.0)));
    }

    /// Widths in DejaVu Sans, the font of the README pictures, as a tile
    /// measures them. "Network" with "2 down" takes all of the room.
    #[test]
    fn test_a_reading_goes_beside_its_name_only_when_both_fit() {
        assert_eq!(TILE_TEXT, 98);
        for (name, name_px, value, value_px, lamp, fits) in [
            ("Power", 40, "on battery", 60, Lamp::On, false),
            ("Display", 48, "watching", 53, Lamp::On, false),
            ("Network", 55, "unknown", 53, Lamp::On, false),
            ("Network", 55, "12 down", 50, Lamp::On, false),
            ("Power", 40, "on AC", 34, Lamp::On, true),
            ("Thunderbolt", 80, "off", 15, Lamp::Off, true),
            ("Network", 55, "2 down", 43, Lamp::On, true),
            // Amber: under the name, though it would fit beside it.
            ("PCI", 21, "no baseline", 67, Lamp::Warn, false),
        ] {
            assert_eq!(beside(lamp, name_px, value_px), fits, "{name} with {value}");
        }
    }

    /// The room of a tile counts these sizes as style.css sets them, one
    /// length for all four sides, and no other size in these rules.
    #[test]
    fn test_a_tile_has_the_room_the_stylesheet_leaves_it() {
        let all = declarations(STYLE);
        let widths = |selector: &str| -> Vec<String> {
            all.iter()
                .filter(|(s, ..)| s.split(',').any(|part| part.trim() == selector))
                .filter(|(_, p, _)| {
                    matches!(
                        p.as_str(),
                        "padding"
                            | "padding-left"
                            | "padding-right"
                            | "margin"
                            | "margin-left"
                            | "margin-right"
                            | "border"
                            | "border-width"
                            | "border-left"
                            | "border-right"
                            | "border-left-width"
                            | "border-right-width"
                    )
                })
                // A border's width comes before its style and its colour.
                .map(|(_, p, v)| match p.as_str() {
                    "border" => format!("{p}: {}", v.split_whitespace().next().unwrap_or("")),
                    _ => format!("{p}: {v}"),
                })
                .collect()
        };
        assert_eq!(
            widths(".dashboard"),
            [
                format!("border: {CARD_BORDER}px"),
                format!("padding: {CARD_PADDING}px")
            ]
        );
        assert_eq!(widths(".well"), [format!("padding: {WELL_PADDING}px")]);
        assert_eq!(widths(".tile"), [format!("padding: {TILE_PADDING}px")]);
    }

    /// Catppuccin presses a button with a ripple: its background grows from
    /// a size of 0%, and a transition fades the image. Left on a key, the
    /// first frame of a press shows the card through it.
    #[test]
    fn test_the_keys_take_no_press_effect_or_fade_from_the_theme() {
        let all = declarations(STYLE);
        let (reset, ..) = all
            .iter()
            .find(|(_, p, v)| p == "background-image" && v == "none")
            .expect("the rule that resets the keys");
        for (property, value) in [
            ("background-size", "auto"),
            ("background-position", "0 0"),
            ("background-repeat", "repeat"),
            ("animation", "none"),
            ("transition", "none"),
        ] {
            assert!(
                all.iter()
                    .any(|(s, p, v)| s == reset && p == property && v == value),
                "{property}: {value} is not in {reset}"
            );
        }
    }
}
