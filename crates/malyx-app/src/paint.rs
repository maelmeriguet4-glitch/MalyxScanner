//! Draws the window with the processor.
//!
//! The drivers of the graphics card use up to a hundred megabytes in each
//! program, and are missing in some virtual machines and through remote
//! desktops. For a window that seldom moves, this is not needed.
//!
//! The toolkit gives triangles, whose colours and transparency are already
//! prepared: `premultiplied` means that they are multiplied by their opacity.

use std::collections::HashMap;

use egui::epaint::{ClippedPrimitive, ImageData, Mesh, Primitive, Vertex};
use egui::{Color32, Rect, TextureId, TexturesDelta};

/// Corners are never further: their products must fit in 64 bits.
const FAR: i64 = 1 << 29;

/// Positions are rounded to a fraction of pixel, so that two triangles that
/// share a side never leave a hole and never draw a pixel twice.
const FRACTION: i64 = 256;

struct Texture {
    width: usize,
    height: usize,
    pixels: Vec<Color32>,
}

impl Texture {
    fn at(&self, x: f32, y: f32) -> Color32 {
        // Conversions of negative numbers give zero.
        let x = (x as usize).min(self.width.saturating_sub(1));
        let y = (y as usize).min(self.height.saturating_sub(1));
        let pixel = self.pixels.get(y * self.width + x);
        pixel.copied().unwrap_or_default()
    }
}

/// The pixels of the window, row by row. Each one is `0x00RRGGBB`.
pub(crate) struct Canvas<'a> {
    pub(crate) pixels: &'a mut [u32],
    pub(crate) width: usize,
    pub(crate) height: usize,
}

/// Keeps the images of the toolkit, among which the letters.
#[derive(Default)]
pub(crate) struct Painter {
    textures: HashMap<TextureId, Texture>,
    /// Images that are drawn for the last time.
    old: Vec<TextureId>,
}

impl Painter {
    /// Must be called before [`Self::paint`], with what the toolkit gives.
    pub(crate) fn update(&mut self, mut changes: TexturesDelta) {
        for (id, images) in &changes.set {
            for change in images {
                let ImageData::Color(image) = &change.image;
                self.set(*id, change.pos, image);
            }
        }
        self.old.extend(&changes.free);
        // The toolkit checks that nothing was forgotten.
        changes.clear();
    }

    /// `place` is where the image goes inside the one that is already there.
    fn set(&mut self, id: TextureId, place: Option<[usize; 2]>, image: &egui::ColorImage) {
        let [width, height] = image.resolution();
        let Some([x, y]) = place else {
            let pixels = image.pixels().to_vec();
            let texture = Texture {
                width,
                height,
                pixels,
            };
            self.textures.insert(id, texture);
            return;
        };
        let Some(texture) = self.textures.get_mut(&id) else {
            return;
        };
        if width == 0 || x + width > texture.width {
            return;
        }
        let rows = texture.pixels.chunks_exact_mut(texture.width).skip(y);
        for (row, new) in rows.zip(image.pixels().chunks_exact(width)) {
            row[x..x + width].copy_from_slice(new);
        }
    }

    /// `scale` is the number of pixels per point of the toolkit.
    pub(crate) fn paint(
        &mut self,
        canvas: &mut Canvas<'_>,
        scale: f32,
        shapes: &[ClippedPrimitive],
    ) {
        for shape in shapes {
            let Primitive::Mesh(mesh) = &shape.primitive else {
                continue;
            };
            let Some(texture) = self.textures.get(&mesh.texture_id) else {
                continue;
            };
            let limits = Limits::new(shape.clip_rect, scale, canvas);
            if limits.left < limits.right && limits.top < limits.bottom {
                paint(canvas, &limits, scale, mesh, texture);
            }
        }
        for id in self.old.drain(..) {
            self.textures.remove(&id);
        }
    }
}

/// Pixels that can be drawn.
struct Limits {
    left: i64,
    top: i64,
    right: i64,
    bottom: i64,
}

impl Limits {
    fn new(area: Rect, scale: f32, canvas: &Canvas<'_>) -> Self {
        let limit = |value: f32, max: usize| ((value * scale).round() as i64).clamp(0, max as i64);
        Self {
            left: limit(area.min.x, canvas.width),
            top: limit(area.min.y, canvas.height),
            right: limit(area.max.x, canvas.width),
            bottom: limit(area.max.y, canvas.height),
        }
    }
}

fn paint(canvas: &mut Canvas<'_>, limits: &Limits, scale: f32, mesh: &Mesh, texture: &Texture) {
    let vertex = |index: u32| mesh.vertices.get(index as usize);
    for [a, b, c] in mesh.indices.as_chunks().0 {
        if let (Some(a), Some(b), Some(c)) = (vertex(*a), vertex(*b), vertex(*c)) {
            triangle(canvas, limits, scale, [a, b, c], texture);
        }
    }
}

/// One side of a triangle. A point is on the good side if
/// `x_step * (y - from.y) - y_step * (x - from.x)` is at least `threshold`.
#[derive(Clone, Copy)]
struct Side {
    from: (i64, i64),
    x_step: i64,
    y_step: i64,
    threshold: i64,
}

impl Side {
    fn new(from: (i64, i64), to: (i64, i64)) -> Self {
        let (x_step, y_step) = (to.0 - from.0, to.1 - from.1);
        // A point exactly on a side only belongs to one of the two triangles.
        let is_included = y_step < 0 || (y_step == 0 && x_step > 0);
        Self {
            from,
            x_step,
            y_step,
            threshold: i64::from(!is_included),
        }
    }

    fn distance(&self, x: i64, y: i64) -> i64 {
        self.x_step * (y - self.from.1) - self.y_step * (x - self.from.0)
    }
}

/// A value that changes regularly along a row of pixels.
#[derive(Clone, Copy)]
struct Slope {
    value: f32,
    step: f32,
}

impl Slope {
    fn next(&mut self) -> f32 {
        let value = self.value;
        self.value += self.step;
        value
    }
}

fn triangle(
    canvas: &mut Canvas<'_>,
    limits: &Limits,
    scale: f32,
    mut corners: [&Vertex; 3],
    texture: &Texture,
) {
    if corners.iter().all(|c| c.color == Color32::TRANSPARENT) {
        return;
    }
    let position = |vertex: &Vertex| {
        let round = |value: f32| {
            let value = (value * scale * FRACTION as f32).round() as i64;
            value.clamp(-FAR, FAR)
        };
        (round(vertex.pos.x), round(vertex.pos.y))
    };
    let (mut a, mut b, c) = (
        position(corners[0]),
        position(corners[1]),
        position(corners[2]),
    );
    let mut area = Side::new(a, b).distance(c.0, c.1);
    if area == 0 {
        return;
    }
    if area < 0 {
        std::mem::swap(&mut a, &mut b);
        corners.swap(0, 1);
        area = -area;
    }
    let sides = [Side::new(b, c), Side::new(c, a), Side::new(a, b)];
    let middle = FRACTION / 2;
    let first = (a.1.min(b.1).min(c.1) - middle).div_euclid(FRACTION);
    let last = (a.1.max(b.1).max(c.1) + middle).div_euclid(FRACTION);

    let [u, v, w] = corners;
    let one_color = u.color == v.color && v.color == w.color;
    let one_point = u.uv == v.uv && v.uv == w.uv;
    let (width, height) = (texture.width as f32, texture.height as f32);
    let plain = (one_color && one_point).then(|| {
        let image = texture.at(u.uv.x * width, u.uv.y * height);
        multiply(u.color, image)
    });
    for y in first.max(limits.top)..(last + 1).min(limits.bottom) {
        let y_middle = y * FRACTION + middle;
        let (mut from, mut to) = (limits.left, limits.right);
        for side in &sides {
            // Where the distance, which changes by `step` at each pixel, goes
            // through the threshold.
            let start = side.distance(middle, y_middle) - side.threshold;
            let step = side.y_step * FRACTION;
            if step > 0 {
                to = to.min(start.div_euclid(step) + 1);
            } else if step < 0 {
                from = from.max(-start.div_euclid(-step));
            } else if start < 0 {
                to = from;
            }
        }
        if from >= to {
            continue;
        }
        let row = y as usize * canvas.width;
        let pixels = &mut canvas.pixels[row + from as usize..row + to as usize];
        if let Some(color) = plain {
            if color.a() == 255 {
                pixels.fill(pack(color));
            } else {
                for pixel in pixels {
                    *pixel = over(color, *pixel);
                }
            }
            continue;
        }

        // How much the first pixel depends on each corner, and what the next
        // ones add.
        let weight = |side: &Side| Slope {
            value: side.distance(from * FRACTION + middle, y_middle) as f32 / area as f32,
            step: -(side.y_step * FRACTION) as f32 / area as f32,
        };
        let (first, second) = (weight(&sides[0]), weight(&sides[1]));
        let slope = |a: f32, b: f32, c: f32| Slope {
            value: c + (a - c) * first.value + (b - c) * second.value,
            step: (a - c) * first.step + (b - c) * second.step,
        };
        let mut x = slope(u.uv.x * width, v.uv.x * width, w.uv.x * width);
        let mut y = slope(u.uv.y * height, v.uv.y * height, w.uv.y * height);
        if one_color {
            for pixel in pixels {
                let image = texture.at(x.next(), y.next());
                if image != Color32::TRANSPARENT {
                    *pixel = over(multiply(u.color, image), *pixel);
                }
            }
        } else {
            let mut color = [0, 1, 2, 3].map(|i| {
                let part = |vertex: &Vertex| f32::from(vertex.color[i]) + 0.5;
                slope(part(u), part(v), part(w))
            });
            for pixel in pixels {
                let [r, g, b, a] = [0, 1, 2, 3].map(|i: usize| color[i].next() as u8);
                let color = Color32::from_rgba_premultiplied(r, g, b, a);
                let image = texture.at(x.next(), y.next());
                *pixel = over(multiply(color, image), *pixel);
            }
        }
    }
}

fn multiply(a: Color32, b: Color32) -> Color32 {
    if b == Color32::WHITE {
        return a;
    }
    let part = |i: usize| {
        let product = u32::from(a[i]) * u32::from(b[i]) + 128;
        // Exactly the rounded division by 255.
        ((product + (product >> 8)) >> 8) as u8
    };
    Color32::from_rgba_premultiplied(part(0), part(1), part(2), part(3))
}

fn pack(color: Color32) -> u32 {
    u32::from_be_bytes([0, color.r(), color.g(), color.b()])
}

/// The colour seen through `color`.
fn over(color: Color32, behind: u32) -> u32 {
    let hidden = 255 - u32::from(color.a());
    let part = |front: u8, shift: u32| {
        let product = ((behind >> shift) & 0xFF) * hidden + 128;
        (((product + (product >> 8)) >> 8) + u32::from(front)).min(255) << shift
    };
    part(color.r(), 16) | part(color.g(), 8) | part(color.b(), 0)
}

#[cfg(test)]
mod tests {
    use egui::{Shape, Stroke, pos2};

    use super::*;

    /// Draws on a black image of 40 by 30 pixels, twice as many as points.
    fn draw(shapes: Vec<Shape>) -> Vec<u32> {
        let context = egui::Context::default();
        let mut shapes = Some(shapes);
        let mut input = egui::RawInput {
            screen_rect: Some(Rect::from_min_max(pos2(0.0, 0.0), pos2(20.0, 15.0))),
            ..Default::default()
        };
        if let Some(window) = input.viewports.get_mut(&egui::ViewportId::ROOT) {
            window.native_pixels_per_point = Some(2.0);
        }
        let output = context.run_ui(input, |ui| {
            ui.painter().extend(shapes.take().unwrap_or_default());
        });
        assert_eq!(output.pixels_per_point, 2.0);
        let mut painter = Painter::default();
        painter.update(output.textures_delta);
        let shapes = context.tessellate(output.shapes, output.pixels_per_point);
        let mut pixels = vec![0; 40 * 30];
        let mut canvas = Canvas {
            pixels: &mut pixels,
            width: 40,
            height: 30,
        };
        painter.paint(&mut canvas, 2.0, &shapes);
        pixels
    }

    fn mesh(corners: &[(f32, f32)], indices: &[u32], color: Color32) -> Shape {
        let mut mesh = Mesh::default();
        for (x, y) in corners {
            mesh.colored_vertex(pos2(*x, *y), color);
        }
        mesh.indices = indices.to_vec();
        Shape::mesh(mesh)
    }

    /// The toolkit refuses it before, but only in the tests.
    #[test]
    fn missing_corners_are_not_drawn() {
        let mut mesh = Mesh::default();
        mesh.colored_vertex(pos2(0.0, 0.0), Color32::WHITE);
        mesh.indices = vec![0, 1, 9];
        let mut pixels = vec![0; 4];
        let mut canvas = Canvas {
            pixels: &mut pixels,
            width: 2,
            height: 2,
        };
        let area = Rect::from_min_max(pos2(0.0, 0.0), pos2(2.0, 2.0));
        let limits = Limits::new(area, 1.0, &canvas);
        let texture = Texture {
            width: 1,
            height: 1,
            pixels: vec![Color32::WHITE],
        };
        paint(&mut canvas, &limits, 1.0, &mesh, &texture);
        assert_eq!(pixels, [0; 4]);
    }

    #[test]
    fn a_rectangle_fills_its_pixels_only() {
        let area = Rect::from_min_max(pos2(5.0, 5.0), pos2(15.0, 10.0));
        let mut mesh = Mesh::default();
        mesh.add_colored_rect(area, Color32::from_rgb(1, 2, 3));
        let pixels = draw(vec![Shape::mesh(mesh)]);
        for (at, pixel) in pixels.iter().enumerate() {
            let (x, y) = (at % 40, at / 40);
            let is_inside = (10..30).contains(&x) && (10..20).contains(&y);
            assert_eq!(*pixel, if is_inside { 0x01_02_03 } else { 0 }, "{x} {y}");
        }
    }

    #[test]
    fn neighbours_leave_no_hole_and_never_overlap() {
        // Four triangles around a point that is not on a pixel, in both
        // directions of rotation.
        let corners = [
            (0.0, 0.0),
            (20.0, 0.0),
            (20.0, 15.0),
            (0.0, 15.0),
            (7.3, 6.1),
        ];
        let indices = [0, 1, 4, 4, 1, 2, 2, 3, 4, 0, 4, 3];
        let half = Color32::from_rgba_premultiplied(100, 0, 0, 128);
        let pixels = draw(vec![mesh(&corners, &indices, half)]);
        assert!(pixels.iter().all(|pixel| *pixel == 100 << 16));
    }

    #[test]
    fn colours_change_little_by_little() {
        let mut mesh = Mesh::default();
        mesh.colored_vertex(pos2(0.0, 0.0), Color32::BLACK);
        mesh.colored_vertex(pos2(20.0, 0.0), Color32::from_rgb(200, 0, 0));
        mesh.colored_vertex(pos2(20.0, 15.0), Color32::from_rgb(200, 0, 0));
        mesh.colored_vertex(pos2(0.0, 15.0), Color32::BLACK);
        mesh.indices = vec![0, 1, 2, 0, 2, 3];
        let pixels = draw(vec![Shape::mesh(mesh)]);
        for (at, pixel) in pixels.iter().enumerate() {
            let expected = (at % 40) as f32 * 5.0 + 2.5;
            let red = (pixel >> 16) as f32;
            assert!((red - expected).abs() <= 1.0, "{at}: {red} {expected}");
        }
    }

    #[test]
    fn nothing_is_drawn_outside() {
        let far = 1.0e9;
        let corners = [(-far, -far), (far, -far), (far, far), (-far, far)];
        let indices = [0, 1, 2, 0, 2, 3];
        let pixels = draw(vec![mesh(&corners, &indices, Color32::WHITE)]);
        assert!(pixels.iter().all(|pixel| *pixel == 0xFF_FF_FF));
        let lost = [(f32::NAN, 0.0), (f32::INFINITY, 1.0), (3.0, 3.0)];
        draw(vec![mesh(&lost, &[0, 1, 2], Color32::WHITE)]);
        let line = Stroke::new(2.0, Color32::WHITE);
        draw(vec![Shape::line_segment(
            [pos2(-50.0, 3.0), pos2(90.0, 3.0)],
            line,
        )]);
    }
}
