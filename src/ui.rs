use crate::analysis::{Finding, Sev, is_denied, is_read, path_of, ts};
use crate::api::AuditEvent;
use crate::app::{App, View};
use crate::data::Data;
use crate::theme::{self, Role, Scheme, chip, field_label, search_bar};
use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke};
use std::collections::{HashMap, HashSet};
use std::f32::consts::TAU;

fn pane(sc: &Scheme) -> egui::Frame {
    egui::Frame::new().fill(sc.surface_container_low).inner_margin(Margin { left: 0, right: 12, top: 0, bottom: 12 })
}

fn sheet(ui: &mut egui::Ui, sc: &Scheme, add: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new().fill(sc.surface).corner_radius(CornerRadius::same(24)).inner_margin(Margin::same(22)).show(ui, |ui| {
        ui.set_min_size(ui.available_size());
        add(ui)
    });
}

fn sev_style(sc: &Scheme, s: Sev) -> (Color32, Role) {
    match s {
        Sev::High => (sc.error, Role::Error),
        Sev::Medium => (sc.tertiary, Role::Tertiary),
        Sev::Low => (sc.outline, Role::Neutral),
    }
}

fn event_color(sc: &Scheme, e: &AuditEvent) -> Color32 {
    if is_denied(e) {
        sc.error
    } else if is_read(e) {
        sc.primary
    } else if e.action.contains("write") || e.action.contains("create") || e.action.contains("update") {
        sc.tertiary
    } else {
        sc.outline
    }
}

fn local(ts: &str, fmt: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(ts).map(|t| t.with_timezone(&chrono::Local).format(fmt).to_string()).unwrap_or_else(|_| ts.to_string())
}

pub fn show(app: &mut App, ctx: &egui::Context) {
    let sc = theme::scheme(ctx);
    drawer(app, ctx, &sc);
    egui::CentralPanel::default().frame(pane(&sc)).show(ctx, |ui| {
        sheet(ui, &sc, |ui| {
            if app.data.is_none() {
                ui.vertical_centered(|ui| {
                    ui.add_space(ui.available_height() * 0.3);
                    if app.loading {
                        ui.add(egui::Spinner::new().size(36.0).color(sc.primary));
                        ui.label(RichText::new("Reading the audit log...").color(sc.on_surface_variant));
                    } else {
                        ui.label(RichText::new("⛓").size(44.0).color(sc.outline));
                        ui.label(RichText::new("Connect a 1Claw key to read your audit log").size(16.0).color(sc.on_surface));
                    }
                });
                return;
            }
            match app.view {
                View::Overview => overview(app, ui, &sc),
                View::Timeline => timeline(app, ui, &sc),
                View::Events => events(app, ui, &sc),
                View::Report => report(app, ui, &sc),
            }
        });
    });
}

fn drawer(app: &mut App, ctx: &egui::Context, sc: &Scheme) {
    egui::SidePanel::left("nav")
        .resizable(false)
        .show_separator_line(false)
        .exact_width(240.0)
        .frame(sc.panel(sc.surface_container_low).inner_margin(Margin::symmetric(12, 12)))
        .show(ctx, |ui| {
            let high = app.findings.iter().filter(|f| f.sev == Sev::High).count();
            for (v, label) in [
                (View::Overview, "🛡   Overview".to_string()),
                (View::Timeline, "☰   Timeline".to_string()),
                (View::Events, format!("🔍   Events{}", app.data.as_ref().map(|d| format!("  ·  {}", d.events.len())).unwrap_or_default())),
                (View::Report, "💾   Report".to_string()),
            ] {
                if theme::nav_item(ui, sc, &label, app.view == v, 48.0).clicked() {
                    app.view = v;
                }
            }
            ui.add_space(14.0);
            ui.separator();
            ui.add_space(8.0);
            field_label(ui, sc, "FINDINGS");
            ui.horizontal_wrapped(|ui| {
                for s in [Sev::High, Sev::Medium, Sev::Low] {
                    let n = app.findings.iter().filter(|f| f.sev == s).count();
                    chip(ui, sc, &format!("{n} {}", s.label()), if n > 0 { sev_style(sc, s).1 } else { Role::Neutral });
                }
            });
            if high > 0 {
                ui.label(RichText::new("needs a look").small().color(sc.error));
            }
            ui.add_space(14.0);
            egui::CollapsingHeader::new(RichText::new("Detection rules").color(sc.on_surface_variant)).show(ui, |ui| {
                let mut changed = false;
                ui.horizontal(|ui| {
                    ui.label(RichText::new("odd hours").small());
                    changed |= ui.add(egui::DragValue::new(&mut app.settings.quiet_from).range(0..=23).suffix(":00")).changed();
                    ui.label("-");
                    changed |= ui.add(egui::DragValue::new(&mut app.settings.quiet_to).range(0..=23).suffix(":00")).changed();
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("burst =").small());
                    changed |= ui.add(egui::DragValue::new(&mut app.settings.burst_count).range(3..=500).suffix(" reads / 10 s")).changed();
                });
                if changed {
                    app.settings.save();
                    app.reanalyse();
                }
            });
            ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                if let Some(t) = app.loaded_at {
                    ui.label(RichText::new(format!("updated {} s ago", t.elapsed().as_secs())).small().color(sc.on_surface_variant));
                }
                ui.checkbox(&mut app.auto, "Auto refresh (30 s)");
            });
        });
}

// --- overview ---

fn verify_card(app: &App, ui: &mut egui::Ui, sc: &Scheme, d: &Data) {
    let t = app.verified_at.map(|t| t.elapsed().as_secs_f32()).unwrap_or(9.0);
    let (ok, title, sub) = match &d.verify {
        Ok(v) if v.chain_valid => (
            Some(true),
            "Audit chain verified".to_string(),
            format!("{} of {} events verified  ·  {}", v.events_verified, v.events_checked, if v.scheme.algorithm.is_empty() { "hash chain" } else { &v.scheme.algorithm }),
        ),
        Ok(v) => (
            Some(false),
            "Audit chain BROKEN".to_string(),
            format!("first bad event {}  ·  {} of {} verified", v.broken_at_event_id.as_deref().unwrap_or("?"), v.events_verified, v.events_checked),
        ),
        Err(e) => (None, "Couldn't verify".to_string(), e.clone()),
    };
    let (bg, fg, ring) = match ok {
        Some(true) => (sc.success_container, sc.on_success_container, sc.success),
        Some(false) => (sc.error_container, sc.on_error_container, sc.error),
        None => (sc.surface_container_high, sc.on_surface_variant, sc.outline),
    };
    egui::Frame::new().fill(bg).corner_radius(CornerRadius::same(24)).inner_margin(Margin::same(20)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            // ring sweeps round, then the mark pops in
            let (rect, _) = ui.allocate_exact_size(egui::vec2(86.0, 86.0), egui::Sense::hover());
            let p = ui.painter();
            let c = rect.center();
            let prog = (t / 1.1).clamp(0.0, 1.0);
            let ease = 1.0 - (1.0 - prog).powi(3);
            p.circle_stroke(c, 36.0, Stroke::new(6.0f32, ring.gamma_multiply(0.2)));
            let n = 64;
            let pts: Vec<egui::Pos2> = (0..=((n as f32 * ease) as usize)).map(|i| {
                let a = -TAU / 4.0 + TAU * i as f32 / n as f32;
                c + egui::vec2(a.cos(), a.sin()) * 36.0
            }).collect();
            if pts.len() > 1 {
                p.add(egui::Shape::line(pts, Stroke::new(6.0f32, ring)));
            }
            if prog >= 1.0 {
                let pop = ((t - 1.1) / 0.25).clamp(0.0, 1.0);
                let s = 0.6 + 0.4 * pop + 0.12 * (pop * std::f32::consts::PI).sin();
                p.circle_filled(c, 26.0 * s, ring);
                let mark = match ok { Some(true) => "✔", Some(false) => "✖", None => "?" };
                p.text(c, egui::Align2::CENTER_CENTER, mark, egui::FontId::proportional(30.0 * s), bg);
            } else {
                ui.ctx().request_repaint();
            }
            if prog < 1.0 || t < 1.5 {
                ui.ctx().request_repaint();
            }
            ui.add_space(10.0);
            ui.vertical(|ui| {
                ui.add_space(8.0);
                ui.label(RichText::new(title).size(26.0).strong().color(fg));
                ui.label(RichText::new(sub).color(fg));
                let line = match &app.links {
                    Some(l) if l.broken_at.is_none() => format!("local check: {} hash links line up", l.checked),
                    Some(l) => format!("local check: link mismatch at {}", l.broken_at.as_deref().unwrap_or("?")),
                    None => format!("last {} · HMAC chain checked by 1Claw", if app.settings.days == 1 { "24 h".into() } else { format!("{} days", app.settings.days) }),
                };
                ui.label(RichText::new(line).small().color(fg.gamma_multiply(0.85)));
            });
        });
    });
}

fn stat(ui: &mut egui::Ui, sc: &Scheme, big: String, small: &str, color: Color32, w: f32) {
    sc.card(1).show(ui, |ui| {
        ui.set_width(w);
        ui.label(RichText::new(big).size(26.0).strong().color(color));
        ui.label(RichText::new(small).small().color(sc.on_surface_variant));
    });
}

fn overview(app: &mut App, ui: &mut egui::Ui, sc: &Scheme) {
    let Some(d) = app.data.take() else { return };
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        verify_card(app, ui, sc, &d);
        ui.add_space(14.0);
        let reads = d.events.iter().filter(|e| is_read(e)).count();
        let denied = d.events.iter().filter(|e| is_denied(e)).count();
        let actors: HashSet<&str> = d.events.iter().map(|e| e.actor_id.as_str()).collect();
        let w = ((ui.available_width() - 4.0 * 12.0) / 5.0 - 32.0).max(60.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 12.0;
            stat(ui, sc, d.events.len().to_string(), "events", sc.on_surface, w);
            stat(ui, sc, reads.to_string(), "secret reads", sc.primary, w);
            stat(ui, sc, denied.to_string(), "denied", if denied > 0 { sc.error } else { sc.on_surface }, w);
            stat(ui, sc, actors.len().to_string(), "actors", sc.on_surface, w);
            stat(ui, sc, app.findings.len().to_string(), "findings", if app.findings.iter().any(|f| f.sev == Sev::High) { sc.error } else { sc.on_surface }, w);
        });
        ui.add_space(14.0);
        ui.columns(2, |cols| {
            sc.card(0).show(&mut cols[0], |ui| {
                ui.set_width(ui.available_width());
                field_label(ui, sc, "WHEN THINGS HAPPEN  (local time)");
                ui.add_space(6.0);
                heatmap(ui, sc, &app.heat);
            });
            sc.card(0).show(&mut cols[1], |ui| {
                ui.set_width(ui.available_width());
                field_label(ui, sc, "WORTH A LOOK");
                ui.add_space(6.0);
                if app.findings.is_empty() {
                    ui.label(RichText::new("✔  Nothing unusual in this window.").color(sc.success));
                }
                let mut go = None;
                for f in app.findings.iter().take(7) {
                    if finding_row(ui, sc, f).clicked() {
                        go = Some(f.clone());
                    }
                }
                if app.findings.len() > 7 {
                    ui.label(RichText::new(format!("+ {} more in the report", app.findings.len() - 7)).small().color(sc.on_surface_variant));
                }
                if let Some(f) = go {
                    app.focus = Some(f);
                    app.only_flagged = true;
                    app.view = View::Events;
                }
            });
        });
    });
    app.data = Some(d);
}

fn finding_row(ui: &mut egui::Ui, sc: &Scheme, f: &Finding) -> egui::Response {
    let (col, _) = sev_style(sc, f.sev);
    let r = egui::Frame::new().fill(sc.surface_container).corner_radius(CornerRadius::same(14)).inner_margin(Margin { left: 14, right: 12, top: 8, bottom: 8 }).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new(&f.title).strong().color(sc.on_surface));
            ui.label(RichText::new(&f.actor).color(sc.on_surface_variant));
            ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 18.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(local(&f.at, "%a %H:%M")).small().color(sc.on_surface_variant));
            });
        });
        ui.label(RichText::new(&f.detail).small().color(sc.on_surface_variant));
    });
    let rect = r.response.rect;
    ui.painter().rect_filled(egui::Rect::from_min_size(rect.min + egui::vec2(0.0, 8.0), egui::vec2(4.0, rect.height() - 16.0)), CornerRadius::same(2), col);
    ui.add_space(4.0);
    r.response.interact(egui::Sense::click()).on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn heatmap(ui: &mut egui::Ui, sc: &Scheme, m: &[[u32; 24]; 7]) {
    let max = m.iter().flatten().copied().max().unwrap_or(0).max(1) as f32;
    let w = ui.available_width();
    let left = 34.0;
    let cell = ((w - left) / 24.0).min(26.0);
    let h = cell * 7.0 + 22.0;
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, h), egui::Sense::hover());
    let p = ui.painter();
    let days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let mut hover = None;
    for (d, row) in m.iter().enumerate() {
        p.text(egui::pos2(rect.left(), rect.top() + d as f32 * cell + cell / 2.0), egui::Align2::LEFT_CENTER, days[d], egui::FontId::proportional(11.0), sc.on_surface_variant);
        for (hr, &n) in row.iter().enumerate() {
            let r = egui::Rect::from_min_size(egui::pos2(rect.left() + left + hr as f32 * cell, rect.top() + d as f32 * cell), egui::vec2(cell - 3.0, cell - 3.0));
            let v = (n as f32 / max).sqrt();
            let c = if n == 0 { sc.surface_container_high } else { theme::mix(sc.primary_container, sc.primary, v) };
            p.rect_filled(r, CornerRadius::same(4), c);
            if resp.hovered() && resp.hover_pos().is_some_and(|q| r.contains(q)) {
                hover = Some((days[d], hr, n));
                p.rect_stroke(r, CornerRadius::same(4), Stroke::new(1.5f32, sc.on_surface), egui::StrokeKind::Outside);
            }
        }
    }
    for hr in [0, 6, 12, 18] {
        p.text(egui::pos2(rect.left() + left + hr as f32 * cell, rect.bottom() - 6.0), egui::Align2::LEFT_CENTER, format!("{hr:02}"), egui::FontId::proportional(11.0), sc.on_surface_variant);
    }
    if let Some((d, hr, n)) = hover {
        resp.on_hover_text(format!("{d} {hr:02}:00 - {n} events"));
    }
}

// --- timeline ---

fn timeline(app: &mut App, ui: &mut egui::Ui, sc: &Scheme) {
    let Some(d) = app.data.as_ref() else { return };
    ui.horizontal(|ui| {
        ui.label(RichText::new("Who touched what, when").size(20.0).color(sc.on_surface));
        ui.add_space(12.0);
        for (c, l) in [(sc.primary, "read"), (sc.tertiary, "write"), (sc.error, "denied"), (sc.outline, "other")] {
            let (r, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
            ui.painter().circle_filled(r.center(), 4.5, c);
            ui.label(RichText::new(l).small().color(sc.on_surface_variant));
        }
    });
    ui.add_space(10.0);
    let (Ok(t0), Ok(t1)) = (chrono::DateTime::parse_from_rfc3339(&d.from), chrono::DateTime::parse_from_rfc3339(&d.to)) else { return };
    let span = (t1 - t0).num_seconds().max(1) as f32;
    let mut lanes: HashMap<&str, Vec<&AuditEvent>> = HashMap::new();
    for e in &d.events {
        lanes.entry(e.actor_id.as_str()).or_default().push(e);
    }
    let mut lanes: Vec<_> = lanes.into_iter().collect();
    lanes.sort_by(|a, b| b.1.len().cmp(&a.1.len()));
    let flagged: HashSet<&str> = app.findings.iter().filter(|f| f.sev != Sev::Low).flat_map(|f| f.events.iter().map(String::as_str)).collect();
    let label_w = 170.0;
    let lane_h = ((ui.available_height() - 40.0) / lanes.len().max(1) as f32).clamp(40.0, 76.0);
    let mut clicked = None;
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        let w = ui.available_width();
        let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, lanes.len() as f32 * lane_h + 26.0), egui::Sense::click());
        let p = ui.painter();
        let x0 = rect.left() + label_w;
        let xw = w - label_w - 8.0;
        let hp = resp.hover_pos();
        let mut tip: Option<&AuditEvent> = None;
        // grid on local midnights (or every 3 h for the 24 h view)
        let step: i64 = if span <= 90_000.0 { 3 * 3600 } else { 86400 };
        let l0 = t0.with_timezone(&chrono::Local);
        let mut g = l0.date_naive().and_hms_opt(0, 0, 0).and_then(|d| d.and_local_timezone(chrono::Local).single()).unwrap_or(l0.with_timezone(&chrono::Local));
        while g < l0 {
            g += chrono::Duration::seconds(step);
        }
        while g.with_timezone(&chrono::Utc) <= t1.with_timezone(&chrono::Utc) {
            let s = (g.with_timezone(&chrono::Utc) - t0.with_timezone(&chrono::Utc)).num_seconds() as f32;
            let x = x0 + xw * s / span;
            p.line_segment([egui::pos2(x, rect.top()), egui::pos2(x, rect.bottom() - 20.0)], Stroke::new(1.0f32, sc.outline_variant.gamma_multiply(0.5)));
            let lab = if step < 86400 { g.format("%H:%M") } else { g.format("%a %d") };
            p.text(egui::pos2(x + 3.0, rect.bottom() - 8.0), egui::Align2::LEFT_CENTER, lab.to_string(), egui::FontId::proportional(11.0), sc.on_surface_variant);
            g += chrono::Duration::seconds(step);
        }
        for (i, (actor, evs)) in lanes.iter().enumerate() {
            let y = rect.top() + i as f32 * lane_h + lane_h / 2.0;
            let lane = egui::Rect::from_min_size(egui::pos2(rect.left(), y - lane_h / 2.0 + 3.0), egui::vec2(w, lane_h - 6.0));
            p.rect_filled(lane, CornerRadius::same(10), if i % 2 == 0 { sc.surface_container_low } else { Color32::TRANSPARENT });
            let nm = d.name(actor);
            let g = p.layout_no_wrap(nm, egui::FontId::proportional(13.0), sc.on_surface);
            p.with_clip_rect(egui::Rect::from_min_size(lane.min, egui::vec2(label_w - 30.0, lane_h))).galley(egui::pos2(rect.left() + 10.0, y - 14.0), g, sc.on_surface);
            p.text(egui::pos2(rect.left() + 10.0, y + 8.0), egui::Align2::LEFT_CENTER, format!("{} events", evs.len()), egui::FontId::proportional(10.5), sc.on_surface_variant);
            for e in evs.iter().rev() {
                let Some(t) = ts(e) else { continue };
                let x = x0 + xw * ((t - t0.with_timezone(&chrono::Utc)).num_seconds() as f32 / span).clamp(0.0, 1.0);
                let c = event_color(sc, e);
                let pos = egui::pos2(x, y);
                if flagged.contains(e.id.as_str()) {
                    p.circle_filled(pos, 8.0, sc.error.gamma_multiply(0.25));
                }
                p.circle_filled(pos, 3.5, c);
                if hp.is_some_and(|h| h.distance(pos) < 6.0) {
                    tip = Some(e);
                }
            }
        }
        if let Some(e) = tip {
            let text = format!("{}\n{}  ·  {}\n{}", e.action, local(&e.created_at, "%a %H:%M:%S"), e.ip_address.as_deref().unwrap_or("-"), path_of(e).unwrap_or_else(|| d.name(&e.resource_id)));
            if resp.clicked() {
                clicked = Some(e.id.clone());
            }
            resp.on_hover_text(text);
        }
    });
    if let Some(id) = clicked {
        app.selected = Some(id);
        app.focus = None;
        app.only_flagged = false;
        app.view = View::Events;
    }
}

// --- events ---

fn events(app: &mut App, ui: &mut egui::Ui, sc: &Scheme) {
    let Some(d) = app.data.take() else { return };
    ui.horizontal(|ui| {
        ui.set_width(ui.available_width());
        let w = ui.available_width() - 330.0;
        ui.allocate_ui(egui::vec2(w, 44.0), |ui| search_bar(ui, &mut app.filter, "action, actor, path or IP"));
        ui.checkbox(&mut app.only_flagged, "only flagged");
        if let Some(f) = &app.focus {
            let t = format!("✖ {}", f.title);
            if ui.add(sc.tonal(&t)).on_hover_text("clear").clicked() {
                app.focus = None;
            }
        }
    });
    ui.add_space(8.0);
    let flagged: HashSet<&str> = match &app.focus {
        Some(f) => f.events.iter().map(String::as_str).collect(),
        None => app.findings.iter().flat_map(|f| f.events.iter().map(String::as_str)).collect(),
    };
    let q = app.filter.to_lowercase();
    let rows: Vec<&AuditEvent> = d
        .events
        .iter()
        .filter(|e| !app.only_flagged || flagged.contains(e.id.as_str()))
        .filter(|e| {
            q.is_empty()
                || e.action.to_lowercase().contains(&q)
                || d.name(&e.actor_id).to_lowercase().contains(&q)
                || e.ip_address.as_deref().is_some_and(|i| i.contains(&q))
                || path_of(e).is_some_and(|p| p.to_lowercase().contains(&q))
        })
        .collect();
    let detail_w = if app.selected.is_some() { 340.0 } else { 0.0 };
    let all_flagged: HashSet<&str> = app.findings.iter().filter(|f| f.sev != Sev::Low).flat_map(|f| f.events.iter().map(String::as_str)).collect();
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            ui.set_width(ui.available_width() - detail_w);
            ui.label(RichText::new(format!("{} of {} events", rows.len(), d.events.len())).small().color(sc.on_surface_variant));
            let row_h = 30.0;
            egui::ScrollArea::vertical().id_salt("ev").auto_shrink([false, false]).show_rows(ui, row_h, rows.len(), |ui, range| {
                for e in &rows[range] {
                    let sel = app.selected.as_deref() == Some(e.id.as_str());
                    let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), row_h), egui::Sense::click());
                    let p = ui.painter();
                    let bg = if sel { sc.secondary_container } else if resp.hovered() { sc.surface_container } else { Color32::TRANSPARENT };
                    p.rect_filled(rect.shrink2(egui::vec2(0.0, 1.0)), CornerRadius::same(8), bg);
                    let y = rect.center().y;
                    let mut x = rect.left() + 10.0;
                    p.circle_filled(egui::pos2(x + 3.0, y), 4.0, event_color(sc, e));
                    if all_flagged.contains(e.id.as_str()) {
                        p.text(egui::pos2(x + 12.0, y), egui::Align2::LEFT_CENTER, "⚑", egui::FontId::proportional(13.0), sc.error);
                    }
                    x += 28.0;
                    let font = egui::FontId::proportional(13.0);
                    let mono = egui::FontId::monospace(12.0);
                    // fixed time/action/actor, the path takes what's left, ip only if it fits
                    let rest = rect.right() - x - 110.0 - 170.0 - 170.0;
                    let ip_w = if rest > 330.0 { 130.0 } else { 0.0 };
                    let cols: [(String, f32, &egui::FontId, Color32); 5] = [
                        (local(&e.created_at, "%a %H:%M:%S"), 110.0, &mono, sc.on_surface_variant),
                        (e.action.clone(), 170.0, &font, if is_denied(e) { sc.error } else { sc.on_surface }),
                        (d.name(&e.actor_id), 170.0, &font, sc.on_surface),
                        (path_of(e).unwrap_or_else(|| d.name(&e.resource_id)), (rest - ip_w).max(40.0), &font, sc.on_surface_variant),
                        (e.ip_address.clone().unwrap_or_default(), ip_w, &mono, sc.on_surface_variant),
                    ];
                    for (t, w, f, c) in cols {
                        if w <= 0.0 {
                            continue;
                        }
                        let g = p.layout_no_wrap(t, f.clone(), c);
                        p.with_clip_rect(egui::Rect::from_min_size(egui::pos2(x, rect.top()), egui::vec2(w - 8.0, row_h))).galley(egui::pos2(x, y - g.size().y / 2.0), g, c);
                        x += w;
                    }
                    if resp.clicked() {
                        app.selected = if sel { None } else { Some(e.id.clone()) };
                    }
                }
            });
        });
        if let Some(e) = app.selected.as_ref().and_then(|id| d.events.iter().find(|e| &e.id == id)) {
            ui.vertical(|ui| {
                ui.set_width(detail_w - 12.0);
                sc.card(1).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&e.action).size(17.0).strong().color(sc.on_surface));
                        ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 20.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.add(sc.text_button("✖", sc.on_surface_variant)).clicked() {
                                app.selected = None;
                            }
                        });
                    });
                    for (k, v) in [
                        ("when", local(&e.created_at, "%Y-%m-%d %H:%M:%S")),
                        ("actor", format!("{} ({})", d.name(&e.actor_id), e.actor_type)),
                        ("resource", d.name(&e.resource_id)),
                        ("ip", e.ip_address.clone().unwrap_or_else(|| "-".into())),
                        ("id", e.id.clone()),
                    ] {
                        field_label(ui, sc, k);
                        ui.add(egui::Label::new(RichText::new(v).color(sc.on_surface)).wrap());
                    }
                    let json = serde_json::to_string_pretty(e).unwrap_or_default();
                    field_label(ui, sc, "raw");
                    egui::ScrollArea::vertical().id_salt("raw").max_height(260.0).show(ui, |ui| {
                        ui.add(egui::Label::new(RichText::new(json).monospace().small().color(sc.on_surface_variant)).wrap());
                    });
                });
            });
        }
    });
    app.data = Some(d);
}

// --- report ---

fn report(app: &mut App, ui: &mut egui::Ui, sc: &Scheme) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new("Compliance report").size(20.0).color(sc.on_surface));
            ui.label(RichText::new("Chain status, activity per actor and every finding, as Markdown. Paste it into a ticket or print it to PDF.").color(sc.on_surface_variant));
        });
        ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 44.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.add(sc.filled("💾  Save .md")).clicked() {
                app.save_report();
            }
            if ui.add(sc.tonal("⎘  Copy")).clicked() {
                ui.ctx().copy_text(app.report.clone());
                app.info("Report copied");
            }
        });
    });
    ui.add_space(10.0);
    egui::Frame::new().fill(sc.surface_container_low).corner_radius(CornerRadius::same(16)).inner_margin(Margin::same(16)).show(ui, |ui| {
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            for line in app.report.lines() {
                let rt = if let Some(h) = line.strip_prefix("# ") {
                    RichText::new(h).size(22.0).strong().color(sc.on_surface)
                } else if let Some(h) = line.strip_prefix("## ") {
                    RichText::new(h).size(17.0).strong().color(sc.primary)
                } else if line.starts_with('|') {
                    RichText::new(line).monospace().color(sc.on_surface_variant)
                } else {
                    RichText::new(line.replace("**", "")).color(sc.on_surface)
                };
                ui.label(rt);
            }
        });
    });
}
