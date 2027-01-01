//! Add Device and Edit Engine / Hardware Profile modals.

#[allow(unused_imports)]
use crate::domain::model::*;
#[allow(unused_imports)]
use crate::domain::sim::{
    bulk_auto_address, bulk_deploy_default_route, bulk_deploy_loopbacks, bulk_deploy_ospf,
    compute_routing_summary, execute_console_command, parse_ipv4, simulate_ping, Ipv4Cidr,
};
#[allow(unused_imports)]
use crate::infra::accounts::{AccountRecord, AccountStore};
#[allow(unused_imports)]
use crate::infra::docker_engine::{
    default_docker_profile_for, default_docker_profiles, suggested_upstream_docker_images,
    validate_docker_image_ref, DockerRuntimeManager,
};
#[allow(unused_imports)]
use crate::infra::office_engine::{ActivityTone, OfficeDeviceManager};
#[allow(unused_imports)]
use crate::infra::qemu_engine::{
    compute_guest_port_mapping, AsyncFilePicker, FilePickerContext, QemuHardwarePreset,
    QemuRuntimeManager,
};
#[allow(unused_imports)]
use crate::ui::canvas::draw_device_symbol;
#[allow(unused_imports)]
use crate::ui::theme::{
    badge, card_frame, danger_button, primary_button, soft_badge, subtle_button, ThemeMode,
    ThemePalette,
};
#[allow(unused_imports)]
use crate::ui::ui_kit::{
    action_button, copy_chip, empty_hint, icon_action_button, kv_grid, kv_row, notice_banner,
    page_header, page_scroll_container, page_section_card, segmented_tabs, stat_tile,
    status_dot_pill, table_header_row, BtnKind, UiIcon, SP_L, SP_M, SP_S, SP_XS,
    collapsible_section, section_heading,
};
#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use egui::{Align2, Color32, CornerRadius, Margin, RichText, Stroke};

/// Grid label with a small leading icon so every row is recognizable at a glance.
fn field_label(ui: &mut egui::Ui, p: &ThemePalette, icon: UiIcon, text: &str) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let (r, _) = ui.allocate_exact_size(egui::Vec2::splat(16.0), egui::Sense::hover());
        crate::ui::ui_kit::draw_ui_icon(ui.painter(), icon, r.center(), p.fg_dim);
        ui.label(RichText::new(text).size(12.5).color(p.fg_muted));
    });
}

/// Renders Add Node modal — supports 3-way Engine Mode (`Built-in` · `Docker` · `Real QEMU`),
/// realistic default Lab-ing Docker image building/pulling/importing, and strict QEMU image matching.
#[allow(clippy::too_many_arguments)]
pub fn render_add_node_modal(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    qemu: &mut QemuRuntimeManager,
    docker: &mut DockerRuntimeManager,
    modal: &mut AddNodeModalState,
    file_picker: &mut AsyncFilePicker,
    toast: &mut Option<String>,
) {
    if !modal.open {
        return;
    }
    let is_real_vm = lab.mode == LabMode::RealQemu;

    // Normalize engine_mode so it is always valid for the current modal.kind
    if is_real_vm {
        match modal.engine_mode {
            DeviceEngineMode::BuiltIn => {
                if !modal.kind.is_office_device()
                    && !modal.kind.is_fiber_device()
                    && !matches!(modal.kind, NodeKind::Hub | NodeKind::Internet | NodeKind::Switch)
                {
                    modal.engine_mode = DeviceEngineMode::RealQemu;
                }
            }
            DeviceEngineMode::Docker => {
                if !modal.kind.supports_docker() {
                    modal.engine_mode = if modal.kind.is_office_device() {
                        DeviceEngineMode::BuiltIn
                    } else {
                        DeviceEngineMode::RealQemu
                    };
                }
            }
            DeviceEngineMode::RealQemu => {
                if matches!(modal.kind, NodeKind::Hub | NodeKind::Internet) || modal.kind.is_fiber_device() {
                    modal.engine_mode = DeviceEngineMode::BuiltIn;
                }
            }
        }
        if modal.engine_mode == DeviceEngineMode::Docker && modal.selected_docker_image.trim().is_empty() {
            if let Some(prof) = default_docker_profile_for(modal.kind) {
                modal.selected_docker_image = prof.image_tag.to_string();
                modal.ram_mb = prof.recommended_ram_mb;
                modal.cpus = prof.recommended_cpus;
                modal.ports = prof.recommended_ports;
            } else {
                modal.selected_docker_image = "alpine:latest".to_string();
            }
        }
    }

    // Category-matched QEMU disk images (Office devices can also reuse Linux Server images!)
    let matching_imgs: Vec<crate::infra::qemu_engine::DiscoveredImage> = if modal.kind.supports_real_vm_office() {
        qemu.host.images_for_office_vm(modal.kind).into_iter().cloned().collect()
    } else {
        qemu.host.images_for_kind(modal.kind).into_iter().cloned().collect()
    };
    let is_docker_mode = is_real_vm && modal.kind.supports_docker() && modal.engine_mode == DeviceEngineMode::Docker;
    if modal.kind == NodeKind::Switch {
        modal.use_fabric_switch = modal.engine_mode == DeviceEngineMode::BuiltIn;
    }
    let is_pure_fabric = matches!(modal.kind, NodeKind::Hub | NodeKind::Internet)
        || modal.kind.is_fiber_device()
        || (modal.kind == NodeKind::Switch && modal.engine_mode == DeviceEngineMode::BuiltIn)
        || (modal.kind.is_office_device() && modal.engine_mode == DeviceEngineMode::BuiltIn);

    // Ensure selected_image_path always belongs to the current Device Type when in Real QEMU mode
    if is_real_vm && !is_pure_fabric && !is_docker_mode {
        let valid_sel = modal
            .selected_image_path
            .as_ref()
            .map(|p_str| matching_imgs.iter().any(|i| i.path.to_string_lossy() == *p_str))
            .unwrap_or(false);
        if !valid_sel {
            if let Some(first) = matching_imgs.first() {
                modal.selected_image_path = Some(first.path.to_string_lossy().to_string());
                modal.ram_mb = first.recommended_ram_mb;
                modal.cpus = first.recommended_cpus;
                modal.ports = first.recommended_ports;
            } else {
                modal.selected_image_path = None;
            }
        }
    }

    let device_groups: &[(&str, &[NodeKind])] = &[
        ("NETWORK", &[NodeKind::Router, NodeKind::Switch, NodeKind::Hub, NodeKind::Firewall, NodeKind::WifiAp, NodeKind::Internet]),
        ("WORKSTATIONS & SERVERS", &[NodeKind::Pc, NodeKind::Server, NodeKind::Proxmox]),
        ("OFFICE IT DEVICES", &[NodeKind::Printer, NodeKind::Nas, NodeKind::IpCamera, NodeKind::IpPhone, NodeKind::Fingerprint]),
        ("FIBER / FTTH", &[NodeKind::Olt, NodeKind::Onu, NodeKind::Splitter]),
    ];

    let mut is_open = modal.open;
    egui::Window::new("Add Device")
        .id(egui::Id::new("add_node_modal"))
        .open(&mut is_open)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_min_width(500.0);
            // The body scrolls so the dialog never grows taller than the window; the footer stays visible.
            let body_h = (ctx.screen_rect().height() - 230.0).clamp(260.0, 760.0);
            egui::ScrollArea::vertical().max_height(body_h).auto_shrink([true, true]).show(ui, |ui| {
            section_heading(ui, p, "DEVICE");
            egui::Grid::new("add_node_grid").num_columns(2).min_col_width(120.0).spacing([14.0, 9.0]).show(ui, |ui| {
                field_label(ui, p, UiIcon::Cube, "Device Type");
                egui::ComboBox::from_id_salt("add_node_kind")
                    .selected_text(modal.kind.label())
                    .width(290.0)
                    .show_ui(ui, |ui| {
                        for (idx, (group_name, kinds)) in device_groups.iter().enumerate() {
                            if idx > 0 {
                                ui.add_space(4.0);
                            }
                            ui.label(RichText::new(*group_name).size(9.5).strong().color(p.fg_dim));
                            for &k in *kinds {
                                if ui.selectable_value(&mut modal.kind, k, k.label()).clicked() {
                                    modal.use_fabric_switch = k == NodeKind::Switch;
                                    modal.selected_image_path = None;
                                    modal.selected_docker_image = default_docker_profile_for(k)
                                        .map(|pr| pr.image_tag.to_string())
                                        .unwrap_or_default();
                                    if is_real_vm {
                                        if matches!(k, NodeKind::Hub | NodeKind::Internet)
                                            || k == NodeKind::Switch
                                            || k.is_office_device()
                                            || k.is_fiber_device()
                                        {
                                            modal.engine_mode = DeviceEngineMode::BuiltIn;
                                            modal.ports = k.default_ports();
                                            modal.ram_mb = 0;
                                            modal.cpus = 1;
                                        } else if let Some(first) = qemu.host.images_for_kind(k).first() {
                                            modal.engine_mode = DeviceEngineMode::RealQemu;
                                            modal.selected_image_path = Some(first.path.to_string_lossy().to_string());
                                            modal.ram_mb = first.recommended_ram_mb;
                                            modal.cpus = first.recommended_cpus;
                                            modal.ports = first.recommended_ports;
                                        } else if k.supports_docker() {
                                            // If no heavy QEMU image is installed for Server/PC yet, default smoothly to Docker!
                                            modal.engine_mode = DeviceEngineMode::Docker;
                                            if let Some(prof) = default_docker_profile_for(k) {
                                                modal.ram_mb = prof.recommended_ram_mb;
                                                modal.cpus = prof.recommended_cpus;
                                                modal.ports = prof.recommended_ports;
                                            }
                                        } else {
                                            modal.engine_mode = DeviceEngineMode::RealQemu;
                                            modal.ports = k.default_ports();
                                            modal.ram_mb = k.default_ram_mb().max(256);
                                            modal.cpus = 1;
                                        }
                                    } else {
                                        modal.ports = k.default_ports();
                                        modal.ram_mb = k.default_ram_mb();
                                        modal.cpus = 1;
                                    }
                                }
                            }
                        }
                    });
                ui.end_row();

                if is_real_vm {
                    // 1. Segmented Engine Mode selector for hybrid devices (Switch/Printer/NAS: 3-way; Router/Server/PC: Docker vs QEMU; Other Office: Built-in vs QEMU)
                    if modal.kind.supports_docker() || modal.kind.supports_real_vm_office() {
                        field_label(ui, p, UiIcon::Zap, "Engine Mode");
                        ui.horizontal(|ui| {
                            if (modal.kind.is_office_device() || modal.kind == NodeKind::Switch)
                                && subtle_button(
                                    ui,
                                    p,
                                    "Built-in (0 MB)",
                                    modal.engine_mode == DeviceEngineMode::BuiltIn,
                                )
                                .clicked()
                            {
                                modal.engine_mode = DeviceEngineMode::BuiltIn;
                                modal.use_fabric_switch = modal.kind == NodeKind::Switch;
                                modal.selected_image_path = None;
                                modal.ram_mb = 0;
                                modal.cpus = 1;
                                modal.ports = modal.kind.default_ports();
                            }
                            if modal.kind.supports_docker()
                                && subtle_button(
                                    ui,
                                    p,
                                    "Docker (Light)",
                                    modal.engine_mode == DeviceEngineMode::Docker,
                                )
                                .clicked()
                            {
                                modal.engine_mode = DeviceEngineMode::Docker;
                                modal.use_fabric_switch = false;
                                if let Some(prof) = default_docker_profile_for(modal.kind) {
                                    if modal.selected_docker_image.trim().is_empty() {
                                        modal.selected_docker_image = prof.image_tag.to_string();
                                    }
                                    modal.ram_mb = prof.recommended_ram_mb;
                                    modal.cpus = prof.recommended_cpus;
                                    modal.ports = prof.recommended_ports;
                                }
                            }
                            if subtle_button(
                                ui,
                                p,
                                "Real QEMU VM",
                                modal.engine_mode == DeviceEngineMode::RealQemu,
                            )
                            .clicked()
                            {
                                modal.engine_mode = DeviceEngineMode::RealQemu;
                                modal.use_fabric_switch = false;
                                if let Some(first) = matching_imgs.first() {
                                    modal.selected_image_path = Some(first.path.to_string_lossy().to_string());
                                    modal.ram_mb = first.recommended_ram_mb.max(256);
                                    modal.cpus = first.recommended_cpus;
                                    modal.ports = modal.kind.default_ports();
                                } else {
                                    modal.ram_mb = modal.kind.default_ram_mb().max(256);
                                    modal.cpus = 1;
                                }
                            }
                        });
                        ui.end_row();
                    }

                    // 2. Runtime-specific image picker row
                    if matches!(modal.kind, NodeKind::Hub | NodeKind::Internet) {
                        field_label(ui, p, UiIcon::Cpu, "Runtime");
                        soft_badge(ui, p, "Built-in Virtual Network (0 MB)", p.info);
                        ui.end_row();
                    } else if modal.kind.is_fiber_device() {
                        field_label(ui, p, UiIcon::Cpu, "Runtime");
                        soft_badge(ui, p, "Built-in Optical PON (0 MB)", Color32::from_rgb(0xEA, 0xB3, 0x08));
                        ui.end_row();
                    } else if modal.kind == NodeKind::Switch && modal.engine_mode == DeviceEngineMode::BuiltIn {
                        field_label(ui, p, UiIcon::Cpu, "Runtime");
                        soft_badge(ui, p, "Managed 802.1Q Virtual Switch (0 MB, Instant)", p.accent);
                        ui.end_row();
                    } else if modal.kind.is_office_device() && modal.engine_mode == DeviceEngineMode::BuiltIn {
                        field_label(ui, p, UiIcon::Cpu, "Runtime");
                        soft_badge(ui, p, "Built-in Protocol Engine (0 MB, Instant)", p.accent);
                        ui.end_row();
                    } else if is_docker_mode {
                        field_label(ui, p, UiIcon::Layers, "Docker Image");
                        ui.vertical(|ui| {
                            let def_prof = default_docker_profile_for(modal.kind);
                            let selected_is_default = def_prof
                                .map(|pr| pr.image_tag == modal.selected_docker_image.trim())
                                .unwrap_or(false);
                            let selected_ready = docker.host.has_image(&modal.selected_docker_image);

                            // Primary selector + instant Build Default / Pull button right beside it!
                            ui.horizontal(|ui| {
                                let cur_dk_lbl = if modal.selected_docker_image.trim().is_empty() {
                                    "Select Docker image…".to_string()
                                } else {
                                    modal.selected_docker_image.clone()
                                };
                                egui::ComboBox::from_id_salt("add_node_docker_img")
                                    .selected_text(cur_dk_lbl)
                                    .width(235.0)
                                    .show_ui(ui, |ui| {
                                        if let Some(prof) = def_prof {
                                            ui.label(
                                                RichText::new("LAB-ING DEFAULT (REALISTIC DEVICE)")
                                                    .size(9.5)
                                                    .strong()
                                                    .color(p.fg_dim),
                                            );
                                            let st_tag = if docker.host.has_image(prof.image_tag) {
                                                "Ready"
                                            } else {
                                                "Build Needed"
                                            };
                                            let sel = modal.selected_docker_image == prof.image_tag;
                                            if ui
                                                .selectable_label(sel, format!("{} [{}]", prof.image_tag, st_tag))
                                                .on_hover_text(prof.display_name)
                                                .clicked()
                                            {
                                                modal.selected_docker_image = prof.image_tag.to_string();
                                                modal.ram_mb = prof.recommended_ram_mb;
                                                modal.cpus = prof.recommended_cpus;
                                                modal.ports = prof.recommended_ports;
                                            }
                                        }

                                        ui.separator();
                                        ui.label(
                                            RichText::new("SUGGESTED IMAGES")
                                                .size(9.5)
                                                .strong()
                                                .color(p.fg_dim),
                                        );
                                        for (img_ref, desc) in suggested_upstream_docker_images(modal.kind) {
                                            let st_tag = if docker.host.has_image(img_ref) {
                                                "Ready"
                                            } else {
                                                "Pull"
                                            };
                                            let sel = modal.selected_docker_image == *img_ref;
                                            if ui
                                                .selectable_label(sel, format!("{img_ref} [{st_tag}] — {desc}"))
                                                .clicked()
                                            {
                                                modal.selected_docker_image = (*img_ref).to_string();
                                            }
                                        }

                                        if !docker.host.custom_images.is_empty() {
                                            ui.separator();
                                            ui.label(
                                                RichText::new("ADDED VIA LAB-ING")
                                                    .size(9.5)
                                                    .strong()
                                                    .color(p.fg_dim),
                                            );
                                            for img_ref in &docker.host.custom_images {
                                                let st_tag = if docker.host.has_image(img_ref) {
                                                    "Ready"
                                                } else {
                                                    "Pull"
                                                };
                                                let sel = modal.selected_docker_image == *img_ref;
                                                if ui
                                                    .selectable_label(sel, format!("{img_ref} [{st_tag}]"))
                                                    .clicked()
                                                {
                                                    modal.selected_docker_image = img_ref.clone();
                                                }
                                            }
                                        }
                                    });

                                let can_op = docker.host.daemon_ready && !docker.image_op.active;
                                if selected_ready {
                                    soft_badge(ui, p, "Ready", p.accent);
                                } else if selected_is_default {
                                    ui.add_enabled_ui(can_op, |ui| {
                                        if primary_button(ui, p, "Build Default").clicked() {
                                            if let Some(bin) = docker.host.docker_bin.clone() {
                                                if let Err(e) = docker.image_op.start_build_default(
                                                    bin,
                                                    docker.host.data_dir.clone(),
                                                    modal.kind,
                                                ) {
                                                    *toast = Some(e);
                                                }
                                            }
                                        }
                                    });
                                } else {
                                    ui.add_enabled_ui(can_op, |ui| {
                                        if primary_button(ui, p, "Pull").clicked() {
                                            if let Some(bin) = docker.host.docker_bin.clone() {
                                                let target = modal.selected_docker_image.clone();
                                                if let Err(e) = docker.image_op.start_pull(bin, &target, Some(modal.kind)) {
                                                    *toast = Some(e);
                                                }
                                            }
                                        }
                                    });
                                }
                            });

                            // Pull custom image or Upload .tar archive directly inside modal
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut modal.docker_pull_input)
                                        .hint_text("Pull image (e.g. nginx:alpine)")
                                        .desired_width(170.0),
                                );
                                let can_op = docker.host.daemon_ready && !docker.image_op.active;
                                ui.add_enabled_ui(can_op, |ui| {
                                    if subtle_button(ui, p, "Pull", false).clicked() {
                                        if let Some(bin) = docker.host.docker_bin.clone() {
                                            let raw = modal.docker_pull_input.clone();
                                            match docker.image_op.start_pull(bin, &raw, Some(modal.kind)) {
                                                Ok(()) => modal.docker_pull_input.clear(),
                                                Err(e) => *toast = Some(e),
                                            }
                                        }
                                    }
                                    if subtle_button(ui, p, "Upload .tar…", file_picker.active).clicked() {
                                        if let Err(e) = file_picker.open(FilePickerContext::DockerTarAddNodeModal) {
                                            *toast = Some(e);
                                        }
                                    }
                                });
                            });

                            if let Some(err) = docker.host.daemon_error.clone() {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(&err).size(10.5).color(p.readable_accent(p.warn)));
                                    if ui.small_button("Refresh").clicked() {
                                        docker.host.refresh();
                                    }
                                });
                            } else if docker.image_op.active {
                                ui.horizontal(|ui| {
                                    ui.spinner();
                                    ui.label(
                                        RichText::new(&docker.image_op.label)
                                            .size(11.0)
                                            .strong()
                                            .color(p.readable_accent(p.info)),
                                    );
                                });
                                if let Some(last) = docker.image_op.recent_logs().last() {
                                    ui.label(RichText::new(last).monospace().size(10.0).color(p.fg_dim));
                                }
                            } else if let Some(prof) = def_prof.filter(|_| selected_is_default) {
                                ui.label(RichText::new(prof.short_desc).size(10.5).color(p.readable_accent(p.accent)));
                            } else {
                                ui.label(
                                    RichText::new("Lightweight Linux container · Bridges eth1+ to L2 Fabric + host port forwarding")
                                        .size(10.5)
                                        .color(p.fg_muted),
                                );
                            }
                        });
                        ui.end_row();
                    } else {
                        field_label(ui, p, UiIcon::Save, "QEMU Disk Image");
                        ui.vertical(|ui| {
                            if matching_imgs.is_empty() {
                                ui.label(
                                    RichText::new(format!("No {} image installed yet.", modal.kind.label()))
                                        .size(11.5)
                                        .color(p.readable_accent(p.warn)),
                                );
                            } else {
                                let cur_label = matching_imgs
                                    .iter()
                                    .find(|i| Some(i.path.to_string_lossy().to_string()) == modal.selected_image_path)
                                    .map(|i| format!("{} ({} MB)", i.label, i.size_mb))
                                    .unwrap_or_else(|| "Choose image…".to_string());
                                egui::ComboBox::from_id_salt("add_node_qemu_img")
                                    .selected_text(cur_label)
                                    .width(290.0)
                                    .show_ui(ui, |ui| {
                                        for img in &matching_imgs {
                                            let pstr = img.path.to_string_lossy().to_string();
                                            let sel = modal.selected_image_path.as_deref() == Some(pstr.as_str());
                                            let lbl = if modal.kind.is_office_device() && img.kind != modal.kind {
                                                format!("[Linux Base] {} ({} MB)", img.label, img.size_mb)
                                            } else {
                                                format!("{} ({} MB)", img.label, img.size_mb)
                                            };
                                            if ui.selectable_label(sel, lbl).clicked() {
                                                let lower_lbl = img.label.to_ascii_lowercase();
                                                modal.selected_image_path = Some(pstr);
                                                modal.ram_mb = img.recommended_ram_mb.max(256);
                                                modal.cpus = img.recommended_cpus;
                                                modal.ports = if modal.kind.is_office_device() {
                                                    modal.kind.default_ports()
                                                } else {
                                                    img.recommended_ports
                                                };
                                                if lower_lbl.contains("proxmox") || lower_lbl.contains("pve") {
                                                    modal.qemu_mgmt_mode = QemuMgmtNicMode::Trailing;
                                                    modal.qemu_nic_model = Some("virtio-net-pci".into());
                                                    modal.qemu_disk_if = Some("virtio".into());
                                                    modal.qemu_machine = Some("q35".into());
                                                    modal.qemu_cpu_model = Some("host".into());
                                                    modal.qemu_display = Some("vnc-std".into());
                                                    modal.ram_mb = 4096;
                                                    modal.cpus = 2;
                                                    modal.ports = 4;
                                                } else if lower_lbl.contains("veos") || lower_lbl.contains("arista") {
                                                    modal.qemu_mgmt_mode = QemuMgmtNicMode::Leading;
                                                    modal.qemu_nic_model = Some("e1000".into());
                                                    modal.qemu_disk_if = Some("ide".into());
                                                    modal.qemu_cpu_model = Some("qemu64".into());
                                                } else if lower_lbl.contains("vyos")
                                                    || lower_lbl.contains("frr")
                                                    || lower_lbl.contains("alpine")
                                                {
                                                    modal.qemu_mgmt_mode = QemuMgmtNicMode::Trailing;
                                                    modal.qemu_nic_model = Some("virtio-net-pci".into());
                                                    modal.qemu_disk_if = Some("virtio".into());
                                                }
                                            }
                                        }
                                    });
                            }
                            ui.horizontal_wrapped(|ui| {
                                if subtle_button(ui, p, "Upload / Browse .qcow2…", file_picker.active).clicked() {
                                    if let Err(e) = file_picker.open(FilePickerContext::AddNodeModal) {
                                        *toast = Some(e);
                                    }
                                }
                                ui.end_row();
                                let official_dls: &[(&str, &str)] = match modal.kind {
                                    NodeKind::Router => &[
                                        ("CHR…", "https://mikrotik.com/download"),
                                        ("VyOS…", "https://github.com/vyos/vyos-rolling-nightly-builds/releases"),
                                        ("Alpine…", "https://alpinelinux.org/downloads/"),
                                    ],
                                    NodeKind::Switch => &[
                                        ("Arista vEOS/cEOS…", "https://www.arista.com/en/support/software-download"),
                                        ("Alpine…", "https://alpinelinux.org/downloads/"),
                                    ],
                                    NodeKind::WifiAp => &[("OpenWrt…", "https://downloads.openwrt.org/")],
                                    NodeKind::Firewall => &[("OPNsense…", "https://opnsense.org/download/")],
                                    NodeKind::Server => &[
                                        ("Proxmox VE…", "https://www.proxmox.com/en/downloads/proxmox-virtual-environment/iso"),
                                        ("Ubuntu Cloud…", "https://cloud-images.ubuntu.com/"),
                                        ("Alpine…", "https://alpinelinux.org/downloads/"),
                                    ],
                                    NodeKind::Proxmox => &[
                                        ("Proxmox VE ISO…", "https://www.proxmox.com/en/downloads/proxmox-virtual-environment/iso"),
                                    ],
                                    NodeKind::Printer
                                    | NodeKind::Nas
                                    | NodeKind::IpCamera
                                    | NodeKind::IpPhone
                                    | NodeKind::Fingerprint => &[
                                        ("Ubuntu Cloud…", "https://cloud-images.ubuntu.com/"),
                                        ("Alpine…", "https://alpinelinux.org/downloads/"),
                                    ],
                                    NodeKind::Pc => &[("Kali Linux…", "https://www.kali.org/get-kali/#kali-virtual-machines")],
                                    _ => &[],
                                };
                                if !official_dls.is_empty() {
                                    ui.label(RichText::new("Get an image:").size(11.0).color(p.fg_dim));
                                }
                                for (lbl, url) in official_dls {
                                    if subtle_button(ui, p, lbl, false)
                                        .on_hover_text(format!("Open official download page: {url}"))
                                        .clicked()
                                    {
                                        ui.ctx().open_url(egui::OpenUrl::new_tab(*url));
                                        *toast = Some(format!("Opened {url}"));
                                    }
                                }
                            });
                            ui.label(
                                RichText::new("Installing from an .iso? Create a Blank .qcow2 in Images → VM Disks, select it above, then attach the .iso under QEMU HARDWARE below.")
                                    .size(10.5)
                                    .color(p.fg_dim),
                            );
                            if modal.kind.is_office_device() {
                                let hint = match modal.kind {
                                    NodeKind::Printer => {
                                        "Real Linux VM · Auto-forwards CUPS/IPP (:631), JetDirect (:9100), SSH (:22) + cloud-init"
                                    }
                                    NodeKind::Nas => {
                                        "Real Linux VM · Auto-attaches 3× 2 GB RAID bays (/dev/vdb–vdd) + SMB (:445), HTTP (:80), NFS (:2049)"
                                    }
                                    NodeKind::IpCamera => {
                                        "Real Linux VM · Auto-forwards RTSP (:554), ONVIF/HTTP (:8080), Web (:80), SSH (:22)"
                                    }
                                    NodeKind::IpPhone => {
                                        "Real Linux VM · Auto-forwards SIP TCP/UDP (:5060), SIP TLS (:5061), Web (:80), SSH (:22)"
                                    }
                                    NodeKind::Fingerprint => {
                                        "Real Linux VM · Auto-forwards Biometric (:4370), Attendance API (:8080), Web (:80), SSH (:22)"
                                    }
                                    _ => "Real QEMU VM mode",
                                };
                                ui.label(RichText::new(hint).size(10.5).color(p.readable_accent(p.accent)));
                            }
                        });
                        ui.end_row();
                    }
                }

            });

            section_heading(ui, p, "DEPLOYMENT");
            egui::Grid::new("add_node_deploy_grid").num_columns(2).min_col_width(120.0).spacing([14.0, 9.0]).show(ui, |ui| {
                field_label(ui, p, UiIcon::Grid, "Quantity");
                ui.add(egui::DragValue::new(&mut modal.count).range(1..=10));
                ui.end_row();

                field_label(ui, p, UiIcon::Edit, "Name");
                ui.add(
                    egui::TextEdit::singleline(&mut modal.name_prefix)
                        .hint_text(format!("Auto ({}1, {}2…)", modal.kind.short_prefix(), modal.kind.short_prefix()))
                        .desired_width(300.0),
                );
                ui.end_row();
            });

            section_heading(ui, p, "RESOURCES");
            ui.horizontal(|ui| {
                field_label(ui, p, UiIcon::Cable, "Ports");
                ui.add(egui::DragValue::new(&mut modal.ports).range(1..=16));
                if !is_real_vm || !is_pure_fabric {
                    ui.add_space(SP_M);
                    field_label(ui, p, UiIcon::Gauge, "RAM");
                    ui.add(egui::DragValue::new(&mut modal.ram_mb).range(0..=16384).speed(32).suffix(" MB"));
                    ui.add_space(SP_M);
                    field_label(ui, p, UiIcon::Cpu, "vCPUs");
                    ui.add(egui::DragValue::new(&mut modal.cpus).range(1..=8));
                }
            });

            if is_real_vm && !is_pure_fabric && !is_docker_mode {
                let summary = if modal.qemu_iso_path.trim().is_empty() { "Advanced" } else { "ISO attached" };
                collapsible_section(ui, p, "QEMU HARDWARE", summary, false, |ui| {
                    let mut hw = QemuHwEditFields {
                        nic_model: &mut modal.qemu_nic_model,
                        machine: &mut modal.qemu_machine,
                        mgmt_mode: &mut modal.qemu_mgmt_mode,
                        disk_if: &mut modal.qemu_disk_if,
                        cpu_model: &mut modal.qemu_cpu_model,
                        display: &mut modal.qemu_display,
                        iso_path: &mut modal.qemu_iso_path,
                        extra_args: &mut modal.qemu_extra_args,
                        ram_mb: &mut modal.ram_mb,
                        cpus: &mut modal.cpus,
                        ports: &mut modal.ports,
                    };
                    egui::Grid::new("add_node_hw_grid").num_columns(2).min_col_width(120.0).spacing([14.0, 9.0]).show(ui, |ui| {
                        render_qemu_hw_profile_rows(
                            ui,
                            p,
                            "add_node",
                            &mut hw,
                            file_picker,
                            FilePickerContext::AddNodeIso,
                            toast,
                        );
                    });
                });
            }
            });

            ui.add_space(SP_S);
            ui.separator();
            ui.add_space(SP_S);
            let can_add = if !is_real_vm || is_pure_fabric {
                true
            } else if is_docker_mode {
                validate_docker_image_ref(&modal.selected_docker_image).is_ok()
            } else {
                modal.selected_image_path.is_some()
            };
            let engine_tag = if !is_real_vm {
                "Simulation"
            } else if is_pure_fabric {
                "Built-in"
            } else if is_docker_mode {
                "Docker"
            } else {
                "QEMU VM"
            };
            ui.horizontal(|ui| {
                if can_add {
                    ui.label(
                        RichText::new(format!("{} × {} · {engine_tag}", modal.count, modal.kind.label()))
                            .size(11.5)
                            .color(p.fg_dim),
                    );
                } else {
                    ui.label(RichText::new("Select a disk image to continue").size(11.5).color(p.readable_accent(p.warn)));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let add_label = if modal.count > 1 { format!("Add {} to Canvas", modal.count) } else { "Add to Canvas".to_string() };
                if ui.add_enabled(can_add, egui::Button::new(RichText::new(add_label).color(p.primary_fg).strong()).fill(p.primary).corner_radius(CornerRadius::same(7))).clicked() {
                    let base_x = 140.0 + ((lab.nodes.len() % 4) as f32) * 220.0;
                    let base_y = 110.0 + ((lab.nodes.len() / 4) as f32) * 145.0;
                    let chosen_img = modal.selected_image_path.as_ref().and_then(|pstr| {
                        qemu.host
                            .images
                            .iter()
                            .find(|i| i.path.to_string_lossy() == *pstr)
                            .cloned()
                    });
                    let chosen_docker = if is_docker_mode {
                        validate_docker_image_ref(&modal.selected_docker_image).ok()
                    } else {
                        None
                    };

                    for i in 0..modal.count {
                        let name = if modal.count == 1 && !modal.name_prefix.trim().is_empty() {
                            modal.name_prefix.trim().to_string()
                        } else {
                            lab.next_auto_name(modal.kind, &modal.name_prefix)
                        };
                        let nid = lab.add_node(
                            name,
                            modal.kind,
                            base_x + (i as f32) * 215.0,
                            base_y,
                            modal.ports,
                            if is_real_vm && is_pure_fabric { 0 } else { modal.ram_mb },
                            modal.cpus,
                        );
                        if is_real_vm {
                            if let Some(n) = lab.node_mut(nid) {
                                n.state = NodeState::Stopped;
                                n.cpu_pct = 0.0;
                                n.mem_used_mb = 0;
                                if let Some(dk_img) = &chosen_docker {
                                    n.docker_image = Some(dk_img.clone());
                                    n.vm_image_label = Some(format!("Docker · {dk_img}"));
                                    n.os_version = dk_img.clone();
                                } else if !is_pure_fabric {
                                    if let Some(img) = &chosen_img {
                                        n.vm_image_path = Some(img.path.to_string_lossy().to_string());
                                        n.vm_image_label = Some(img.label.clone());
                                        n.os_version = img.version.clone();
                                    }
                                    n.qemu_nic_model = modal.qemu_nic_model.clone();
                                    n.qemu_machine = modal.qemu_machine.clone();
                                    n.qemu_mgmt_mode = Some(modal.qemu_mgmt_mode);
                                    n.qemu_oob_mgmt = modal.qemu_mgmt_mode != QemuMgmtNicMode::Disabled;
                                    n.qemu_disk_if = modal.qemu_disk_if.clone();
                                    n.qemu_cpu_model = modal.qemu_cpu_model.clone();
                                    n.qemu_display = modal.qemu_display.clone();
                                    n.qemu_iso_path = (!modal.qemu_iso_path.trim().is_empty())
                                        .then(|| modal.qemu_iso_path.trim().to_string());
                                    n.qemu_extra_args = modal.qemu_extra_args.trim().to_string();
                                }
                            }
                        }
                    }
                    let mode_tag = if is_docker_mode { " (Docker)" } else { "" };
                    *toast = Some(format!("Added {} {}{} node(s)", modal.count, modal.kind.label(), mode_tag));
                    modal.open = false;
                }
                if ui.button("Cancel").clicked() {
                    modal.open = false;
                }
                });
            });
        });
    if !is_open {
        modal.open = false;
    }
}

/// Renders the "Change Engine / Image…" modal for an existing node on the canvas,
/// allowing instant switching between Built-in / Docker / Real QEMU without deleting cables.
#[allow(clippy::too_many_arguments)]
pub fn render_edit_engine_modal(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &Lab,
    qemu: &QemuRuntimeManager,
    docker: &mut DockerRuntimeManager,
    modal: &mut EditEngineModalState,
    file_picker: &mut AsyncFilePicker,
    toast: &mut Option<String>,
) -> Option<AppliedEngineChange> {
    if !modal.open {
        return None;
    }

    let matching_imgs = if modal.kind.supports_real_vm_office() {
        qemu.host.images_for_office_vm(modal.kind)
    } else {
        qemu.host.images_for_kind(modal.kind)
    };
    let is_docker_mode = modal.kind.supports_docker() && modal.engine_mode == DeviceEngineMode::Docker;
    if modal.kind == NodeKind::Switch {
        modal.use_fabric_switch = modal.engine_mode == DeviceEngineMode::BuiltIn;
    }
    let is_builtin_mode = (modal.kind == NodeKind::Switch && modal.engine_mode == DeviceEngineMode::BuiltIn)
        || (modal.kind.is_office_device() && modal.engine_mode == DeviceEngineMode::BuiltIn);

    if is_docker_mode && modal.selected_docker_image.trim().is_empty() {
        modal.selected_docker_image = default_docker_profile_for(modal.kind)
            .map(|pr| pr.image_tag.to_string())
            .unwrap_or_else(|| "alpine:latest".to_string());
    }
    if !is_docker_mode && !is_builtin_mode {
        let valid_sel = modal
            .selected_image_path
            .as_ref()
            .map(|p_str| matching_imgs.iter().any(|i| i.path.to_string_lossy() == *p_str))
            .unwrap_or(false);
        if !valid_sel {
            modal.selected_image_path = matching_imgs
                .first()
                .map(|i| i.path.to_string_lossy().to_string());
        }
    }

    let mut applied: Option<AppliedEngineChange> = None;
    let mut is_open = modal.open;
    let win_title = format!("Engine & QEMU Hardware Profile — {}", modal.node_name);
    egui::Window::new(win_title)
        .id(egui::Id::new(("edit_engine_modal", modal.node_id)))
        .open(&mut is_open)
        .collapsible(false)
        .resizable(true)
        .default_width(540.0)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_min_width(500.0);
            ui.label(
                RichText::new("Switch runtime engine or disk image while keeping all cables and interfaces intact. Running nodes will be stopped automatically.")
                    .size(11.5)
                    .color(p.fg_muted),
            );
            ui.add_space(8.0);

            egui::Grid::new("edit_engine_grid").num_columns(2).spacing([14.0, 8.0]).show(ui, |ui| {
                ui.label("Device:");
                ui.label(
                    RichText::new(format!("{} ({})", modal.node_name, modal.kind.label()))
                        .strong()
                        .color(p.fg),
                );
                ui.end_row();

                if modal.kind.supports_docker() || modal.kind.supports_real_vm_office() {
                    ui.label("Engine Mode:");
                    ui.horizontal(|ui| {
                        if (modal.kind.is_office_device() || modal.kind == NodeKind::Switch)
                            && subtle_button(
                                ui,
                                p,
                                "Built-in (0 MB)",
                                modal.engine_mode == DeviceEngineMode::BuiltIn,
                            )
                            .clicked()
                        {
                            modal.engine_mode = DeviceEngineMode::BuiltIn;
                            modal.use_fabric_switch = modal.kind == NodeKind::Switch;
                            modal.ram_mb = 0;
                            modal.cpus = 1;
                        }
                        if modal.kind.supports_docker()
                            && subtle_button(
                                ui,
                                p,
                                "Docker (Light)",
                                modal.engine_mode == DeviceEngineMode::Docker,
                            )
                            .clicked()
                        {
                            modal.engine_mode = DeviceEngineMode::Docker;
                            modal.use_fabric_switch = false;
                            if let Some(prof) = default_docker_profile_for(modal.kind) {
                                if modal.selected_docker_image.trim().is_empty() {
                                    modal.selected_docker_image = prof.image_tag.to_string();
                                }
                                modal.ram_mb = prof.recommended_ram_mb;
                                modal.cpus = prof.recommended_cpus;
                            }
                        }
                        if subtle_button(
                            ui,
                            p,
                            "Real QEMU VM",
                            modal.engine_mode == DeviceEngineMode::RealQemu,
                        )
                        .clicked()
                        {
                            modal.engine_mode = DeviceEngineMode::RealQemu;
                            modal.use_fabric_switch = false;
                            if let Some(first) = matching_imgs.first() {
                                modal.selected_image_path = Some(first.path.to_string_lossy().to_string());
                                modal.ram_mb = first.recommended_ram_mb.max(256);
                                modal.cpus = first.recommended_cpus;
                            } else {
                                modal.ram_mb = modal.kind.default_ram_mb().max(256);
                            }
                        }
                    });
                    ui.end_row();
                }

                if is_builtin_mode {
                    ui.label("Runtime:");
                    let lbl = if modal.kind == NodeKind::Switch {
                        "Managed 802.1Q Virtual Switch (0 MB, Instant)"
                    } else {
                        "Built-in Protocol Engine (0 MB, Instant)"
                    };
                    soft_badge(ui, p, lbl, p.accent);
                    ui.end_row();
                } else if is_docker_mode {
                    ui.label("Docker Image:");
                    ui.vertical(|ui| {
                        let def_prof = default_docker_profile_for(modal.kind);
                        let selected_is_default = def_prof
                            .map(|pr| pr.image_tag == modal.selected_docker_image.trim())
                            .unwrap_or(false);
                        let selected_ready = docker.host.has_image(&modal.selected_docker_image);

                        ui.horizontal(|ui| {
                            let cur_lbl = if modal.selected_docker_image.trim().is_empty() {
                                "Select Docker image…".to_string()
                            } else {
                                modal.selected_docker_image.clone()
                            };
                            egui::ComboBox::from_id_salt("edit_eng_docker_img")
                                .selected_text(cur_lbl)
                                .width(235.0)
                                .show_ui(ui, |ui| {
                                    if let Some(prof) = def_prof {
                                        ui.label(
                                            RichText::new("LAB-ING DEFAULT (REALISTIC DEVICE)")
                                                .size(9.5)
                                                .strong()
                                                .color(p.fg_dim),
                                        );
                                        let st_tag = if docker.host.has_image(prof.image_tag) {
                                            "Ready"
                                        } else {
                                            "Build Needed"
                                        };
                                        let sel = modal.selected_docker_image == prof.image_tag;
                                        if ui
                                            .selectable_label(sel, format!("{} [{}]", prof.image_tag, st_tag))
                                            .on_hover_text(prof.display_name)
                                            .clicked()
                                        {
                                            modal.selected_docker_image = prof.image_tag.to_string();
                                            modal.ram_mb = prof.recommended_ram_mb;
                                            modal.cpus = prof.recommended_cpus;
                                        }
                                    }
                                    ui.separator();
                                    ui.label(
                                        RichText::new("SUGGESTED IMAGES")
                                            .size(9.5)
                                            .strong()
                                            .color(p.fg_dim),
                                    );
                                    for (img_ref, desc) in suggested_upstream_docker_images(modal.kind) {
                                        let st_tag = if docker.host.has_image(img_ref) { "Ready" } else { "Pull" };
                                        let sel = modal.selected_docker_image == *img_ref;
                                        if ui
                                            .selectable_label(sel, format!("{img_ref} [{st_tag}] — {desc}"))
                                            .clicked()
                                        {
                                            modal.selected_docker_image = (*img_ref).to_string();
                                        }
                                    }
                                    if !docker.host.custom_images.is_empty() {
                                        ui.separator();
                                        ui.label(
                                            RichText::new("ADDED VIA LAB-ING")
                                                .size(9.5)
                                                .strong()
                                                .color(p.fg_dim),
                                        );
                                        for img_ref in &docker.host.custom_images {
                                            let st_tag = if docker.host.has_image(img_ref) { "Ready" } else { "Pull" };
                                            let sel = modal.selected_docker_image == *img_ref;
                                            if ui.selectable_label(sel, format!("{img_ref} [{st_tag}]")).clicked() {
                                                modal.selected_docker_image = img_ref.clone();
                                            }
                                        }
                                    }
                                });

                            let can_op = docker.host.daemon_ready && !docker.image_op.active;
                            if selected_ready {
                                soft_badge(ui, p, "Ready", p.accent);
                            } else if selected_is_default {
                                ui.add_enabled_ui(can_op, |ui| {
                                    if primary_button(ui, p, "Build Default").clicked() {
                                        if let Some(bin) = docker.host.docker_bin.clone() {
                                            if let Err(e) = docker.image_op.start_build_default(
                                                bin,
                                                docker.host.data_dir.clone(),
                                                modal.kind,
                                            ) {
                                                *toast = Some(e);
                                            }
                                        }
                                    }
                                });
                            } else {
                                ui.add_enabled_ui(can_op, |ui| {
                                    if primary_button(ui, p, "Pull").clicked() {
                                        if let Some(bin) = docker.host.docker_bin.clone() {
                                            let target = modal.selected_docker_image.clone();
                                            if let Err(e) = docker.image_op.start_pull(bin, &target, Some(modal.kind)) {
                                                *toast = Some(e);
                                            }
                                        }
                                    }
                                });
                            }
                        });

                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut modal.docker_pull_input)
                                    .hint_text("Pull custom image…")
                                    .desired_width(170.0),
                            );
                            let can_op = docker.host.daemon_ready && !docker.image_op.active;
                            ui.add_enabled_ui(can_op, |ui| {
                                if subtle_button(ui, p, "Pull", false).clicked() {
                                    if let Some(bin) = docker.host.docker_bin.clone() {
                                        let raw = modal.docker_pull_input.clone();
                                        match docker.image_op.start_pull(bin, &raw, Some(modal.kind)) {
                                            Ok(()) => modal.docker_pull_input.clear(),
                                            Err(e) => *toast = Some(e),
                                        }
                                    }
                                }
                                if subtle_button(ui, p, "Upload .tar…", file_picker.active).clicked() {
                                    if let Err(e) = file_picker.open(FilePickerContext::EditEngineDockerTar) {
                                        *toast = Some(e);
                                    }
                                }
                            });
                        });

                        if docker.image_op.active {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(
                                    RichText::new(&docker.image_op.label)
                                        .size(11.0)
                                        .strong()
                                        .color(p.readable_accent(p.info)),
                                );
                            });
                        }
                    });
                    ui.end_row();
                } else {
                    ui.label("QEMU Disk Image:");
                    ui.vertical(|ui| {
                        if matching_imgs.is_empty() {
                            ui.label(
                                RichText::new(format!("No {} image installed yet.", modal.kind.label()))
                                    .size(11.5)
                                    .color(p.readable_accent(p.warn)),
                            );
                        } else {
                            let cur_lbl = matching_imgs
                                .iter()
                                .find(|i| Some(i.path.to_string_lossy().to_string()) == modal.selected_image_path)
                                .map(|i| format!("{} ({} MB)", i.label, i.size_mb))
                                .unwrap_or_else(|| "Choose image…".to_string());
                            egui::ComboBox::from_id_salt("edit_eng_qemu_img")
                                .selected_text(cur_lbl)
                                .width(290.0)
                                .show_ui(ui, |ui| {
                                    for img in &matching_imgs {
                                        let pstr = img.path.to_string_lossy().to_string();
                                        let sel = modal.selected_image_path.as_deref() == Some(pstr.as_str());
                                        if ui
                                            .selectable_label(sel, format!("{} ({} MB)", img.label, img.size_mb))
                                            .clicked()
                                        {
                                            modal.selected_image_path = Some(pstr);
                                            modal.ram_mb = img.recommended_ram_mb.max(256);
                                            modal.cpus = img.recommended_cpus;
                                        }
                                    }
                                });
                        }
                        if subtle_button(ui, p, "Upload / Browse .qcow2…", file_picker.active).clicked() {
                            if let Err(e) = file_picker.open(FilePickerContext::EditEngineQemu) {
                                *toast = Some(e);
                            }
                        }
                    });
                    ui.end_row();
                }

                if !is_builtin_mode {
                    ui.label("RAM (MB):");
                    ui.add(egui::DragValue::new(&mut modal.ram_mb).range(64..=16384).speed(32));
                    ui.end_row();

                    ui.label("vCPUs:");
                    ui.add(egui::DragValue::new(&mut modal.cpus).range(1..=8));
                    ui.end_row();
                }

                if !is_builtin_mode {
                    ui.label("Ports (1–16):");
                    ui.add(egui::DragValue::new(&mut modal.ports).range(1..=16));
                    ui.end_row();
                }

                if !is_builtin_mode && !is_docker_mode {
                    let mut hw = QemuHwEditFields {
                        nic_model: &mut modal.qemu_nic_model,
                        machine: &mut modal.qemu_machine,
                        mgmt_mode: &mut modal.qemu_mgmt_mode,
                        disk_if: &mut modal.qemu_disk_if,
                        cpu_model: &mut modal.qemu_cpu_model,
                        display: &mut modal.qemu_display,
                        iso_path: &mut modal.qemu_iso_path,
                        extra_args: &mut modal.qemu_extra_args,
                        ram_mb: &mut modal.ram_mb,
                        cpus: &mut modal.cpus,
                        ports: &mut modal.ports,
                    };
                    render_qemu_hw_profile_rows(
                        ui,
                        p,
                        "edit_eng",
                        &mut hw,
                        file_picker,
                        FilePickerContext::EditEngineIso,
                        toast,
                    );
                }
            });

            if !is_builtin_mode && !is_docker_mode {
                if let Some(orig) = lab.node(modal.node_id) {
                    let mut preview = orig.clone();
                    preview.qemu_nic_model = modal.qemu_nic_model.clone();
                    preview.qemu_machine = modal.qemu_machine.clone();
                    preview.qemu_mgmt_mode = Some(modal.qemu_mgmt_mode);
                    preview.qemu_oob_mgmt = modal.qemu_mgmt_mode != QemuMgmtNicMode::Disabled;
                    let _ = preview.resize_ports(modal.ports, &[]);
                    let def_nic = modal
                        .selected_image_path
                        .as_deref()
                        .and_then(|ps| {
                            qemu.host
                                .images
                                .iter()
                                .find(|i| i.path.to_string_lossy() == ps)
                                .map(|i| i.nic_model.as_str())
                        })
                        .unwrap_or("virtio-net-pci");
                    let rows = compute_guest_port_mapping(lab, &preview, def_nic);
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("GUEST PORT MAPPING PREVIEW")
                            .size(10.0)
                            .strong()
                            .color(p.fg_dim),
                    );
                    egui::ScrollArea::vertical()
                        .id_salt("edit_eng_port_preview")
                        .max_height(130.0)
                        .show(ui, |ui| {
                            egui::Grid::new("edit_eng_pmap")
                                .striped(true)
                                .spacing([10.0, 2.0])
                                .show(ui, |ui| {
                                    for h in ["PCI", "CANVAS", "GUEST OS", "ROLE"] {
                                        ui.label(RichText::new(h).size(9.5).strong().color(p.fg_dim));
                                    }
                                    ui.end_row();
                                    for row in rows {
                                        ui.label(RichText::new(format!("#{}", row.pci_index)).monospace().size(10.5));
                                        ui.label(RichText::new(&row.canvas_port).monospace().size(10.5));
                                        ui.label(
                                            RichText::new(&row.guest_name)
                                                .monospace()
                                                .strong()
                                                .size(10.5)
                                                .color(if row.is_mgmt {
                                                    p.readable_accent(p.warn)
                                                } else if row.is_wan_slirp {
                                                    p.readable_accent(p.info)
                                                } else {
                                                    p.readable_accent(p.primary)
                                                }),
                                        );
                                        ui.label(RichText::new(&row.role).size(10.5).color(p.fg_muted));
                                        ui.end_row();
                                    }
                                });
                        });
                }
            }

            ui.add_space(12.0);
            let can_apply = if is_builtin_mode {
                true
            } else if is_docker_mode {
                validate_docker_image_ref(&modal.selected_docker_image).is_ok()
            } else {
                modal.selected_image_path.is_some()
            };
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        can_apply,
                        egui::Button::new(RichText::new("Apply Changes").color(p.primary_fg).strong())
                            .fill(p.primary)
                            .corner_radius(CornerRadius::same(7)),
                    )
                    .clicked()
                {
                    if is_builtin_mode {
                        applied = Some(AppliedEngineChange {
                            node_id: modal.node_id,
                            engine_mode: DeviceEngineMode::BuiltIn,
                            vm_image_path: None,
                            vm_image_label: None,
                            docker_image: None,
                            os_version: modal.kind.label().to_string(),
                            ports: modal.ports.clamp(1, 16),
                            ram_mb: 0,
                            cpus: 1,
                            qemu_nic_model: None,
                            qemu_machine: None,
                            qemu_mgmt_mode: QemuMgmtNicMode::Trailing,
                            qemu_disk_if: None,
                            qemu_cpu_model: None,
                            qemu_display: None,
                            qemu_iso_path: None,
                            qemu_extra_args: String::new(),
                        });
                    } else if is_docker_mode {
                        if let Ok(dk) = validate_docker_image_ref(&modal.selected_docker_image) {
                            applied = Some(AppliedEngineChange {
                                node_id: modal.node_id,
                                engine_mode: DeviceEngineMode::Docker,
                                vm_image_path: None,
                                vm_image_label: Some(format!("Docker · {dk}")),
                                docker_image: Some(dk.clone()),
                                os_version: dk,
                                ports: modal.ports.clamp(1, 16),
                                ram_mb: modal.ram_mb.max(64),
                                cpus: modal.cpus.max(1),
                                qemu_nic_model: None,
                                qemu_machine: None,
                                qemu_mgmt_mode: QemuMgmtNicMode::Trailing,
                                qemu_disk_if: None,
                                qemu_cpu_model: None,
                                qemu_display: None,
                                qemu_iso_path: None,
                                qemu_extra_args: String::new(),
                            });
                        }
                    } else if let Some(pstr) = &modal.selected_image_path {
                        let img = qemu
                            .host
                            .images
                            .iter()
                            .find(|i| i.path.to_string_lossy() == *pstr);
                        applied = Some(AppliedEngineChange {
                            node_id: modal.node_id,
                            engine_mode: DeviceEngineMode::RealQemu,
                            vm_image_path: Some(pstr.clone()),
                            vm_image_label: img.map(|i| i.label.clone()),
                            docker_image: None,
                            os_version: img
                                .map(|i| i.version.clone())
                                .unwrap_or_else(|| "QEMU".to_string()),
                            ports: modal.ports.clamp(1, 16),
                            ram_mb: modal.ram_mb.max(128),
                            cpus: modal.cpus.max(1),
                            qemu_nic_model: modal.qemu_nic_model.clone(),
                            qemu_machine: modal.qemu_machine.clone(),
                            qemu_mgmt_mode: modal.qemu_mgmt_mode,
                            qemu_disk_if: modal.qemu_disk_if.clone(),
                            qemu_cpu_model: modal.qemu_cpu_model.clone(),
                            qemu_display: modal.qemu_display.clone(),
                            qemu_iso_path: (!modal.qemu_iso_path.trim().is_empty())
                                .then(|| modal.qemu_iso_path.trim().to_string()),
                            qemu_extra_args: modal.qemu_extra_args.trim().to_string(),
                        });
                    }
                    modal.open = false;
                }
                if ui.button("Cancel").clicked() {
                    modal.open = false;
                }
            });
        });

    if !is_open {
        modal.open = false;
    }
    applied
}

struct QemuHwEditFields<'a> {
    nic_model: &'a mut Option<String>,
    machine: &'a mut Option<String>,
    mgmt_mode: &'a mut QemuMgmtNicMode,
    disk_if: &'a mut Option<String>,
    cpu_model: &'a mut Option<String>,
    display: &'a mut Option<String>,
    iso_path: &'a mut String,
    extra_args: &'a mut String,
    ram_mb: &'a mut u32,
    cpus: &'a mut u8,
    ports: &'a mut usize,
}

/// Shared QEMU hardware profile rows (Vendor Presets, NIC Mapping, NIC Driver, Disk Bus,
/// Chipset, CPU Model, Display/VNC, Boot ISO, Extra CLI Args) for Add/Edit modals.
fn render_qemu_hw_profile_rows(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    id_prefix: &str,
    hw: &mut QemuHwEditFields<'_>,
    file_picker: &mut AsyncFilePicker,
    iso_picker_ctx: FilePickerContext,
    toast: &mut Option<String>,
) {
    field_label(ui, p, UiIcon::Sliders, "HW Preset");
    // Fixed rows of four instead of a wrapping row: a wrapped row inside a grid cell does not
    // report its real height, so the second line used to overlap the next row.
    ui.vertical(|ui| {
        for row in QemuHardwarePreset::ALL.chunks(4) {
            ui.horizontal(|ui| {
                for preset in row {
                    let spec = preset.spec();
                    if subtle_button(ui, p, spec.short_label, false).clicked() {
                        *hw.nic_model = Some(spec.nic_model.to_string());
                        *hw.disk_if = Some(spec.disk_if.to_string());
                        *hw.machine = spec.machine.map(ToString::to_string);
                        *hw.cpu_model = spec.cpu_model.map(ToString::to_string);
                        *hw.display = spec.display.map(ToString::to_string);
                        *hw.mgmt_mode = spec.mgmt_mode;
                        *hw.ram_mb = spec.ram_mb;
                        *hw.cpus = spec.cpus;
                        *hw.ports = spec.ports.max(*hw.ports);
                        *toast = Some(format!("Applied {} QEMU hardware preset", spec.short_label));
                    }
                }
            });
        }
    });
    ui.end_row();

    field_label(ui, p, UiIcon::Route, "NIC Mapping");
    egui::ComboBox::from_id_salt(format!("{id_prefix}_qemu_mgmt"))
        .selected_text(hw.mgmt_mode.label())
        .width(270.0)
        .show_ui(ui, |ui| {
            for mode in [
                QemuMgmtNicMode::Trailing,
                QemuMgmtNicMode::Disabled,
                QemuMgmtNicMode::Leading,
            ] {
                ui.selectable_value(hw.mgmt_mode, mode, mode.label());
            }
        });
    ui.end_row();

    field_label(ui, p, UiIcon::Cable, "NIC Driver");
    let nic_lbl = match hw.nic_model.as_deref() {
        Some("virtio-net-pci") => "virtio-net-pci (Fast)",
        Some("e1000") => "e1000 (Intel GbE)",
        Some("vmxnet3") => "vmxnet3 (VMware)",
        Some("rtl8139") => "rtl8139 (Legacy)",
        _ => "Auto (Image Default)",
    };
    egui::ComboBox::from_id_salt(format!("{id_prefix}_qemu_nic"))
        .selected_text(nic_lbl)
        .width(270.0)
        .show_ui(ui, |ui| {
            ui.selectable_value(hw.nic_model, None, "Auto (Image Default)");
            ui.selectable_value(hw.nic_model, Some("virtio-net-pci".to_string()), "virtio-net-pci (Fast)");
            ui.selectable_value(hw.nic_model, Some("e1000".to_string()), "e1000 (Intel GbE)");
            ui.selectable_value(hw.nic_model, Some("vmxnet3".to_string()), "vmxnet3 (VMware)");
            ui.selectable_value(hw.nic_model, Some("rtl8139".to_string()), "rtl8139 (Legacy)");
        });
    ui.end_row();

    field_label(ui, p, UiIcon::Save, "Disk Bus");
    let disk_lbl = match hw.disk_if.as_deref() {
        Some("virtio") => "virtio (Fast Paravirt)",
        Some("ide") => "ide (Legacy / vEOS)",
        Some("sata") => "sata (AHCI / FreeBSD)",
        Some("scsi") => "scsi",
        _ => "Auto (Image Default)",
    };
    egui::ComboBox::from_id_salt(format!("{id_prefix}_qemu_disk"))
        .selected_text(disk_lbl)
        .width(270.0)
        .show_ui(ui, |ui| {
            ui.selectable_value(hw.disk_if, None, "Auto (Image Default)");
            ui.selectable_value(hw.disk_if, Some("virtio".to_string()), "virtio (Fast Paravirt)");
            ui.selectable_value(hw.disk_if, Some("ide".to_string()), "ide (Legacy / vEOS)");
            ui.selectable_value(hw.disk_if, Some("sata".to_string()), "sata (AHCI / FreeBSD)");
            ui.selectable_value(hw.disk_if, Some("scsi".to_string()), "scsi");
        });
    ui.end_row();

    field_label(ui, p, UiIcon::Cpu, "Chipset / PCI");
    let mach_lbl = match hw.machine.as_deref() {
        Some("pc") => "pc (i440FX Legacy)",
        Some("q35") => "q35 (PCIe, up to 16 NICs)",
        _ => "Auto (pc <=6p, q35 >6p)",
    };
    egui::ComboBox::from_id_salt(format!("{id_prefix}_qemu_mach"))
        .selected_text(mach_lbl)
        .width(270.0)
        .show_ui(ui, |ui| {
            ui.selectable_value(hw.machine, None, "Auto (pc <=6p, q35 >6p)");
            ui.selectable_value(hw.machine, Some("pc".to_string()), "pc (i440FX Legacy)");
            ui.selectable_value(hw.machine, Some("q35".to_string()), "q35 (PCIe, up to 16 NICs)");
        });
    ui.end_row();

    field_label(ui, p, UiIcon::Gauge, "CPU Model");
    let cpu_lbl = match hw.cpu_model.as_deref() {
        Some("host") => "host (Passthrough / KVM)",
        Some("qemu64") => "qemu64 (Compatible)",
        Some("max") => "max",
        Some("Westmere") => "Westmere (Cisco IOSv)",
        Some("SandyBridge") => "SandyBridge",
        _ => "Auto (host on KVM)",
    };
    egui::ComboBox::from_id_salt(format!("{id_prefix}_qemu_cpu"))
        .selected_text(cpu_lbl)
        .width(270.0)
        .show_ui(ui, |ui| {
            ui.selectable_value(hw.cpu_model, None, "Auto (host on KVM)");
            ui.selectable_value(hw.cpu_model, Some("host".to_string()), "host (Passthrough / KVM)");
            ui.selectable_value(hw.cpu_model, Some("qemu64".to_string()), "qemu64 (Compatible)");
            ui.selectable_value(hw.cpu_model, Some("max".to_string()), "max");
            ui.selectable_value(hw.cpu_model, Some("Westmere".to_string()), "Westmere (Cisco IOSv)");
            ui.selectable_value(hw.cpu_model, Some("SandyBridge".to_string()), "SandyBridge");
        });
    ui.end_row();

    field_label(ui, p, UiIcon::Monitor, "Display / Console");
    let disp_lbl = match hw.display.as_deref() {
        Some("serial") => "Serial Only (Headless)",
        Some("vnc-virtio") => "VNC VirtIO VGA (GUI)",
        Some("vnc-std") => "VNC Std VGA (BIOS / ISO)",
        _ => "Auto (Image Default)",
    };
    egui::ComboBox::from_id_salt(format!("{id_prefix}_qemu_disp"))
        .selected_text(disp_lbl)
        .width(270.0)
        .show_ui(ui, |ui| {
            ui.selectable_value(hw.display, None, "Auto (Image Default)");
            ui.selectable_value(hw.display, Some("serial".to_string()), "Serial Only (Headless)");
            ui.selectable_value(hw.display, Some("vnc-virtio".to_string()), "VNC VirtIO VGA (GUI)");
            ui.selectable_value(hw.display, Some("vnc-std".to_string()), "VNC Std VGA (BIOS / ISO)");
        });
    ui.end_row();

    field_label(ui, p, UiIcon::FileText, "Boot ISO");
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(hw.iso_path)
                .hint_text("Optional installer .iso…")
                .desired_width(160.0),
        );
        if subtle_button(ui, p, "Browse…", file_picker.active).clicked() {
            if let Err(e) = file_picker.open(iso_picker_ctx) {
                *toast = Some(e);
            }
        }
        if !hw.iso_path.is_empty() && ui.small_button("Clear").clicked() {
            hw.iso_path.clear();
        }
    });
    ui.end_row();

    field_label(ui, p, UiIcon::Terminal, "Extra QEMU Args");
    ui.add(
        egui::TextEdit::singleline(hw.extra_args)
            .font(egui::TextStyle::Monospace)
            .hint_text("e.g. -rtc base=utc")
            .desired_width(270.0),
    );
    ui.end_row();
}

#[cfg(test)]
mod add_device_dialog_tests {
    use super::*;
    use crate::ui::test_support::run_frames;

    #[test]
    fn add_device_dialog_fits_the_window_for_every_device_type_and_engine() {
        let p = ThemePalette::for_mode(ThemeMode::Night);
        let mut qemu = QemuRuntimeManager::new();
        let mut docker = DockerRuntimeManager::new(std::env::temp_dir().join("labing-add-dialog-test"));
        let mut picker = AsyncFilePicker::default();
        let kinds = [
            NodeKind::Router,
            NodeKind::Switch,
            NodeKind::Hub,
            NodeKind::Server,
            NodeKind::Pc,
            NodeKind::Printer,
            NodeKind::Olt,
            NodeKind::Proxmox,
            NodeKind::WifiAp,
        ];
        for mode in [LabMode::Simulation, LabMode::RealQemu] {
            let mut lab = Lab::empty("a".into(), "Add".into(), String::new());
            lab.mode = mode;
            for kind in kinds {
                for engine in [DeviceEngineMode::BuiltIn, DeviceEngineMode::Docker, DeviceEngineMode::RealQemu] {
                    for (w, h) in [(1280.0, 420.0), (1280.0, 720.0), (1920.0, 1080.0)] {
                        let mut modal = AddNodeModalState::default();
                        modal.open = true;
                        modal.kind = kind;
                        modal.engine_mode = engine;
                        modal.count = 3;
                        let mut toast = None;
                        let used = run_frames(w, h, 3, |ctx| {
                            render_add_node_modal(ctx, &p, &mut lab, &mut qemu, &mut docker, &mut modal, &mut picker, &mut toast);
                        });
                        assert!(modal.open, "{kind:?}/{engine:?} must stay open");
                        assert!(
                            used.height() <= h + 1.0,
                            "Add Device dialog is {}px tall for {kind:?}/{engine:?} in a {h}px window",
                            used.height()
                        );
                    }
                }
            }
        }
    }
}
