//! Device Images & Host Hypervisor / Docker runtime management page.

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
};
#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use egui::{Align2, Color32, CornerRadius, Margin, RichText, Stroke};

/// Renders the Device Images & Host Runtime page organized into calm, focused tabs.
pub fn render_images_page(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    qemu: &mut QemuRuntimeManager,
    docker: &mut DockerRuntimeManager,
    custom_img: &mut CustomImageInputState,
    file_picker: &mut AsyncFilePicker,
    toast: &mut Option<String>,
) {
    let hypervisor_val = if qemu.host.qemu_bin.is_none() {
        "Not Found"
    } else if qemu.host.kvm_available {
        "KVM Ready"
    } else {
        "TCG Mode"
    };
    let hypervisor_col = if qemu.host.qemu_bin.is_none() {
        p.danger
    } else if qemu.host.kvm_available {
        p.accent
    } else {
        p.warn
    };
    let docker_val = if docker.host.daemon_ready { "Ready" } else { "Offline" };
    let docker_col = if docker.host.daemon_ready { p.accent } else { p.danger };
    let active_total = qemu.running_count() + docker.running_count();
    let built_templates = default_docker_profiles()
        .iter()
        .filter(|prof| docker.host.has_image(prof.image_tag))
        .count();

    page_scroll_container(ui, "images_page_scroll", |ui| {
        page_header(
            ui,
            p,
            "Device Images & Runtimes",
            "Manage QEMU VM disk images, lightweight Docker device templates, and host virtualization.",
            |ui| {
                if action_button(ui, p, "Refresh Status", BtnKind::Neutral, false).clicked() {
                    docker.host.refresh();
                    *toast = Some("Refreshed host Docker & runtime status".to_string());
                }
            },
        );

        ui.columns(4, |cols| {
            stat_tile(
                &mut cols[0],
                p,
                "HYPERVISOR",
                hypervisor_val,
                Some(&qemu.host.qemu_version),
                hypervisor_col,
            );
            stat_tile(
                &mut cols[1],
                p,
                "VM DISK IMAGES",
                &qemu.host.images.len().to_string(),
                Some("Detected .qcow2 / .img"),
                p.violet,
            );
            stat_tile(
                &mut cols[2],
                p,
                "DOCKER ENGINE",
                docker_val,
                Some(&format!("{built_templates}/{} default templates", default_docker_profiles().len())),
                docker_col,
            );
            stat_tile(
                &mut cols[3],
                p,
                "ACTIVE RUNTIMES",
                &active_total.to_string(),
                Some(&format!("{} VM · {} Docker", qemu.running_count(), docker.running_count())),
                p.info,
            );
        });
        ui.add_space(SP_M);

        // Keep live Docker pull/build progress visible across all tabs
        if docker.image_op.active {
            egui::Frame::new()
                .fill(p.term_bg)
                .stroke(Stroke::new(1.0_f32, p.info))
                .corner_radius(CornerRadius::same(9))
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(
                            RichText::new(&docker.image_op.label)
                                .strong()
                                .color(p.readable_accent(p.info)),
                        );
                    });
                    ui.add_space(SP_XS);
                    for line in docker.image_op.recent_logs().iter().rev().take(4).rev() {
                        ui.label(RichText::new(line).monospace().size(11.0).color(p.term_fg));
                    }
                });
            ui.add_space(SP_M);
        }

        segmented_tabs(
            ui,
            p,
            &mut custom_img.tab,
            &[
                (ImagesTab::VmDisks, "VM Disk Images (QEMU)"),
                (ImagesTab::Docker, "Docker Templates & Registry"),
                (ImagesTab::HostRuntime, "Host Runtime Details"),
            ],
        );
        ui.add_space(SP_M);

        match custom_img.tab {
            ImagesTab::VmDisks => {
                page_section_card(
                    ui,
                    p,
                    "Add VM Disk Image (.qcow2 / .img)",
                    Some("Register a ready-to-boot .qcow2 / .img / .vmdk disk. For installer .iso files, create a Blank .qcow2 below and attach the .iso in the node's Installer ISO field."),
                    |_| {},
                    |ui| {
                        ui.horizontal_wrapped(|ui| {
                            let display_path = if file_picker.active {
                                "Opening file browser...".to_string()
                            } else if custom_img.path.trim().is_empty() {
                                "Click here to choose a .qcow2 / .img file...".to_string()
                            } else {
                                custom_img.path.clone()
                            };

                            let picker_btn = egui::Button::new(
                                RichText::new(display_path)
                                    .size(12.0)
                                    .color(if custom_img.path.is_empty() { p.fg_dim } else { p.fg }),
                            )
                            .fill(p.surface_2)
                            .stroke(Stroke::new(1.0_f32, p.border_strong))
                            .corner_radius(CornerRadius::same(7))
                            .min_size(egui::vec2(340.0, 28.0));

                            if ui.add(picker_btn).on_hover_text("Click to open file chooser").clicked() {
                                if let Err(e) = file_picker.open(FilePickerContext::ImagesPage) {
                                    *toast = Some(e);
                                }
                            }

                            if action_button(ui, p, "Browse...", BtnKind::Neutral, false).clicked() {
                                if let Err(e) = file_picker.open(FilePickerContext::ImagesPage) {
                                    *toast = Some(e);
                                }
                            }

                            egui::ComboBox::from_id_salt("custom_img_kind")
                                .selected_text(custom_img.kind.label())
                                .show_ui(ui, |ui| {
                                    for &k in &[
                                        NodeKind::Router,
                                        NodeKind::Switch,
                                        NodeKind::Firewall,
                                        NodeKind::WifiAp,
                                        NodeKind::Server,
                                        NodeKind::Proxmox,
                                        NodeKind::Pc,
                                        NodeKind::Printer,
                                        NodeKind::Nas,
                                        NodeKind::IpCamera,
                                        NodeKind::IpPhone,
                                        NodeKind::Fingerprint,
                                    ] {
                                        ui.selectable_value(&mut custom_img.kind, k, k.label());
                                    }
                                });

                            if primary_button(ui, p, "+ Add Image").clicked() {
                                if custom_img.path.trim().is_empty() {
                                    if let Err(e) = file_picker.open(FilePickerContext::ImagesPage) {
                                        *toast = Some(e);
                                    }
                                } else {
                                    match qemu.host.add_custom_image(&custom_img.path, custom_img.kind) {
                                        Ok(added) => {
                                            custom_img.path.clear();
                                            *toast = Some(format!("Added '{}' ({})", added.label, added.kind.label()));
                                        }
                                        Err(e) => *toast = Some(e),
                                    }
                                }
                            }
                        });
                    },
                );

                ui.add_space(SP_M);

                let img_count = qemu.host.images.len();
                page_section_card(
                    ui,
                    p,
                    "Installed VM Disk Images",
                    Some("Images available immediately when adding Real QEMU nodes on the canvas."),
                    |ui| {
                        soft_badge(ui, p, &format!("{img_count} image(s)"), p.violet);
                    },
                    |ui| {
                        if qemu.host.images.is_empty() {
                            empty_hint(
                                ui,
                                p,
                                "No VM disk images registered yet",
                                "Use 'Browse...' above to add a .qcow2 or .img disk image (RouterOS CHR, OpenWrt, Ubuntu, etc.).",
                            );
                        } else {
                            let mut remove_req: Option<(String, bool)> = None;
                            egui::Grid::new("qemu_real_images_tbl")
                                .striped(true)
                                .spacing([18.0, 8.0])
                                .show(ui, |ui| {
                                    table_header_row(
                                        ui,
                                        p,
                                        &["Icon", "Image", "Category", "Included Tools", "Default Specs", "Size", "Action"],
                                    );
                                    for img in &qemu.host.images {
                                        let (r, _) = ui.allocate_exact_size(egui::vec2(36.0, 26.0), egui::Sense::hover());
                                        draw_device_symbol(ui.painter(), img.kind, r, p);
                                        ui.label(RichText::new(&img.label).strong().color(p.fg));
                                        soft_badge(ui, p, img.kind.label(), p.primary);
                                        let tools_note = match img.kind {
                                            NodeKind::WifiAp => "RF Heatmap · Walls · Antenna & TX Power",
                                            NodeKind::Pc => "Desktop GUI · Nmap Scanner · Live RF",
                                            NodeKind::Router => "Terminal · WinBox · SSH · Nmap Scanner",
                                            NodeKind::Firewall => "Terminal · Web UI · Nmap Firewall Probe",
                                            NodeKind::Server => "Terminal · SSH · Nmap Scanner",
                                            NodeKind::Proxmox => "Proxmox UI (:8006) · KVM VMs · LXC · vmbr",
                                            NodeKind::Switch => "Terminal · L2 Switching · Packet Capture",
                                            _ => "Terminal · Network Lab",
                                        };
                                        ui.label(RichText::new(tools_note).size(11.5).color(p.fg_muted));
                                        ui.label(
                                            RichText::new(format!("{} MB · {} vCPU", img.recommended_ram_mb, img.recommended_cpus))
                                                .monospace()
                                                .size(11.5)
                                                .color(p.fg_dim),
                                        );
                                        ui.label(RichText::new(format!("{} MB", img.size_mb)).monospace().size(11.5));
                                        if qemu.host.is_managed_local_image(&img.path) {
                                            if action_button(ui, p, "Delete", BtnKind::Danger, false)
                                                .on_hover_text("Delete this .qcow2 file from ~/.local/share/lab-ing/images/")
                                                .clicked()
                                            {
                                                remove_req = Some((img.id.clone(), true));
                                            }
                                        } else if qemu.host.can_remove_image(img) {
                                            if action_button(ui, p, "Remove", BtnKind::Ghost, false)
                                                .on_hover_text("Remove from list (keeps original file on disk)")
                                                .clicked()
                                            {
                                                remove_req = Some((img.id.clone(), false));
                                            }
                                        } else {
                                            ui.label(RichText::new("Host lib").size(11.0).color(p.fg_dim));
                                        }
                                        ui.end_row();
                                    }
                                });
                            if let Some((img_id, del_file)) = remove_req {
                                match qemu.host.remove_image(&img_id, del_file) {
                                    Ok(msg) => *toast = Some(msg),
                                    Err(err) => *toast = Some(err),
                                }
                            }
                        }
                    },
                );

                ui.add_space(SP_M);
                page_section_card(
                    ui,
                    p,
                    "Create Blank Disk (.qcow2)",
                    Some("Create a thin-provisioned empty disk (starts ~200 KB on host) for fresh ISO installations like Proxmox VE, VyOS, OPNsense, or Alpine."),
                    |_| {},
                    |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label("Name:");
                            ui.add(
                                egui::TextEdit::singleline(&mut custom_img.blank_disk_name)
                                    .hint_text("e.g. proxmox-ve-32g")
                                    .desired_width(175.0),
                            );
                            ui.label("Size (GB):");
                            ui.add(egui::DragValue::new(&mut custom_img.blank_disk_size_gb).range(1..=512));
                            for (lbl, sz) in [("8G", 8u32), ("16G", 16), ("32G Proxmox", 32), ("64G", 64)] {
                                if subtle_button(ui, p, lbl, custom_img.blank_disk_size_gb == sz).clicked() {
                                    custom_img.blank_disk_size_gb = sz;
                                    if sz == 32 && custom_img.blank_disk_name.trim().is_empty() {
                                        custom_img.blank_disk_name = "proxmox-ve-32g".to_string();
                                        custom_img.blank_disk_kind = NodeKind::Server;
                                    }
                                }
                            }
                            egui::ComboBox::from_id_salt("blank_disk_kind")
                                .selected_text(custom_img.blank_disk_kind.label())
                                .show_ui(ui, |ui| {
                                    for &k in &[
                                        NodeKind::Server,
                                        NodeKind::Proxmox,
                                        NodeKind::Router,
                                        NodeKind::Switch,
                                        NodeKind::Firewall,
                                        NodeKind::Pc,
                                        NodeKind::Nas,
                                    ] {
                                        ui.selectable_value(&mut custom_img.blank_disk_kind, k, k.label());
                                    }
                                });
                            if primary_button(ui, p, "+ Create Blank .qcow2").clicked() {
                                match qemu.host.create_blank_qcow2(
                                    &custom_img.blank_disk_name,
                                    custom_img.blank_disk_size_gb,
                                    custom_img.blank_disk_kind,
                                ) {
                                    Ok(added) => {
                                        *toast = Some(format!(
                                            "Created {} GB blank disk '{}' ({})",
                                            custom_img.blank_disk_size_gb,
                                            added.label,
                                            added.kind.label()
                                        ));
                                        custom_img.blank_disk_name.clear();
                                    }
                                    Err(e) => *toast = Some(e),
                                }
                            }
                        });
                    },
                );

                ui.add_space(SP_M);
                page_section_card(
                    ui,
                    p,
                    "Free Network OS Downloads (QEMU / ISO)",
                    Some("Official download pages. Register .qcow2/.img/.vmdk disks above; attach .iso installers in Add Device or Inspector → Hardware / Engine → Installer ISO."),
                    |_| {},
                    |ui| {
                        let links: &[(&str, &str, &str)] = &[
                            ("Proxmox VE ISO (Free Hypervisor)", "Full Debian KVM/LXC hypervisor with HTTPS :8006 Web UI (install to 32G blank .qcow2)", "https://www.proxmox.com/en/downloads/proxmox-virtual-environment/iso"),
                            ("VyOS Rolling (Free ISO/QEMU)", "JunOS-style BGP/OSPF/WireGuard router (~450 MB, no account)", "https://github.com/vyos/vyos-rolling-nightly-builds/releases"),
                            ("Alpine Linux Virtual (Free, ~60 MB)", "Ultra-lightweight router/server — ideal for FRRouting ('apk add frr')", "https://alpinelinux.org/downloads/"),
                            ("Arista vEOS / cEOS (Free Account)", "Enterprise EOS switch (vEOS QEMU needs Aboot ISO; cEOS uses Docker .tar)", "https://www.arista.com/en/support/software-download"),
                            ("MikroTik RouterOS CHR (Free Tier)", "Ready-to-boot .img/.qcow2 cloud hosted router", "https://mikrotik.com/download"),
                            ("OpenWrt x86/64 (Free)", "Lightweight Linux router & Wi-Fi AP image", "https://downloads.openwrt.org/"),
                            ("OPNsense Firewall (Free)", "Enterprise FreeBSD firewall with Web GUI", "https://opnsense.org/download/"),
                        ];
                        egui::Grid::new("free_netos_downloads_grid")
                            .striped(true)
                            .spacing([14.0, 6.0])
                            .show(ui, |ui| {
                                for (title, desc, url) in links {
                                    ui.label(RichText::new(*title).strong().size(12.0).color(p.fg));
                                    ui.label(RichText::new(*desc).size(11.5).color(p.fg_muted));
                                    if subtle_button(ui, p, "Open Download…", false)
                                        .on_hover_text(*url)
                                        .clicked()
                                    {
                                        ui.ctx().open_url(egui::OpenUrl::new_tab(*url));
                                        *toast = Some(format!("Opened {url}"));
                                    }
                                    ui.end_row();
                                }
                            });
                    },
                );

                ui.add_space(SP_M);
                notice_banner(
                    ui,
                    p,
                    "Built-in zero-image devices (ready out of the box): Virtual Switch, Office IT (Printer, NAS, CCTV, IP Phone, Attendance), and FTTH Optical (OLT + GPON CLI, Splitter, ONU, OTDR).",
                    p.info,
                );
            }
            ImagesTab::Docker => {
                if let Some(err) = &docker.host.daemon_error {
                    notice_banner(ui, p, err, p.warn);
                    ui.add_space(SP_M);
                }

                page_section_card(
                    ui,
                    p,
                    "Built-in Realistic Lab-ing Docker Templates",
                    Some("Alpine-based lightweight containers preconfigured with real network services (JetDirect/CUPS, Samba/WebDAV, Nginx/SSH, Workstation)."),
                    |ui| {
                        soft_badge(ui, p, &docker.host.version_label, docker_col);
                    },
                    |ui| {
                        egui::Grid::new("docker_default_templates_tbl")
                            .striped(true)
                            .spacing([18.0, 8.0])
                            .show(ui, |ui| {
                                table_header_row(
                                    ui,
                                    p,
                                    &["Device", "Image Tag", "Real Services Inside", "Status", "Action"],
                                );
                                for prof in default_docker_profiles() {
                                    let installed = docker.host.has_image(prof.image_tag);
                                    ui.label(RichText::new(prof.kind.label()).strong().color(p.fg))
                                        .on_hover_text(prof.display_name);
                                    ui.label(
                                        RichText::new(prof.image_tag)
                                            .monospace()
                                            .color(p.readable_accent(p.primary)),
                                    );
                                    ui.label(RichText::new(prof.short_desc).size(11.5).color(p.fg_muted));
                                    if installed {
                                        status_dot_pill(ui, p, "Ready", p.accent, true);
                                    } else {
                                        status_dot_pill(ui, p, "Not Built", p.warn, false);
                                    }
                                    let btn_lbl = if installed { "Rebuild" } else { "Build Default" };
                                    let can_build = docker.host.daemon_ready && !docker.image_op.active;
                                    ui.add_enabled_ui(can_build, |ui| {
                                        let kind = if installed { BtnKind::Ghost } else { BtnKind::Primary };
                                        if action_button(ui, p, btn_lbl, kind, false).clicked() {
                                            if let Some(bin) = docker.host.docker_bin.clone() {
                                                if let Err(e) = docker.image_op.start_build_default(
                                                    bin,
                                                    docker.host.data_dir.clone(),
                                                    prof.kind,
                                                ) {
                                                    *toast = Some(e);
                                                }
                                            }
                                        }
                                    });
                                    ui.end_row();
                                }
                            });
                    },
                );

                ui.add_space(SP_M);

                page_section_card(
                    ui,
                    p,
                    "Pull from Registry or Import Local .tar",
                    Some("Pull any container image from Docker Hub or load an offline saved archive."),
                    |_| {},
                    |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut custom_img.docker_pull_ref)
                                    .hint_text("e.g. nginx:alpine, ubuntu:24.04, frrouting/frr:latest")
                                    .desired_width(340.0),
                            );
                            let can_op = docker.host.daemon_ready && !docker.image_op.active;
                            ui.add_enabled_ui(can_op, |ui| {
                                if primary_button(ui, p, "Pull Image").clicked() {
                                    if let Some(bin) = docker.host.docker_bin.clone() {
                                        let ref_str = custom_img.docker_pull_ref.clone();
                                        match docker.image_op.start_pull(bin, &ref_str, None) {
                                            Ok(()) => custom_img.docker_pull_ref.clear(),
                                            Err(e) => *toast = Some(e),
                                        }
                                    }
                                }
                                if action_button(ui, p, "Upload / Import .tar...", BtnKind::Neutral, false).clicked() {
                                    if let Err(e) = file_picker.open(FilePickerContext::DockerTarImagesPage) {
                                        *toast = Some(e);
                                    }
                                }
                            });
                        });
                    },
                );

                ui.add_space(SP_M);

                page_section_card(
                    ui,
                    p,
                    "Suggested Lab Images",
                    Some("Curated networking and server containers relevant to lab topologies."),
                    |_| {},
                    |ui| {
                        let suggested_all: &[(&str, &str)] = &[
                            ("nginx:alpine", "Web Server (Nginx, ~43 MB)"),
                            ("frrouting/frr:latest", "FRRouting (OSPF / BGP / RIP)"),
                            ("dperson/samba:latest", "Upstream Samba File Server"),
                            ("nicolaka/netshoot:latest", "Netshoot Network Troubleshooting"),
                            ("alpine:latest", "Minimal Alpine Linux (~8 MB)"),
                            ("ubuntu:24.04", "Ubuntu 24.04 LTS Base (~78 MB)"),
                        ];
                        let can_pull = docker.host.daemon_ready && !docker.image_op.active;
                        egui::Grid::new("suggested_docker_imgs_tbl")
                            .striped(true)
                            .spacing([20.0, 7.0])
                            .show(ui, |ui| {
                                table_header_row(ui, p, &["Image", "Description", "Status", "Action"]);
                                for (img_ref, desc) in suggested_all {
                                    let ready = docker.host.has_image(img_ref);
                                    ui.label(RichText::new(*img_ref).monospace().size(12.0).color(p.fg));
                                    ui.label(RichText::new(*desc).size(11.5).color(p.fg_muted));
                                    if ready {
                                        status_dot_pill(ui, p, "Ready", p.accent, true);
                                        ui.label(RichText::new("Installed").size(11.5).color(p.fg_dim));
                                    } else {
                                        status_dot_pill(ui, p, "Not Pulled", p.fg_dim, false);
                                        ui.add_enabled_ui(can_pull, |ui| {
                                            if action_button(ui, p, "Pull", BtnKind::Neutral, false).clicked() {
                                                if let Some(bin) = docker.host.docker_bin.clone() {
                                                    if let Err(e) = docker.image_op.start_pull(bin, img_ref, None) {
                                                        *toast = Some(e);
                                                    }
                                                }
                                            }
                                        });
                                    }
                                    ui.end_row();
                                }
                                for custom_ref in &docker.host.custom_images {
                                    if suggested_all.iter().any(|(s, _)| *s == custom_ref.as_str()) {
                                        continue;
                                    }
                                    let ready = docker.host.has_image(custom_ref);
                                    ui.label(RichText::new(custom_ref).monospace().size(12.0).color(p.fg));
                                    ui.label(RichText::new("Added via Lab-ing").size(11.5).color(p.fg_muted));
                                    if ready {
                                        status_dot_pill(ui, p, "Ready", p.accent, true);
                                    } else {
                                        status_dot_pill(ui, p, "Missing", p.warn, true);
                                    }
                                    ui.label(RichText::new("—").color(p.fg_dim));
                                    ui.end_row();
                                }
                            });
                    },
                );
            }
            ImagesTab::HostRuntime => {
                let overlays_dir = qemu.host.data_dir.join("vms").display().to_string();
                let term_name = qemu.host.detected_terminal.as_deref().unwrap_or("Not detected");
                let vnc_name = qemu.host.detected_vnc_viewer.as_deref().unwrap_or("Not detected");

                ui.columns(2, |cols| {
                    page_section_card(
                        &mut cols[0],
                        p,
                        "QEMU / KVM Hypervisor",
                        Some("Detected virtualization capabilities on this machine."),
                        |ui| {
                            status_dot_pill(ui, p, hypervisor_val, hypervisor_col, qemu.host.qemu_bin.is_some());
                        },
                        |ui| {
                            kv_grid(ui, "host_qemu_kv", |ui| {
                                kv_row(ui, p, "Version", RichText::new(&qemu.host.qemu_version).size(12.0).color(p.fg));
                                kv_row(
                                    ui,
                                    p,
                                    "Acceleration",
                                    RichText::new(qemu.host.accel_label())
                                        .monospace()
                                        .strong()
                                        .color(p.readable_accent(hypervisor_col)),
                                );
                                kv_row(
                                    ui,
                                    p,
                                    "Nested KVM",
                                    RichText::new(if qemu.host.nested_kvm_enabled {
                                        "Enabled (Proxmox nested VMs ready)"
                                    } else {
                                        "Off (LXC works; enable kvm nested=1 for nested VMs)"
                                    })
                                    .size(11.5)
                                    .color(if qemu.host.nested_kvm_enabled {
                                        p.readable_accent(p.accent)
                                    } else {
                                        p.fg_muted
                                    }),
                                );
                                kv_row(
                                    ui,
                                    p,
                                    "Running VMs",
                                    RichText::new(qemu.running_count().to_string()).monospace().color(p.fg),
                                );
                            });
                            ui.add_space(SP_S);
                            ui.label(RichText::new("VM OVERLAYS FOLDER").size(10.0).strong().color(p.fg_dim));
                            ui.add_space(SP_XS);
                            if copy_chip(ui, p, &overlays_dir, p.violet) {
                                *toast = Some("Copied VM overlays path".to_string());
                            }
                        },
                    );

                    page_section_card(
                        &mut cols[1],
                        p,
                        "Docker & Desktop Integrations",
                        Some("External runtime daemons and native viewers discovered automatically."),
                        |ui| {
                            status_dot_pill(ui, p, docker_val, docker_col, docker.host.daemon_ready);
                        },
                        |ui| {
                            kv_grid(ui, "host_tools_kv", |ui| {
                                kv_row(ui, p, "Docker Engine", RichText::new(&docker.host.version_label).size(12.0).color(p.fg));
                                kv_row(
                                    ui,
                                    p,
                                    "Active Containers",
                                    RichText::new(docker.running_count().to_string()).monospace().color(p.fg),
                                );
                                kv_row(ui, p, "Native Terminal", RichText::new(term_name).monospace().color(p.fg));
                                kv_row(ui, p, "Default Shell", RichText::new(&qemu.host.detected_shell).monospace().color(p.fg));
                                kv_row(ui, p, "Desktop Viewer", RichText::new(vnc_name).monospace().color(p.fg));
                            });
                        },
                    );
                });
            }
        }
    });
}
