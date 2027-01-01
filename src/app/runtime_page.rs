use super::*;
use crate::ui::theme::{card_frame, soft_badge};

#[derive(Default)]
pub(super) struct RuntimePage {
    disk: Option<u32>,
    name: String,
    snapshots: Vec<String>,
    confirm: Option<(u32, String, String)>,
    profile: Option<Hardware>,
    filter: String,
    message: String,
}
#[derive(Clone)]
struct Hardware {
    ram: u32,
    cores: u8,
    nic: Option<String>,
    machine: Option<String>,
    cpu: Option<String>,
    disk: Option<String>,
    display: Option<String>,
    mgmt: Option<QemuMgmtNicMode>,
}
impl Hardware {
    fn from(n: &Node) -> Self {
        Self {
            ram: n.ram_mb,
            cores: n.cpus,
            nic: n.qemu_nic_model.clone(),
            machine: n.qemu_machine.clone(),
            cpu: n.qemu_cpu_model.clone(),
            disk: n.qemu_disk_if.clone(),
            display: n.qemu_display.clone(),
            mgmt: Some(n.effective_qemu_mgmt_mode()),
        }
    }
    fn apply(self, n: &mut Node) {
        n.ram_mb = self.ram;
        n.cpus = self.cores;
        n.qemu_nic_model = self.nic;
        n.qemu_machine = self.machine;
        n.qemu_cpu_model = self.cpu;
        n.qemu_disk_if = self.disk;
        n.qemu_display = self.display;
        n.qemu_mgmt_mode = self.mgmt;
    }
}
impl LabingApp {
    pub(super) fn render_runtime(&mut self, ui: &mut egui::Ui, p: &ThemePalette) {
        ui.horizontal(|ui| {
            ui.heading("VM Runtime");
            soft_badge(ui, p, self.qemu.host.accel_label(), p.accent);
        });
        let Some(idx) = self
            .active_lab_idx
            .filter(|&i| self.saved_labs[i].mode == LabMode::RealQemu)
        else {
            ui.label("Open a Real QEMU lab to manage virtual machines.");
            return;
        };
        let lab = &mut self.saved_labs[idx];
        let q = &mut self.qemu;
        let page = &mut self.runtime_page;
        let nodes: Vec<_> = lab
            .nodes
            .iter()
            .filter(|n| QemuRuntimeManager::is_vm_node(n))
            .map(|n| (n.id, n.name.clone()))
            .collect();
        let body = |ui: &mut egui::Ui| {
            let rss: u64 = q
                .running_node_ids()
                .iter()
                .filter_map(|id| q.vm_info(*id))
                .map(|v| v.rss_mb as u64)
                .sum();
            ui.label(
                RichText::new(format!(
                    "{} active   /   {} VMs      ·      {rss} MiB resident      ·      {} queued",
                    q.running_count(),
                    nodes.len(),
                    nodes.iter().filter(|(id, _)| q.queued(*id)).count()
                ))
                .color(p.fg_muted),
            );
            ui.add_space(10.);
            card_frame(p).show(ui,|ui|{
                ui.horizontal_wrapped(|ui|{
                    if primary_button(ui,p,"Queue stopped VMs").clicked(){for (id,_) in &nodes{q.schedule(lab,lab.node(*id).unwrap());} lab.running|=q.has_queue();}
                    if q.has_queue()&&ui.button("Cancel queue").clicked(){q.cancel_queue()}
                    if ui.button("Shut down VMs").clicked(){q.shutdown_all()}
                    ui.label("Boot delay");ui.add(egui::DragValue::new(&mut q.boot_delay).range(1..=60).suffix(" s"));
                    ui.label("Shutdown timeout");ui.add(egui::DragValue::new(&mut q.shutdown_seconds).range(5..=300).suffix(" s"));
                });
                ui.small("Boot order uses QEMU execution state, not guest OS readiness. Timeout leaves the VM powered on.");
            });
            if !page.message.is_empty() {
                ui.label(RichText::new(&page.message).color(p.info));
            }
            for (id, name) in &nodes {
                let id = *id;
                ui.add_space(8.);
                ui.push_id(id,|ui| {card_frame(p).show(ui,|ui|{
                    let node=lab.node(id).unwrap();
                    let ready=if q.is_running(id){Ok(())}else{q.preflight(node)};
                    let info=q.vm_info(id).cloned();let idle=info.is_none()&&!q.queued(id);
                    ui.horizontal_wrapped(|ui|{
                        ui.strong(name);let status=info.as_ref().map(|v|v.state.as_str()).unwrap_or(if q.queued(id){"Queued"}else{"Stopped"});
                        soft_badge(ui,p,status,if status=="running"{p.accent}else{p.fg_muted});
                        ui.small(format!("{} vCPU   ·   {} MiB",node.cpus,node.ram_mb));
                        if let Some(v)=&info{
                            let paused=v.state=="paused";
                            if ui.button(if paused{"Resume"}else{"Pause"}).clicked(){page.message=q.pause(id,!paused).err().unwrap_or("Command queued".into())}
                            if ui.button("Console").clicked(){self.real_console.open_tab(id);}
                            if ui.button("Shut down").clicked(){page.message=q.stop_node(id,true);}
                        }else if idle && ui.add_enabled(ready.is_ok(),egui::Button::new("Queue boot")).clicked(){q.schedule(lab,node);}
                    });
                    if let Some(v)=info {
                        ui.monospace(format!("PID {}    CPU {:.1}%    RSS {} MiB    Read {:.1} MiB    Written {:.1} MiB    Uptime {}s",v.pid,v.telemetry.cpu,v.rss_mb,v.telemetry.read_mb,v.telemetry.write_mb,v.started_at.elapsed().as_secs()));
                        ui.small(format!("Serial :{}   ·   Proxy :{}   ·   VNC {}",v.console_port,v.proxy_port,v.vnc_port.map(|p|p.to_string()).unwrap_or("off".into())));
                    }else if idle{
                        match ready{Ok(())=>{ui.small("Preflight: binaries and image paths available");},Err(e)=>{ui.colored_label(p.warn,e);}}
                        let mut after=node.boot_after;
                        let profile=Hardware::from(node);
                        ui.horizontal_wrapped(|ui|{
                            egui::ComboBox::from_label("Boot after").selected_text(nodes.iter().find(|(i,_)|Some(*i)==after).map(|(_,n)|n.as_str()).unwrap_or("None")).show_ui(ui,|ui|{
                                ui.selectable_value(&mut after,None,"None");for (i,n) in &nodes{if *i!=id{ui.selectable_value(&mut after,Some(*i),n);}}
                            });
                            if ui.button("Copy hardware").clicked(){page.profile=Some(profile);page.message=format!("Copied {name} hardware profile");}
                            if let Some(h)=&page.profile{if ui.button("Apply hardware").clicked(){h.clone().apply(lab.node_mut(id).unwrap());self.workspace_dirty=true;page.message=format!("Hardware applied to {name}");}}
                        });
                        if after!=lab.node(id).unwrap().boot_after{lab.node_mut(id).unwrap().boot_after=after;self.workspace_dirty=true;}
                        if q.has_node_overlay_disk(&lab.id,id){
                            ui.horizontal(|ui|{
                                if ui.button("Disk snapshots").clicked(){page.disk=Some(id);page.confirm=None;page.name.clear();page.snapshots.clear();match q.disk_snapshot(&lab.id,id,"List",""){Ok(list)=>page.snapshots=list,Err(e)=>page.message=e}}
                                if ui.button("Clone system disk to new VM").clicked(){
                                    let src=lab.node(id).unwrap().clone();
                                    match q.export_node_disk_as_base_image(&lab.id,&src){
                                        Ok(img)=>{let new=lab.add_node(format!("{name}-clone"),src.kind,src.x+80.,src.y+80.,src.interfaces.len(),src.ram_mb,src.cpus);
                                            let n=lab.node_mut(new).unwrap();Hardware::from(&src).apply(n);n.vm_image_path=Some(img.path.to_string_lossy().into_owned());n.vm_image_label=Some(img.label);n.state=NodeState::Stopped;n.cpu_pct=0.;n.mem_used_mb=0;n.boot_progress=0.;self.workspace_dirty=true;page.message=format!("Created disconnected clone #{new}");},Err(e)=>page.message=e,
                                    }
                                }
                            });
                            if page.disk==Some(id){
                                ui.small("Offline system disk only. Restoring replaces the current disk state. Wiping the disk also removes its snapshots.");
                                let mut op=None;
                                ui.horizontal_wrapped(|ui|{ui.text_edit_singleline(&mut page.name);if ui.button("Create").clicked(){op=Some("Create".to_owned())}
                                    for n in &page.snapshots{ui.selectable_value(&mut page.name,n.clone(),n);}
                                    if page.snapshots.contains(&page.name){for a in ["Restore","Delete"]{if ui.button(a).clicked(){page.confirm=Some((id,a.into(),page.name.clone()));}}}
                                });
                                if let Some((nid,a,n))=page.confirm.clone(){if nid==id && n==page.name{ui.horizontal(|ui|{ui.colored_label(p.warn,format!("{a} {n}? This cannot be undone."));if ui.button("Confirm").clicked(){op=Some(a)}if ui.button("Cancel").clicked(){page.confirm=None;}});}}
                                if let Some(a)=op{page.confirm=None;match q.disk_snapshot(&lab.id,id,&a,&page.name){Ok(list)=>{page.snapshots=list;page.message=format!("{name}: {a} {} complete",page.name);q.record(id,page.message.clone());},Err(e)=>page.message=e}}
                            }
                        }
                    }
                });});
            }
            ui.add_space(14.);
            ui.horizontal(|ui| {
                ui.strong("Runtime events");
                ui.add(egui::TextEdit::singleline(&mut page.filter).hint_text("Filter by ID or message"));
            });
            let query = page.filter.to_lowercase();
            for line in q.events.iter().rev().filter(|s| s.to_lowercase().contains(&query)) {
                ui.monospace(line);
            }
        };
        egui::ScrollArea::vertical().show(ui, body);
    }
}
