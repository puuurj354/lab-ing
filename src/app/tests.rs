//! Unit tests for mode switching, undo/redo history, and live runtime reconciliation.

#[test]
fn empty_simulation_stays_stopped_and_nonempty_simulation_starts_instantly() {
    use super::*;
    let mut lab = Lab::empty("sim".into(), "Simulation".into(), String::new());
    lab.start_all();
    assert!(!lab.running);
    let id = lab.add_node("R1".into(), NodeKind::Router, 0., 0., 1, 256, 1);
    lab.start_all();
    assert!(lab.running);
    assert_eq!(lab.running_count(), 1);
    lab.delete_node(id);
    assert!(!lab.running);
}

#[test]
fn adding_a_vm_to_a_running_lab_does_not_fake_guest_startup() {
    use super::*;
    let mut lab = Lab::empty("vm".into(), "VM".into(), String::new());
    lab.mode = LabMode::RealQemu;
    lab.running = true;
    let id = lab.add_node("R1".into(), NodeKind::Router, 0., 0., 1, 256, 1);
    let node = lab.node(id).unwrap();
    assert_eq!(node.state, NodeState::Stopped);
    assert_eq!(node.mem_used_mb, 0);
}

#[cfg(test)]
mod mode_switch_tests {
    use super::super::*;

    #[test]
    fn mode_switch_remembers_last_active_lab_per_mode_and_falls_back_to_newest() {
        let mut sim1 = Lab::empty("inc-101".into(), "INC-101".into(), "".into());
        sim1.mode = LabMode::Simulation;
        let mut vm1 = Lab::empty("vm-lab-1".into(), "VM Lab 1".into(), "".into());
        vm1.mode = LabMode::RealQemu;
        let mut sim2 = Lab::empty("inc-201".into(), "INC-201".into(), "".into());
        sim2.mode = LabMode::Simulation;
        let mut vm2 = Lab::empty("vm-lab-2".into(), "VM Lab 2".into(), "".into());
        vm2.mode = LabMode::RealQemu;

        let labs = vec![sim1, vm1, sim2, vm2];

        // Switching back to Simulation with remembered `inc-201` returns index 2 (NOT index 0!)
        assert_eq!(
            resolve_mode_switch_target(&labs, LabMode::Simulation, Some("inc-201")),
            Some(2)
        );
        // Switching to Real VM with remembered `vm-lab-1` returns index 1
        assert_eq!(
            resolve_mode_switch_target(&labs, LabMode::RealQemu, Some("vm-lab-1")),
            Some(1)
        );
        // If remembered lab was deleted or unset, falls back to the NEWEST lab of that mode
        assert_eq!(
            resolve_mode_switch_target(&labs, LabMode::Simulation, Some("deleted-id")),
            Some(2)
        );
        assert_eq!(
            resolve_mode_switch_target(&labs, LabMode::RealQemu, None),
            Some(3)
        );
    }

    #[test]
    fn startup_lab_restore_prefers_active_then_preferred_mode_then_non_empty() {
        let mut empty_old = Lab::empty("old-empty".into(), "Empty".into(), String::new());
        empty_old.mode = LabMode::Simulation;
        let mut sim_real = Lab::empty("sim-active".into(), "Sim Lab".into(), String::new());
        sim_real.mode = LabMode::Simulation;
        sim_real.add_node("R1".into(), NodeKind::Router, 100.0, 100.0, 4, 256, 1);
        let mut vm_lab = Lab::empty("vm-active".into(), "VM Lab".into(), String::new());
        vm_lab.mode = LabMode::RealQemu;
        vm_lab.add_node("R2".into(), NodeKind::Router, 200.0, 100.0, 4, 256, 1);

        let labs = vec![empty_old, sim_real, vm_lab];

        // Exact saved active_lab_id wins
        assert_eq!(
            resolve_startup_lab_index(&labs, Some("vm-active"), LabMode::Simulation, Some("sim-active")),
            Some(2)
        );
        // Missing/None active_lab_id falls back to preferred mode's remembered lab (NOT index 0 empty!)
        assert_eq!(
            resolve_startup_lab_index(&labs, None, LabMode::Simulation, Some("sim-active")),
            Some(1)
        );
        assert_eq!(
            resolve_startup_lab_index(&labs, Some("deleted"), LabMode::RealQemu, None),
            Some(2)
        );
    }
}


#[test]
fn console_log_names_are_filesystem_safe() {
    use super::actions::console_log_file_name;
    let name = console_log_file_name("Lab: A/B", "R1 ../x", 42);
    assert!(name.ends_with("-42.log"));
    assert!(!name.contains('/') && !name.contains(".."), "{name}");
}

#[cfg(test)]
mod undo_stack_tests {
    use super::super::*;
    use super::super::actions::reconcile_real_lab_node_states;

    #[test]
    fn undo_and_redo_preserve_topology_edits_and_truncate_redo_on_new_push() {
        let mut stack = LabUndoStack::default();
        let mut lab = Lab::empty("u1".into(), "Undo Test".into(), String::new());

        stack.push(lab.clone());
        let r1 = lab.add_node("R1".into(), NodeKind::Router, 100.0, 100.0, 4, 256, 1);
        assert_eq!(lab.nodes.len(), 1);

        stack.push(lab.clone());
        let _r2 = lab.add_node("R2".into(), NodeKind::Router, 300.0, 100.0, 4, 256, 1);
        assert_eq!(lab.nodes.len(), 2);

        // Undo removes R2
        assert!(stack.undo(&mut lab));
        assert_eq!(lab.nodes.len(), 1);
        assert!(lab.node(r1).is_some());

        // Redo restores R2
        assert!(stack.redo(&mut lab));
        assert_eq!(lab.nodes.len(), 2);

        // Undo twice back to empty, then new mutation clears redo stack
        assert!(stack.undo(&mut lab));
        assert!(stack.undo(&mut lab));
        assert_eq!(lab.nodes.len(), 0);
        assert!(!stack.undo(&mut lab));

        stack.push(lab.clone());
        lab.add_node("PC1".into(), NodeKind::Pc, 50.0, 50.0, 1, 64, 1);
        assert!(!stack.redo(&mut lab));
        assert_eq!(lab.nodes.len(), 1);
    }

    #[test]
    fn reconcile_real_lab_node_states_clears_ghost_running_and_preserves_fabric_nodes() {
        use std::collections::HashSet;

        let mut lab = Lab::empty("u2".into(), "Real Undo Test".into(), String::new());
        lab.mode = LabMode::RealQemu;
        let r1 = lab.add_node("R1".into(), NodeKind::Router, 0.0, 0.0, 4, 256, 1);
        let d1 = lab.add_node("SRV1".into(), NodeKind::Server, 100.0, 0.0, 2, 128, 1);
        let p1 = lab.add_node("PRN1".into(), NodeKind::Printer, 200.0, 0.0, 1, 64, 1);
        let sw1 = lab.add_node("SW1".into(), NodeKind::Switch, 300.0, 0.0, 8, 0, 1);

        if let Some(n) = lab.node_mut(d1) {
            n.docker_image = Some("labing/server:latest".into());
        }
        // Simulate an Undo snapshot where all nodes were Running, while only Docker d1 is actually alive
        lab.start_all();
        if let Some(n) = lab.node_mut(r1) {
            n.cpu_pct = 25.0;
            n.mem_used_mb = 180;
        }

        let live_qemu = HashSet::new();
        let live_docker = HashSet::from([d1]);
        let live_office = HashSet::new();
        reconcile_real_lab_node_states(&mut lab, &live_qemu, &live_docker, &live_office);

        // Ghost QEMU VM & Built-in Office node must be marked Stopped with zeroed stats
        assert_eq!(lab.node(r1).unwrap().state, NodeState::Stopped);
        assert_eq!(lab.node(r1).unwrap().cpu_pct, 0.0);
        assert_eq!(lab.node(r1).unwrap().mem_used_mb, 0);
        assert_eq!(lab.node(p1).unwrap().state, NodeState::Stopped);

        // Live Docker node stays Running, and fabric-only Switch retains its logical Running state
        assert_eq!(lab.node(d1).unwrap().state, NodeState::Running);
        assert_eq!(lab.node(sw1).unwrap().state, NodeState::Running);
        assert!(lab.running);
    }
}
