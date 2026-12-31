//! Infrastructure & Runtime Adapters Layer: QEMU/KVM hypervisor, L2 Ethernet Fabric,
//! Docker container runtime, in-process Office TCP/IP stack, PCAP/Wireshark, and Account persistence.

pub mod accounts;
pub mod docker_engine;
pub mod office_engine;
pub mod pcap_capture;
pub mod qemu_engine;
pub mod real_grader;
pub mod ztp;
