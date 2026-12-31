pub mod allowances;
pub mod authz;
pub mod clock;
pub mod config;
pub mod display;
pub mod edid;
pub mod error;
pub mod ipc;
pub mod lid;
pub mod log_queue;
pub mod network;
pub mod pci;
// BootInstant can be written out on these two only, and libc is a dependency
// on these two only.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub mod persist;
pub mod power;
pub mod relay_notify;
pub mod sdcard;
pub mod state;
pub mod sysfs;
pub mod thunderbolt;
pub mod usb;

#[cfg(target_os = "freebsd")]
pub mod platform_freebsd;
