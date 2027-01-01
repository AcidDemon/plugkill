use crate::display::DisplaySnapshot;
use crate::lid::LidState;
use crate::network::NetworkSnapshot;
use crate::pci::PciSnapshot;
use crate::power::PowerState;
use crate::sdcard::SdCardSnapshot;
use crate::thunderbolt::ThunderboltSnapshot;
use crate::usb::DeviceSnapshot;
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonMode {
    /// Normal mode: violations trigger the kill sequence.
    Enforce,
    /// Learning/audit mode: violations are logged but the system is not shut down.
    Learn,
}

impl std::fmt::Display for DaemonMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DaemonMode::Enforce => write!(f, "enforce"),
            DaemonMode::Learn => write!(f, "learn"),
        }
    }
}

/// Device name lookup maps for human-readable violation messages.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DeviceNames {
    /// Product name for each USB vendor:product
    pub usb: HashMap<(String, String), String>,
    /// Device name for each Thunderbolt unique_id
    pub thunderbolt: HashMap<String, String>,
    /// Card name for each SD card serial
    pub sdcard: HashMap<String, String>,
}

pub struct Baselines {
    pub usb: Option<DeviceSnapshot>,
    pub thunderbolt: Option<ThunderboltSnapshot>,
    pub sdcard: Option<SdCardSnapshot>,
    pub power: Option<PowerState>,
    pub network: Option<NetworkSnapshot>,
    pub lid: Option<LidState>,
    pub pci: Option<PciSnapshot>,
    /// Per connector snapshot with monitor identity (see `display`).
    pub display: Option<DisplaySnapshot>,
    /// Cached device names from detailed enumeration at baseline capture time.
    pub names: DeviceNames,
}
