use std::fmt;
use std::io;

#[derive(Debug)]
pub enum Error {
    Config(String),
    Usb(String),
    Thunderbolt(String),
    SdCard(String),
    Pci(String),
    Kill(String),
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Config(msg) => write!(f, "configuration error: {msg}"),
            Error::Usb(msg) => write!(f, "USB detection error: {msg}"),
            Error::Thunderbolt(msg) => write!(f, "Thunderbolt detection error: {msg}"),
            Error::SdCard(msg) => write!(f, "SD card detection error: {msg}"),
            Error::Pci(msg) => write!(f, "PCI detection error: {msg}"),
            Error::Kill(msg) => write!(f, "kill sequence error: {msg}"),
            Error::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(err) => Some(err),
            Error::Config(_)
            | Error::Usb(_)
            | Error::Thunderbolt(_)
            | Error::SdCard(_)
            | Error::Pci(_)
            | Error::Kill(_) => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Error::Io(err)
    }
}
