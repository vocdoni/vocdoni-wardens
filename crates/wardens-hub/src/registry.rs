//! The warden registry: the hub's configured trusted set (D2 "Trust anchor").
use std::collections::BTreeMap;

use wardens_protocol::WardenId;
use wardens_protocol::params::{TrustedWardens, warden_id};

use crate::config::RegisteredWarden;
use crate::error::HubError;

pub struct Registry {
    pub trusted: TrustedWardens,
    pub names: BTreeMap<WardenId, String>,
}

impl Registry {
    /// Builds the registry; a key listed twice is a configuration error.
    pub fn new(wardens: &[RegisteredWarden]) -> Result<Self, HubError> {
        let trusted = TrustedWardens::from_public_keys(wardens.iter().map(|w| w.slh_pk))
            .map_err(|e| HubError::Registry(e.to_string()))?;
        let names = wardens
            .iter()
            .map(|w| (warden_id(&w.slh_pk), w.display_name.clone()))
            .collect();
        Ok(Registry { trusted, names })
    }
}
