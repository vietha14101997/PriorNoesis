//! Declaration-only cross-file state used during pass two.
use std::collections::BTreeMap;

use crate::partition_driver::{add_work, mul_work};
use crate::resource::{AdmissionGuard, CapacityClass, ResourceBudgetError, ResourceGovernor};
use priornoesis_symbol::{Fingerprint, SymbolKey};

const RESOURCE: &str = "export-summaries";

/// Count the owned payload of a retained declaration while the parser scratch
/// lease still covers it. Field headers are included in their enclosing rows.
#[derive(Default)]
pub(crate) struct SummaryCapacity(usize);

impl SummaryCapacity {
    pub(crate) fn bytes(&self) -> usize { self.0 }

    pub(crate) fn add(&mut self, bytes: usize) -> Result<(), ResourceBudgetError> {
        self.0 = add_work(self.0, bytes, RESOURCE)?;
        Ok(())
    }

    pub(crate) fn text(&mut self, value: &String) -> Result<(), ResourceBudgetError> {
        self.add(value.capacity())
    }

    pub(crate) fn texts<'a>(&mut self, values: impl IntoIterator<Item = &'a String>) -> Result<(), ResourceBudgetError> {
        for value in values {
            self.text(value)?;
        }
        Ok(())
    }

    pub(crate) fn rows<T>(&mut self, values: &Vec<T>) -> Result<(), ResourceBudgetError> {
        self.add(mul_work(values.capacity(), std::mem::size_of::<T>(), RESOURCE)?)
    }

    pub(crate) fn strings(&mut self, values: &Vec<String>) -> Result<(), ResourceBudgetError> {
        self.rows(values)?;
        self.texts(values)
    }

    pub(crate) fn key(&mut self, key: &SymbolKey) -> Result<(), ResourceBudgetError> {
        self.texts([&key.rel_path, &key.name, &key.kind])?;
        self.texts(key.container.iter().chain(&key.sig_hash))
    }

    pub(crate) fn fingerprint(&mut self, value: &Option<Fingerprint>) -> Result<(), ResourceBudgetError> {
        match value {
            Some(Fingerprint::AstV2 { lang, .. } | Fingerprint::LegacyV1(lang)) => self.text(lang),
            None => Ok(()),
        }
    }
}

pub(crate) struct ExportSummaryIndex<T> {
    // Kept before the reservation so owned summaries drop first.
    entries: BTreeMap<String, T>,
    reservation: Option<AdmissionGuard>,
}

impl<T> Default for ExportSummaryIndex<T> {
    fn default() -> Self {
        Self { entries: BTreeMap::new(), reservation: None }
    }
}

impl<T> ExportSummaryIndex<T> {
    pub(crate) fn entries(&self) -> &BTreeMap<String, T> {
        &self.entries
    }

    pub(crate) fn take_entries(&mut self) -> BTreeMap<String, T> {
        std::mem::take(&mut self.entries)
    }

    pub(crate) fn insert(
        &mut self, path: String, value: T, capacity: SummaryCapacity, gov: &mut ResourceGovernor,
    ) -> Result<(), ResourceBudgetError> {
        // Charge one full node's row/child allowance per inserted summary.
        // Sparse index levels and node splits share this accumulated charge.
        let map_row = std::mem::size_of::<(String, T)>() + std::mem::size_of::<usize>();
        let tree_bytes = add_work(mul_work(12, map_row, RESOURCE)?, 128, RESOURCE)?;
        let bytes = add_work(capacity.bytes(), path.capacity(), RESOURCE)?;
        let bytes = add_work(bytes, tree_bytes, RESOURCE)?;
        let admission = gov.try_admit_guard(
            CapacityClass::PersistentGraph, "compact-builder", RESOURCE, bytes as u64,
        )?;
        if let Some(reservation) = &mut self.reservation {
            reservation.absorb(admission);
        } else {
            self.reservation = Some(admission);
        }
        self.entries.insert(path, value);
        Ok(())
    }
}
