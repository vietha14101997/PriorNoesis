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

#[cfg(any(feature = "lang-rust", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-bash", feature = "lang-go", feature = "lang-kotlin", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp", feature = "lang-java"))]
pub(crate) trait SummaryLookup<T> {
    fn get(&self, path: &str) -> Option<&T> {
        self.get_key_value(path).map(|(_, value)| value)
    }

    fn get_key_value(&self, path: &str) -> Option<(&String, &T)>;
    fn iter_items(&self) -> SummaryIter<'_, T>;
}

#[cfg(any(feature = "lang-rust", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-bash", feature = "lang-go", feature = "lang-kotlin", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp", feature = "lang-java"))]
impl<T> SummaryLookup<T> for BTreeMap<String, T> {
    fn get_key_value(&self, path: &str) -> Option<(&String, &T)> {
        BTreeMap::get_key_value(self, path)
    }

    fn iter_items(&self) -> SummaryIter<'_, T> {
        SummaryIter(SummaryIterStorage::Tree(self.iter()))
    }
}

#[cfg(any(feature = "lang-rust", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-bash", feature = "lang-go", feature = "lang-kotlin", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp", feature = "lang-java"))]
struct AdmittedSummary<T> {
    path: String,
    value: T,
    // The payload must drop before its reservation.
    _reservation: AdmissionGuard,
}

#[cfg(any(feature = "lang-rust", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-bash", feature = "lang-go", feature = "lang-kotlin", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp", feature = "lang-java"))]
pub(crate) struct SummaryIter<'a, T>(SummaryIterStorage<'a, T>);

#[cfg(any(feature = "lang-rust", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-bash", feature = "lang-go", feature = "lang-kotlin", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp", feature = "lang-java"))]
enum SummaryIterStorage<'a, T> {
    Tree(std::collections::btree_map::Iter<'a, String, T>),
    Exact(std::slice::Iter<'a, AdmittedSummary<T>>),
}

#[cfg(any(feature = "lang-rust", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-bash", feature = "lang-go", feature = "lang-kotlin", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp", feature = "lang-java"))]
impl<'a, T> Iterator for SummaryIter<'a, T> {
    type Item = (&'a String, &'a T);

    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            SummaryIterStorage::Tree(rows) => rows.next(),
            SummaryIterStorage::Exact(rows) => rows.next().map(|row| (&row.path, &row.value)),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            SummaryIterStorage::Tree(rows) => rows.size_hint(),
            SummaryIterStorage::Exact(rows) => rows.size_hint(),
        }
    }
}

#[cfg(any(feature = "lang-rust", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-bash", feature = "lang-go", feature = "lang-kotlin", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp", feature = "lang-java"))]
impl<T> ExactSizeIterator for SummaryIter<'_, T> {}

#[cfg(any(feature = "lang-rust", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-bash", feature = "lang-go", feature = "lang-kotlin", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp", feature = "lang-java"))]
pub(crate) struct FileExportSummaries<T> {
    ordinary: ExportSummaryIndex<T>,
    exact: Option<crate::resource::BudgetedVec<AdmittedSummary<T>>>,
    row_resource: &'static str,
    path_resource: &'static str,
}

#[cfg(any(feature = "lang-rust", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-bash", feature = "lang-go", feature = "lang-kotlin", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp", feature = "lang-java"))]
impl<T> Default for FileExportSummaries<T> {
    fn default() -> Self {
        Self {
            ordinary: ExportSummaryIndex::default(),
            exact: None,
            row_resource: RESOURCE,
            path_resource: "export-summary-path",
        }
    }
}

#[cfg(any(feature = "lang-rust", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-bash", feature = "lang-go", feature = "lang-kotlin", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp", feature = "lang-java"))]
impl<T> FileExportSummaries<T> {
    #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
    pub(crate) fn with_resources(row_resource: &'static str, path_resource: &'static str) -> Self {
        Self { row_resource, path_resource, ..Self::default() }
    }

    #[cfg(feature = "lang-java")]
    pub(crate) fn from_unmetered(entries: impl IntoIterator<Item = (String, T)>) -> Self {
        Self {
            ordinary: ExportSummaryIndex { entries: entries.into_iter().collect(), reservation: None },
            ..Self::default()
        }
    }

    #[cfg(feature = "lang-java")]
    pub(crate) fn values_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.ordinary.entries.values_mut().chain(
            self.exact.iter_mut().flat_map(|entries| {
                entries.as_mut_slice().iter_mut().map(|row| &mut row.value)
            }),
        )
    }

    pub(crate) fn insert(
        &mut self, value: T, path: impl FnOnce(&T) -> std::borrow::Cow<'_, str>,
        capacity: SummaryCapacity, gov: &mut ResourceGovernor,
    ) -> Result<(), ResourceBudgetError> {
        let (path, reservation) = self.prepare_path(path(&value), &capacity, gov)?;
        self.insert_prepared(path, value, reservation, capacity, gov)
    }

    #[cfg(any(feature = "lang-c", feature = "lang-cpp", feature = "lang-typescript", feature = "lang-javascript"))]
    pub(crate) fn insert_at_path(
        &mut self, path: &str, value: T, capacity: SummaryCapacity, gov: &mut ResourceGovernor,
    ) -> Result<(), ResourceBudgetError> {
        let (path, reservation) = self.prepare_path(std::borrow::Cow::Borrowed(path), &capacity, gov)?;
        self.insert_prepared(path, value, reservation, capacity, gov)
    }

    fn prepare_path(
        &self, path: std::borrow::Cow<'_, str>, capacity: &SummaryCapacity, gov: &mut ResourceGovernor,
    ) -> Result<(String, Option<AdmissionGuard>), ResourceBudgetError> {
        const PHASE: &str = "compact-builder";
        if !gov.uses_exact_vec_layouts() {
            return Ok((path.into_owned(), None));
        }
        use std::borrow::Cow;
        let path_bytes = match &path {
            Cow::Borrowed(path) => path.len(),
            Cow::Owned(path) => path.capacity(),
        };
        let bytes = add_work(capacity.bytes(), path_bytes, self.row_resource)?;
        let reservation = gov.try_admit_guard(CapacityClass::PersistentGraph, PHASE, self.row_resource, bytes as u64)?;
        let path = match path {
            Cow::Borrowed(path) => {
                let mut text = crate::resource::allocate_admitted_vec(path_bytes, PHASE, self.path_resource)?;
                text.extend_from_slice(path.as_bytes());
                String::from_utf8(text).expect("copied UTF-8 path")
            }
            Cow::Owned(path) => path,
        };
        Ok((path, Some(reservation)))
    }

    fn insert_prepared(
        &mut self, path: String, value: T, reservation: Option<AdmissionGuard>,
        capacity: SummaryCapacity, gov: &mut ResourceGovernor,
    ) -> Result<(), ResourceBudgetError> {
        let Some(reservation) = reservation else {
            return self.ordinary.insert(path, value, capacity, gov);
        };
        if self.exact.is_none() {
            self.exact = Some(gov.budgeted_vec(CapacityClass::PersistentGraph, "compact-builder", self.row_resource)?);
        }
        let entries = self.exact.as_mut().expect("exact summary storage initialized");
        let row = AdmittedSummary { path, value, _reservation: reservation };
        match entries.as_slice().binary_search_by(|entry| entry.path.cmp(&row.path)) {
            Ok(index) => entries.as_mut_slice()[index] = row,
            Err(index) => entries.try_insert(index, row)?,
        }
        Ok(())
    }

    #[cfg(any(feature = "lang-go", feature = "lang-java"))]
    pub(crate) fn len(&self) -> usize {
        self.iter().len()
    }

    #[cfg(any(feature = "lang-typescript", feature = "lang-javascript"))]
    pub(crate) fn get_path_parts(&self, parts: &[&str]) -> Option<&str> {
        if let [path] = parts {
            return self.get_key_value(path).map(|(key, _)| key.as_str());
        }
        if let Some(entries) = &self.exact {
            let entries = entries.as_slice();
            let index = entries.binary_search_by(|entry| {
                entry.path.bytes().cmp(parts.iter().flat_map(|part| part.bytes()))
            }).ok()?;
            return Some(&entries[index].path);
        }
        self.ordinary.entries.get_key_value(&parts.concat()).map(|(key, _)| key.as_str())
    }

    pub(crate) fn iter(&self) -> SummaryIter<'_, T> {
        if let Some(entries) = &self.exact {
            return SummaryIter(SummaryIterStorage::Exact(entries.iter()));
        }
        self.ordinary.entries().iter_items()
    }
}

#[cfg(any(feature = "lang-rust", feature = "lang-typescript", feature = "lang-javascript", feature = "lang-bash", feature = "lang-go", feature = "lang-kotlin", feature = "lang-csharp", feature = "lang-c", feature = "lang-cpp", feature = "lang-java"))]
impl<T> SummaryLookup<T> for FileExportSummaries<T> {
    fn get_key_value(&self, path: &str) -> Option<(&String, &T)> {
        if let Some(entries) = &self.exact {
            let index = entries.as_slice().binary_search_by(|row| row.path.as_str().cmp(path)).ok()?;
            return entries.get(index).map(|row| (&row.path, &row.value));
        }
        self.ordinary.entries().get_key_value(path)
    }

    fn iter_items(&self) -> SummaryIter<'_, T> {
        self.iter()
    }
}

#[cfg(feature = "lang-java")]
impl<T> std::fmt::Debug for FileExportSummaries<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileExportSummaries").field("len", &self.len()).finish()
    }
}
