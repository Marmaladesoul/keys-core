//! What another app changed in the vault's own file.
//!
//! Such an app records nothing: it leaves the records as it found them, where a
//! change Keys makes always has a later one. That tells its changes from those
//! of another device writing the same file, and from an older copy.

use std::collections::BTreeSet;

use super::{Quiet, record};
use crate::error::EngineError;

impl Quiet {
    /// These values with those another app changed in `file`, the vault file's
    /// copy, each recorded at the time of the edit. `base` is this version as
    /// the file's history has it, if it does. A value was changed there if
    ///
    /// * it differs from `base`'s, and its record is no later than there. Or
    /// * it differs from ours with the same record, in a later entry: some apps
    ///   don't keep the old version.
    pub(crate) fn with_app_edit(
        &self,
        file: &Self,
        base: Option<&Self>,
    ) -> Result<Self, EngineError> {
        let mut taken = self.clone();
        let (ours_now, in_file) = (self.values()?, file.values()?);
        let base = match base {
            Some(base) => Some((base.values()?, &base.changed_at)),
            None => None,
        };
        let names: BTreeSet<&String> = ours_now.keys().chain(in_file.keys()).collect();
        for name in names {
            let (value, at) = (in_file.get(name), file.changed_at.get(name));
            let since_base = base.as_ref().is_some_and(|(values, changed_at)| {
                value != values.get(name) && at <= changed_at.get(name)
            });
            let later = file.modified > self.modified && at == self.changed_at.get(name);
            if value != ours_now.get(name) && (since_base || later) {
                taken.take(name, file)?;
                record(&mut taken.changed_at, name, file.modified);
            }
        }
        Ok(taken)
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::copy;
    use super::*;

    /// What another app changed in the file is taken, and recorded at the time
    /// of its edit, or just after the change it replaces.
    #[test]
    fn another_apps_edit_is_recorded() {
        let mut ours = copy("#222222", Some("x"), Some(7));
        ours.modified = 5;
        let digest = |q: &Quiet| q.digest_part().expect("digest");
        let read = |modified, base: Option<&Quiet>, their_record| {
            let mut file = copy("", None, their_record);
            file.modified = modified;
            digest(&ours.with_app_edit(&file, base).expect("take"))
        };
        let taken_at = |at| digest(&copy("", None, Some(at)));
        // The file has the same records, and is later or has our version.
        assert_eq!(read(9, None, Some(7)), taken_at(9));
        assert_eq!(read(3, Some(&ours), Some(7)), taken_at(8));
        // The app hadn't loaded our last record, but had our version.
        let as_loaded = copy("#222222", Some("x"), None);
        assert_eq!(read(9, Some(&as_loaded), None), taken_at(9));
        // It put back an old version whole, without the records of ours.
        assert_eq!(read(9, Some(&ours), None), taken_at(9));
        // Another device's change, which has a record that version hasn't.
        assert_eq!(read(9, Some(&as_loaded), Some(6)), digest(&ours));
        // Neither shows a change since ours: an older copy of the file, and
        // one in which the app changed something else.
        assert_eq!(read(3, None, Some(7)), digest(&ours));
        assert_eq!(read(9, None, None), digest(&ours));
        let as_in_file = copy("", None, None);
        assert_eq!(read(9, Some(&as_in_file), None), digest(&ours));
    }
}
