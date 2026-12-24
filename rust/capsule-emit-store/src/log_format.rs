//! The two formats of a log (Go `log_format.go`).
//!
//! A log has one format, from its first entry on (profile P-75): the older
//! leaf with the draft -01 checkpoint claims, or the leaf of CLL -04 with its
//! claims. A new log starts in [`LogFormat::New`]; a stored one is continued
//! in its own. Only a book on a log in the new format answers evidence
//! requests under the profile.

use crate::substrate::SubstrateError;
use cll::mmr::{self, Hash, InclusionProof, LeafFormat, MemoryNodeStore, NodeAppender, NodeReader};

/// The format of a log's leaves and checkpoint claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogFormat {
    /// The leaf of CLL -02 and the claims of draft -01: every log started
    /// before this crate wrote [`LogFormat::New`].
    Older,
    /// The leaf and claims of CLL -04.
    New,
}

/// Why a book on a log in the older format refuses a request: Go's
/// `olderLogDetail`, word for word.
pub const OLDER_LOG_DETAIL: &str = "this book cannot answer evidence-interop/3: its log uses the older log format. Its owner can start a new, empty log (with capsulectl: `capsulectl profile retire NAME --new-log LOG_ID`), and the old log stays readable";

/// Every format, the one new logs have first.
const FORMATS: [LogFormat; 2] = [LogFormat::New, LogFormat::Older];

impl LogFormat {
    /// The format's name, as the log crate and the other stores write it.
    pub fn as_str(self) -> &'static str {
        self.leaves().as_str()
    }

    pub(crate) fn parse(name: &str) -> Option<Self> {
        FORMATS.into_iter().find(|f| f.as_str() == name)
    }

    pub(crate) fn leaves(self) -> LeafFormat {
        match self {
            LogFormat::Older => LeafFormat::Cll02,
            LogFormat::New => LeafFormat::Mmr01,
        }
    }

    /// Append `entry` to `nodes`, a log in this format.
    pub(crate) fn append(
        self,
        nodes: &mut impl NodeAppender,
        entry: &Hash,
    ) -> Result<(), mmr::MmrError> {
        let leaf = self.leaves().leaf(nodes.size(), entry)?;
        mmr::add_leaf(nodes, leaf).map(|_| ())
    }

    /// The format of a log whose first node is `node0` and whose first entry
    /// is `entry1`.
    pub(crate) fn of_first_leaf(node0: &Hash, entry1: &Hash) -> Result<Self, mmr::MmrError> {
        Ok(match mmr::detect_leaf_format(node0, entry1)? {
            LeafFormat::Cll02 => LogFormat::Older,
            LeafFormat::Mmr01 => LogFormat::New,
        })
    }

    /// The format whose claims a checkpoint `statement` carries: the -04
    /// commitment is the 32-octet peaks of `log_size` one after another, the
    /// -01 one a CBOR array of them, whose length is never the same. `None`
    /// when the claims cannot be read. It checks no signature.
    pub(crate) fn of_statement(statement: &[u8]) -> Option<Self> {
        use ciborium::Value as Cbor;
        let message = match ciborium::from_reader(statement) {
            Ok(Cbor::Tag(18, message)) => message.into_array().ok()?,
            _ => return None,
        };
        let claims: Cbor = ciborium::from_reader(message.get(2)?.as_bytes()?.as_slice()).ok()?;
        let claim = |name: &str| {
            let entry = claims
                .as_map()?
                .iter()
                .find(|(k, _)| k.as_text() == Some(name))?;
            Some(&entry.1)
        };
        let size = u64::try_from(claim("log_size")?.as_integer()?).ok()?;
        let peaks = mmr::peaks(size).ok()?.len();
        Some(if claim("commitment")?.as_bytes()?.len() == 32 * peaks {
            LogFormat::New
        } else {
            LogFormat::Older
        })
    }
}

/// The MMR over `entries` in the format under which it has `root` (hex) at
/// `size`, or `None` when it has it under neither. The two leaves hash inputs
/// of different lengths, so one log cannot pass as the other's.
pub(crate) fn tree_with_root(
    entries: &[Hash],
    size: u64,
    root: &str,
) -> Result<Option<MemoryNodeStore>, mmr::MmrError> {
    for format in FORMATS {
        let mut nodes = MemoryNodeStore::new();
        for entry in entries {
            format.append(&mut nodes, entry)?;
        }
        if size > nodes.size() {
            return Ok(None);
        }
        let peaks: Vec<Hash> = mmr::peaks(size)?
            .into_iter()
            .map(|p| nodes.node(p))
            .collect();
        if hex::encode(mmr::root_from_peaks(&peaks)) == root {
            return Ok(Some(nodes));
        }
    }
    Ok(None)
}

/// Check an inclusion proof under a log whose format the verifier is not told.
pub(crate) fn verify_inclusion_any_format(
    root: &Hash,
    size: u64,
    leaf_index: u64,
    entry: &Hash,
    proof: &InclusionProof,
) -> bool {
    FORMATS.into_iter().any(|f| {
        mmr::verify_inclusion_with_format(f.leaves(), root, size, leaf_index, entry, proof)
    })
}

/// The name of a node store's format file, `<node store>.format`, holding the
/// format's name.
fn format_path(node_store: &std::path::Path) -> std::path::PathBuf {
    let mut name = node_store.as_os_str().to_owned();
    name.push(".format");
    name.into()
}

/// The format kept beside `node_store`, `None` when none ever was.
pub(crate) fn kept(node_store: &std::path::Path) -> Result<Option<LogFormat>, SubstrateError> {
    let path = format_path(node_store);
    match std::fs::read_to_string(&path) {
        Ok(text) => LogFormat::parse(text.trim_end()).map(Some).ok_or_else(|| {
            SubstrateError::NodeStore(format!(
                "{} names no log format this version knows",
                path.display()
            ))
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(SubstrateError::NodeStore(format!(
            "{}: {e}",
            path.display()
        ))),
    }
}

/// Keep `format` beside `node_store`. After a crash the file is whole or
/// absent: it is written beside and renamed.
pub(crate) fn keep(node_store: &std::path::Path, format: LogFormat) -> Result<(), SubstrateError> {
    use std::io::Write as _;
    let path = format_path(node_store);
    let mut partial = path.clone().into_os_string();
    partial.push(".partial");
    let written = (|| {
        let mut file = std::fs::File::create(&partial)?;
        writeln!(file, "{}", format.as_str())?;
        file.sync_all()?;
        std::fs::rename(&partial, &path)?;
        // The rename is durable once the directory is. A bare file name is in
        // the current one.
        if !cfg!(unix) {
            return Ok(());
        }
        let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
        std::fs::File::open(dir.unwrap_or(std::path::Path::new(".")))?.sync_all()
    })();
    written
        .map_err(|e: std::io::Error| SubstrateError::NodeStore(format!("{}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A node store named by a bare file name keeps its format in the current
    /// directory, whose entry is synced as any other directory's is.
    #[test]
    fn a_bare_file_names_format_is_kept() {
        let name = format!("log-format-test-{}", std::process::id());
        let path = std::path::Path::new(&name);
        assert_eq!(kept(path).unwrap(), None);
        let wrote = keep(path, LogFormat::New);
        let read = kept(path);
        let _ = std::fs::remove_file(format_path(path));
        wrote.unwrap();
        assert_eq!(read.unwrap(), Some(LogFormat::New));
    }
}
