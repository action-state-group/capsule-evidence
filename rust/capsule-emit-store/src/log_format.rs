//! The two formats of a log (Go `log_format.go`).
//!
//! A log has one format, from its first entry on (profile P-75): the older
//! leaf, or the leaf of CLL -04. Checkpoints of both are signed in the -04
//! claims; an older log may also hold ones an earlier release signed in the
//! draft -01 claims. A new log starts in [`LogFormat::New`]; a stored one is continued
//! in its own. Only a book on a log in the new format answers evidence
//! requests under the profile.

use crate::substrate::SubstrateError;
use cll::mmr::{self, Hash, InclusionProof, LeafFormat, MemoryNodeStore, NodeAppender, NodeReader};

/// The format of a log's leaves, or of a stored checkpoint's claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogFormat {
    /// The leaf of CLL -02, or the claims of draft -01: every log started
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

/// The file with the nodes of the log at `path`, and the log's format, which
/// where the file is tells. An older log's file is `path` itself. A new log's
/// is `nodes` in a directory at `path`: a version that knows only the older
/// format opens `path` as a file, so it refuses the log instead of appending
/// older leaves to it.
///
/// `stored` is the format of the log's last checkpoint, if it has one. With
/// nothing at `path`, the log starts in it, or in the new format.
pub(crate) fn node_file(
    path: &std::path::Path,
    stored: Option<LogFormat>,
) -> Result<(std::path::PathBuf, LogFormat), SubstrateError> {
    let located = (|| {
        let format = match std::fs::metadata(path) {
            Ok(at) if at.is_dir() => LogFormat::New,
            Ok(_) => LogFormat::Older,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => stored.unwrap_or(LogFormat::New),
            Err(e) => return Err(e),
        };
        if format == LogFormat::Older {
            return Ok((path.to_path_buf(), format));
        }
        let nodes = path.join("nodes");
        match std::fs::create_dir(path) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        if !nodes.exists() {
            for entry in std::fs::read_dir(path)? {
                if entry?.file_name() != "nodes" {
                    return Err(std::io::Error::other("a directory that holds no log"));
                }
            }
        }
        // Never truncated: another opener may have made it since.
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&nodes)?;
        // The two names are durable once their directories are. That is made
        // sure on every open before the first node, since an earlier one may
        // have failed here. A bare name is in the current directory.
        if cfg!(unix) && file.metadata()?.len() == 0 {
            let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
            std::fs::File::open(path)?.sync_all()?;
            std::fs::File::open(parent.unwrap_or(std::path::Path::new(".")))?.sync_all()?;
        }
        Ok((nodes, format))
    })();
    located
        .map_err(|e: std::io::Error| SubstrateError::NodeStore(format!("{}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A log named by a bare name is kept in the current directory, whose entry
    /// is synced as any other directory's is.
    #[test]
    fn a_bare_name_is_in_the_current_directory() {
        let name = format!("log-format-test-{}", std::process::id());
        let path = std::path::Path::new(&name);
        let made = node_file(path, None);
        let again = node_file(path, None);
        let _ = std::fs::remove_dir_all(path);
        assert_eq!(made.unwrap(), (path.join("nodes"), LogFormat::New));
        assert_eq!(again.unwrap(), (path.join("nodes"), LogFormat::New));
    }

    /// Openers that race to start one log keep each other's nodes.
    #[test]
    fn starting_a_log_never_truncates_its_nodes() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        for round in 0..20 {
            let path = dir.path().join(format!("log-{round}"));
            let start = std::sync::Barrier::new(8);
            std::thread::scope(|s| {
                for _ in 0..8 {
                    s.spawn(|| {
                        start.wait();
                        let (nodes, _) = node_file(&path, None).unwrap();
                        let mut file = std::fs::OpenOptions::new()
                            .append(true)
                            .open(nodes)
                            .unwrap();
                        file.write_all(&[7; 32]).unwrap();
                    });
                }
            });
            assert_eq!(std::fs::metadata(path.join("nodes")).unwrap().len(), 8 * 32);
        }
    }

    #[test]
    fn a_log_is_not_started_under_a_missing_directory() {
        let dir = tempfile::tempdir().unwrap();
        assert!(node_file(&dir.path().join("missing").join("log"), None).is_err());
        assert!(!dir.path().join("missing").exists());
    }

    #[test]
    fn a_directory_that_holds_no_log_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("other"), "").unwrap();
        assert!(node_file(dir.path(), None).is_err());
    }
}
