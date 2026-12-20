//! A module for path manipulation that works with string slices.
//!
//! Re-exports [`Path`] and [`Components`] from `libkernel-core` so
//! `libkernel-vfs` stays `#![forbid(unsafe_code)]`.

pub use libkernel_core::path::{Components, Path};

#[cfg(test)]
mod tests {
    use super::Path;
    use alloc::vec::Vec;

    #[test]
    fn test_new_path() {
        let p = Path::new("/a/b/c");
        assert_eq!(p.as_str(), "/a/b/c");
    }

    #[test]
    fn test_is_absolute() {
        assert!(Path::new("/").is_absolute());
        assert!(Path::new("/a/b").is_absolute());
        assert!(!Path::new("a/b").is_absolute());
        assert!(!Path::new("").is_absolute());
    }

    #[test]
    fn test_is_relative() {
        assert!(Path::new("a/b").is_relative());
        assert!(Path::new("").is_relative());
        assert!(!Path::new("/a/b").is_relative());
    }

    #[test]
    fn test_components() {
        let p = Path::new("/a/b/c");
        let mut comps = p.components();
        assert_eq!(comps.next(), Some("a"));
        assert_eq!(comps.next(), Some("b"));
        assert_eq!(comps.next(), Some("c"));
        assert_eq!(comps.next(), None);

        let p2 = Path::new("a//b/./c/");
        assert_eq!(p2.components().collect::<Vec<_>>(), vec!["a", "b", "c"]);
    }

    #[test]
    fn test_join() {
        assert_eq!(Path::new("/a/b").join(Path::new("c/d")), "/a/b/c/d".into());
        assert_eq!(Path::new("/a/b/").join(Path::new("c")), "/a/b/c".into());
        assert_eq!(Path::new("a").join(Path::new("b")), "a/b".into());
        assert_eq!(Path::new("/a").join(Path::new("/b")), "/b".into());
        assert_eq!(Path::new("").join(Path::new("a")), "a".into());
    }

    #[test]
    fn test_strip_prefix() {
        let p = Path::new("/a/b/c");
        assert_eq!(p.strip_prefix(Path::new("/a")), Some(Path::new("b/c")));
        assert_eq!(p.strip_prefix(Path::new("/a/b")), Some(Path::new("c")));
        assert_eq!(p.strip_prefix(Path::new("/a/b/c")), Some(Path::new("")));
        assert_eq!(p.strip_prefix(Path::new("/d")), None);
        assert_eq!(p.strip_prefix(Path::new("/a/b/c/d")), None);
        assert_eq!(Path::new("/a/bc").strip_prefix(Path::new("/a/b")), None);
    }

    #[test]
    fn test_parent() {
        assert_eq!(Path::new("/a/b/c").parent(), Some(Path::new("/a/b")));
        assert_eq!(Path::new("/a/b").parent(), Some(Path::new("/a")));
        assert_eq!(Path::new("/a").parent(), None);
        assert_eq!(Path::new("/").parent(), None);
        assert_eq!(Path::new("a/b").parent(), Some(Path::new("a")));
        assert_eq!(Path::new("a").parent(), None);
    }

    #[test]
    fn test_file_name() {
        assert_eq!(Path::new("/a/b/c.txt").file_name(), Some("c.txt"));
        assert_eq!(Path::new("/a/b/").file_name(), Some("b"));
        assert_eq!(Path::new("c.txt").file_name(), Some("c.txt"));
        assert_eq!(Path::new("/").file_name(), None);
        assert_eq!(Path::new(".").file_name(), None);
    }
}
