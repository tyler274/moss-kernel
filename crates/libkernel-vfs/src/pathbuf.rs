//! A module for owned, mutable paths.
//!
//! Re-exports [`PathBuf`] from `libkernel-core`.

pub use libkernel_core::pathbuf::PathBuf;

#[cfg(test)]
mod tests {
    use super::PathBuf;

    #[test]
    fn test_push() {
        let mut p = PathBuf::from("/a/b");
        p.push("c");
        assert_eq!(p.as_str(), "/a/b/c");

        let mut p2 = PathBuf::from("/a/b/");
        p2.push("c");
        assert_eq!(p2.as_str(), "/a/b/c");

        let mut p3 = PathBuf::from("a");
        p3.push("b");
        assert_eq!(p3.as_str(), "a/b");

        let mut p4 = PathBuf::new();
        p4.push("a");
        assert_eq!(p4.as_str(), "a");

        let mut p5 = PathBuf::from("/a/b/");
        p5.push("c/d");
        assert_eq!(p5.as_str(), "/a/b/c/d");
    }

    #[test]
    fn test_pop() {
        let mut p = PathBuf::from("/a/b/c");
        assert!(p.pop());
        assert_eq!(p.as_str(), "/a/b");
        assert!(p.pop());
        assert_eq!(p.as_str(), "/a");
        assert!(!p.pop());
        assert_eq!(p.as_str(), "/a");

        let mut p2 = PathBuf::from("a/b");
        assert!(p2.pop());
        assert_eq!(p2.as_str(), "a");
        assert!(!p2.pop());
    }

    #[test]
    fn test_set_file_name() {
        let mut p = PathBuf::from("/a/b");
        p.set_file_name("c");
        assert_eq!(p.as_str(), "/a/c");

        let mut p2 = PathBuf::from("/a/");
        p2.set_file_name("b");
        assert_eq!(p2.as_str(), "/a/b");
    }

    #[test]
    fn test_deref() {
        let p = PathBuf::from("/a/b/c");
        assert!(p.is_absolute());
    }
}
