//! A module for owned, mutable paths.
//!
//! This module provides a [`PathBuf`] struct that is an owned, mutable
//! counterpart to the [`Path`] slice. It provides methods for manipulating the
//! path in place, such as `push` and `pop`.

use super::path::Path;
use alloc::string::String;
use core::{borrow::Borrow, ops::Deref};

/// An owned, mutable path, akin to `String`.
///
/// This struct provides methods like `push` and `pop` that mutate the path
/// in place. It also implements `Deref` to [`Path`], meaning that all methods
/// on `Path` slices are available on `PathBuf` values as well.
#[derive(Debug, Eq, PartialEq, PartialOrd, Ord, Hash, Clone, Default)]
pub struct PathBuf {
    inner: String,
}

impl PathBuf {
    /// Creates a new, empty `PathBuf`.
    ///
    /// # Examples
    ///
    /// ```
    /// use libkernel_core::pathbuf::PathBuf;
    ///
    /// let path = PathBuf::new();
    /// assert_eq!(path.as_str(), "");
    /// ```
    pub fn new() -> Self {
        Self {
            inner: String::new(),
        }
    }

    /// Creates a new `PathBuf` with a given capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: String::with_capacity(capacity),
        }
    }

    /// Coerces to a [`Path`] slice.
    ///
    /// # Examples
    ///
    /// ```
    /// use libkernel_core::path::Path;
    /// use libkernel_core::pathbuf::PathBuf;
    ///
    /// let p = PathBuf::from("/test");
    /// assert_eq!(Path::new("/test"), p.as_path());
    /// ```
    pub fn as_path(&self) -> &Path {
        self
    }

    /// Extends `self` with `path`.
    ///
    /// If `path` is absolute, it replaces the current path.
    ///
    /// # Examples
    ///
    /// ```
    /// use libkernel_core::pathbuf::PathBuf;
    ///
    /// let mut path = PathBuf::from("/usr");
    /// path.push("bin");
    /// assert_eq!(path.as_str(), "/usr/bin");
    ///
    /// let mut path2 = PathBuf::from("/tmp");
    /// path2.push("/etc/passwd");
    /// assert_eq!(path2.as_str(), "/etc/passwd");
    /// ```
    pub fn push<P: AsRef<Path>>(&mut self, path: P) {
        let path = path.as_ref();

        if path.is_absolute() {
            self.inner = path.as_str().into();
            return;
        }

        if !self.inner.is_empty() && !self.inner.ends_with('/') {
            self.inner.push('/');
        }

        self.inner.push_str(path.as_str());
    }

    /// Truncates `self` to its parent.
    ///
    /// Returns `true` if the path was truncated, `false` otherwise.
    ///
    /// # Examples
    ///
    /// ```
    /// use libkernel_core::pathbuf::PathBuf;
    ///
    /// let mut path = PathBuf::from("/a/b/c");
    /// assert!(path.pop());
    /// assert_eq!(path.as_str(), "/a/b");
    /// assert!(path.pop());
    /// assert_eq!(path.as_str(), "/a");
    /// assert!(!path.pop());
    /// assert_eq!(path.as_str(), "/a");
    /// ```
    pub fn pop(&mut self) -> bool {
        match self.as_path().parent() {
            Some(parent) => {
                self.inner.truncate(parent.as_str().len());
                true
            }
            None => false,
        }
    }

    /// Updates the file name of the path.
    ///
    /// If there is no file name, it is appended. Otherwise, the existing
    /// file name is replaced.
    ///
    /// # Examples
    ///
    /// ```
    /// use libkernel_core::pathbuf::PathBuf;
    ///
    /// let mut path = PathBuf::from("/tmp/foo");
    /// path.set_file_name("bar.txt");
    /// assert_eq!(path.as_str(), "/tmp/bar.txt");
    ///
    /// let mut path2 = PathBuf::from("/tmp");
    /// path2.set_file_name("foo");
    /// assert_eq!(path2.as_str(), "/tmp/foo");
    /// ```
    pub fn set_file_name<S: AsRef<str>>(&mut self, file_name: S) {
        if self.as_path().file_name().is_some() {
            self.pop();
        }

        self.push(Path::new(file_name.as_ref()));
    }
}

impl<T: AsRef<str>> From<T> for PathBuf {
    fn from(s: T) -> Self {
        Self {
            inner: s.as_ref().into(),
        }
    }
}

impl Deref for PathBuf {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        Path::new(&self.inner)
    }
}

impl Borrow<Path> for PathBuf {
    fn borrow(&self) -> &Path {
        self
    }
}
