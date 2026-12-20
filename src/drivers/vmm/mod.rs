//! Hypervisor / Virtual Machine Monitor drivers (`/dev/kvm` via AMD SVM).

pub mod kvm;
pub use libkernel_nested_svm as nested;
pub mod npt;
