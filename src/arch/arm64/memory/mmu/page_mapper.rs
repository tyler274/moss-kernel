use libkernel::{
    error::Result,
    memory::address::TPA,
    memory::paging::{PageTableMapper, PgTable, PgTableArray},
};

use crate::memory::PageOffsetTranslator;

pub struct PageOffsetPgTableMapper {}

impl PageTableMapper for PageOffsetPgTableMapper {
    unsafe fn with_page_table<T: PgTable, R>(
        &mut self,
        pa: TPA<PgTableArray<T>>,
        f: impl FnOnce(*mut PgTableArray<T>) -> R,
    ) -> Result<R> {
        Ok(f(pa.to_va::<PageOffsetTranslator>().as_ptr_mut()))
    }
}
