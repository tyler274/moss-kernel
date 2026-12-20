use super::TtyInputHandler;
use super::meta::TtyMetadata;
use crate::console::Console;
use crate::kernel::kpipe::KPipe;
use crate::kernel::rand::entropy_pool;
use crate::process::thread_group::Pgid;
use crate::process::thread_group::signal::SigId;
use crate::process::thread_group::signal::kill::send_signal_to_pg;
use crate::sched::current_work;
use crate::sync::{CondVar, SpinLock};
use alloc::sync::Arc;
use libkernel::error::Result;
use libkernel::sync::condvar::WakeupType;
use libkernel_tty::{EditAction, LineEditor, TtySignal};

pub struct TtyInputCooker {
    cooked_buf: KPipe,
    eof_pending: CondVar<bool>,
    editor: LineEditor,
    console: Arc<dyn Console>,
    meta: Arc<SpinLock<TtyMetadata>>,
}

impl TtyInputCooker {
    pub fn new(console: Arc<dyn Console>, meta: Arc<SpinLock<TtyMetadata>>) -> Result<Self> {
        Ok(Self {
            editor: LineEditor::with_capacity(1024),
            eof_pending: CondVar::new(false),
            cooked_buf: KPipe::new()?,
            console,
            meta,
        })
    }

    pub fn cooked_buf_pipe(&self) -> KPipe {
        self.cooked_buf.clone()
    }

    pub fn eof_pending(&self) -> &CondVar<bool> {
        &self.eof_pending
    }
}

impl TtyInputHandler for SpinLock<TtyInputCooker> {
    fn push_byte(&self, byte: u8) {
        let mut this = self.lock_save_irq();
        let termios = this.meta.lock_save_irq().termios;

        // Seed the entropy pool.
        //
        // SAFETY: A console interrupt isn't periodic.
        entropy_pool().add_temporal_entropy();

        let action = this
            .editor
            .process_byte(byte, termios.c_lflag, &termios.c_cc);

        match action {
            EditAction::Signal { signal, echo } => {
                let console_clone = this.console.clone();
                let pgid: Pgid = {
                    let meta = this.meta.lock_save_irq();
                    meta.fg_pg
                        .unwrap_or_else(|| *current_work().process.pgid.lock_save_irq())
                };
                drop(this);

                let sig = match signal {
                    TtySignal::Int => SigId::SIGINT,
                    TtySignal::Quit => SigId::SIGQUIT,
                    TtySignal::Tstp => SigId::SIGTSTP,
                };
                send_signal_to_pg(pgid, sig);

                if let Some(display) = echo {
                    console_clone.write_buf(display);
                }
            }
            EditAction::RawByte { byte, echo } => {
                if this.cooked_buf.try_push(byte).is_ok() && echo {
                    this.console.write_buf(&[byte]);
                }
            }
            EditAction::FlushLine { echo_crlf } => {
                if echo_crlf {
                    this.console.write_buf(b"\r\n");
                }
                let TtyInputCooker {
                    editor, cooked_buf, ..
                } = &mut *this;
                cooked_buf.try_push_slice(editor.pending());
                editor.clear();
            }
            EditAction::EchoErase { count } => {
                for _ in 0..count {
                    this.console.write_buf(b"\x08 \x08");
                }
            }
            EditAction::Eof => {
                this.eof_pending.update(|s| {
                    *s = true;
                    WakeupType::One
                });
            }
            EditAction::EchoByte(b) => {
                this.console.write_buf(&[b]);
            }
            EditAction::None => {}
        }
    }
}
