use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use libbox_sys as sys;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;

use crate::callback;
use crate::dialer::DialerInner;
use crate::error::{ErrorSlot, Result};

/// Bytes requested from the library per read.
const READ_CHUNK: usize = 64 * 1024;
/// Bytes handed to the library per write.
const WRITE_CHUNK: usize = 256 * 1024;

/// A TCP connection through an outbound.
///
/// Implements [`AsyncRead`] and [`AsyncWrite`]. A write is accepted once the
/// library copied it; its failure surfaces on the next write, flush or
/// shutdown. [`AsyncWrite::poll_shutdown`] half-closes the connection and
/// fails with [`io::ErrorKind::Unsupported`] when the outbound cannot.
/// Dropping a pending read keeps its data for the next read.
pub struct TcpStream {
    raw: sys::wlbox_tcp,
    _dialer: Arc<DialerInner>,
    read: ReadState,
    write: Option<oneshot::Receiver<Result<usize>>>,
    shutdown: ShutdownState,
}

enum ReadState {
    Idle,
    Pending(oneshot::Receiver<Result<Vec<u8>>>),
    Buffered { data: Vec<u8>, offset: usize },
    Eof,
}

enum ShutdownState {
    Open,
    Pending(oneshot::Receiver<Result<()>>),
    Done,
}

impl TcpStream {
    pub(crate) fn new(raw: sys::wlbox_tcp, dialer: Arc<DialerInner>) -> Self {
        Self {
            raw,
            _dialer: dialer,
            read: ReadState::Idle,
            write: None,
            shutdown: ShutdownState::Open,
        }
    }

    fn submit_read(&mut self) -> Result<oneshot::Receiver<Result<Vec<u8>>>> {
        let (user, receiver) = callback::reply::<Vec<u8>>();
        let mut error = ErrorSlot::new();
        // SAFETY: the handle is open; `user` matches `on_read`.
        let status =
            unsafe { sys::wlbox_tcp_read(self.raw, READ_CHUNK, Some(callback::on_read), user, error.as_mut_ptr()) };
        if status != sys::WLBOX_OK {
            // SAFETY: the library rejected the operation and kept no pointer.
            unsafe { callback::discard::<Vec<u8>>(user) };
            return Err(error.into_error(status));
        }
        Ok(receiver)
    }

    fn submit_write(&mut self, data: &[u8]) -> Result<oneshot::Receiver<Result<usize>>> {
        let (user, receiver) = callback::reply::<usize>();
        let mut error = ErrorSlot::new();
        // SAFETY: `data` is valid for the call, which copies it; `user` matches `on_write`.
        let status = unsafe {
            sys::wlbox_tcp_write(
                self.raw,
                data.as_ptr(),
                data.len(),
                Some(callback::on_write),
                user,
                error.as_mut_ptr(),
            )
        };
        if status != sys::WLBOX_OK {
            // SAFETY: the library rejected the operation and kept no pointer.
            unsafe { callback::discard::<usize>(user) };
            return Err(error.into_error(status));
        }
        Ok(receiver)
    }

    fn submit_shutdown(&mut self) -> Result<oneshot::Receiver<Result<()>>> {
        let (user, receiver) = callback::reply::<()>();
        let mut error = ErrorSlot::new();
        // SAFETY: the handle is open; `user` matches `on_done`.
        let status =
            unsafe { sys::wlbox_tcp_shutdown_write(self.raw, Some(callback::on_done), user, error.as_mut_ptr()) };
        if status != sys::WLBOX_OK {
            // SAFETY: the library rejected the operation and kept no pointer.
            unsafe { callback::discard::<()>(user) };
            return Err(error.into_error(status));
        }
        Ok(receiver)
    }

    /// Waits for the pending write, if any, and reports its failure.
    fn poll_write_done(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(receiver) = &mut self.write {
            let result = ready!(Pin::new(receiver).poll(cx));
            self.write = None;
            result.map_err(|_| callback::lost())??;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.read {
                ReadState::Eof => return Poll::Ready(Ok(())),
                ReadState::Buffered { data, offset } => {
                    let len = buf.remaining().min(data.len() - *offset);
                    buf.put_slice(&data[*offset..*offset + len]);
                    *offset += len;
                    if *offset == data.len() {
                        this.read = ReadState::Idle;
                    }
                    return Poll::Ready(Ok(()));
                }
                ReadState::Idle => {
                    if buf.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    this.read = ReadState::Pending(this.submit_read()?);
                }
                ReadState::Pending(receiver) => {
                    let result = ready!(Pin::new(receiver).poll(cx));
                    this.read = ReadState::Idle;
                    let data = result.map_err(|_| callback::lost())??;
                    this.read = if data.is_empty() {
                        ReadState::Eof
                    } else {
                        ReadState::Buffered { data, offset: 0 }
                    };
                }
            }
        }
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_write_done(cx))?;
        if !matches!(this.shutdown, ShutdownState::Open) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "write side is shut down",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let len = buf.len().min(WRITE_CHUNK);
        this.write = Some(this.submit_write(&buf[..len])?);
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_write_done(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_write_done(cx))?;
        loop {
            match &mut this.shutdown {
                ShutdownState::Done => return Poll::Ready(Ok(())),
                ShutdownState::Open => this.shutdown = ShutdownState::Pending(this.submit_shutdown()?),
                ShutdownState::Pending(receiver) => {
                    let result = ready!(Pin::new(receiver).poll(cx));
                    this.shutdown = ShutdownState::Done;
                    result.map_err(|_| callback::lost())??;
                }
            }
        }
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        // Pending operations complete with Closed and release their replies.
        // SAFETY: the handle is closed exactly once.
        unsafe { sys::wlbox_tcp_close(self.raw) };
    }
}

impl fmt::Debug for TcpStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpStream")
            .field("id", &self.raw.id)
            .finish_non_exhaustive()
    }
}
