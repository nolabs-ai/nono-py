//! The control socket between a caller and its supervisor.
//!
//! EOF is not a reliable sign that the other side is gone, because an unrelated
//! fork can hold a copy of its socket. This type therefore watches the process too.

use std::{
    cell::Cell,
    io::{self, ErrorKind, Read, Write},
    net::Shutdown,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::net::UnixStream,
    },
    ptr,
    time::Duration,
};

/// `kevent` rejects very long timeouts.
const LONGEST_WAIT: Duration = Duration::from_secs(3600);
const IDLE_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    PeerExited,
    /// A process from [`Peer::watch_exit`] exited.
    ChildExited,
    /// The descriptor has data or reached EOF.
    Ready(RawFd),
}

pub struct Peer {
    stream: UnixStream,
    queue: OwnedFd,
    pid: i32,
    /// The kernel reports an exit only once.
    exited: Cell<bool>,
    on_idle: Box<dyn Fn()>,
}

impl Peer {
    /// `on_idle` runs about once per second while a read, a write or
    /// [`Peer::finish`] waits.
    pub fn new(stream: UnixStream, pid: i32, on_idle: impl Fn() + 'static) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        // SAFETY: kqueue returns a new descriptor or -1.
        let queue = unsafe { libc::kqueue() };
        if queue < 0 {
            return Err(io::Error::last_os_error());
        }
        let peer = Self {
            stream,
            // SAFETY: the descriptor is new and has no other owner.
            queue: unsafe { OwnedFd::from_raw_fd(queue) },
            pid,
            exited: Cell::new(false),
            on_idle: Box::new(on_idle),
        };
        match peer.watch_exit(pid) {
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => peer.exited.set(true),
            result => result?,
        }
        Ok(peer)
    }

    pub fn socket(&self) -> RawFd {
        self.stream.as_raw_fd()
    }

    pub fn watch_exit(&self, pid: i32) -> io::Result<()> {
        self.add(pid as usize, libc::EVFILT_PROC, 0, libc::NOTE_EXIT)
    }

    /// Waits for an exit or for one of `readable`. Returns `None` after `timeout`,
    /// or earlier.
    pub fn wait(&self, readable: &[RawFd], timeout: Option<Duration>) -> io::Result<Option<Event>> {
        for fd in readable {
            self.add(*fd as usize, libc::EVFILT_READ, libc::EV_ONESHOT, 0)?;
        }
        self.next(timeout)
    }

    /// Ends the conversation and waits until the peer has exited. A fork of this
    /// process can hold a copy of the socket, so closing it would not be enough.
    pub fn finish(self) -> io::Result<()> {
        // This fails when the peer has already closed its end.
        let _ = self.stream.shutdown(Shutdown::Both);
        while !self.exited.get() {
            if self.next(Some(IDLE_INTERVAL))?.is_none() {
                (self.on_idle)();
            }
        }
        Ok(())
    }

    fn add(&self, ident: usize, filter: i16, flags: u16, fflags: u32) -> io::Result<()> {
        let change = libc::kevent {
            ident,
            filter,
            flags: libc::EV_ADD | flags,
            fflags,
            data: 0,
            udata: ptr::null_mut(),
        };
        // SAFETY: the change is valid, and there is no event buffer.
        let result = unsafe {
            libc::kevent(
                self.queue.as_raw_fd(),
                &change,
                1,
                ptr::null_mut(),
                0,
                ptr::null(),
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn next(&self, timeout: Option<Duration>) -> io::Result<Option<Event>> {
        if self.exited.get() {
            return Ok(Some(Event::PeerExited));
        }
        let timeout = timeout.unwrap_or(LONGEST_WAIT).min(LONGEST_WAIT);
        let timeout = libc::timespec {
            tv_sec: timeout.as_secs() as libc::time_t,
            tv_nsec: timeout.subsec_nanos().into(),
        };
        let mut event = libc::kevent {
            ident: 0,
            filter: 0,
            flags: 0,
            fflags: 0,
            data: 0,
            udata: ptr::null_mut(),
        };
        // SAFETY: the buffer has room for one event.
        let count = unsafe {
            libc::kevent(
                self.queue.as_raw_fd(),
                ptr::null(),
                0,
                &mut event,
                1,
                &timeout,
            )
        };
        if count < 0 {
            let error = io::Error::last_os_error();
            return match error.kind() {
                ErrorKind::Interrupted => Ok(None),
                _ => Err(error),
            };
        }
        if count == 0 {
            return Ok(None);
        }
        let (ident, filter) = (event.ident, event.filter);
        Ok(Some(if filter != libc::EVFILT_PROC {
            Event::Ready(ident as RawFd)
        } else if ident == self.pid as usize {
            self.exited.set(true);
            Event::PeerExited
        } else {
            Event::ChildExited
        }))
    }

    /// Repeats a socket operation until it can proceed. Returns `None` when it
    /// cannot proceed and the peer is gone.
    fn repeat<T>(
        &self,
        filter: i16,
        mut operation: impl FnMut(&UnixStream) -> io::Result<T>,
    ) -> io::Result<Option<T>> {
        loop {
            // Read the flag first: data that the peer sent before it exited is
            // already in the socket now.
            let exited = self.exited.get();
            match operation(&self.stream) {
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                result => return result.map(Some),
            }
            if exited {
                return Ok(None);
            }
            self.add(self.socket() as usize, filter, libc::EV_ONESHOT, 0)?;
            if self.next(Some(IDLE_INTERVAL))?.is_none() {
                (self.on_idle)();
            }
        }
    }
}

impl Read for Peer {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.repeat(libc::EVFILT_READ, |mut stream| stream.read(buffer))?;
        Ok(read.unwrap_or(0))
    }
}

impl Write for Peer {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.repeat(libc::EVFILT_WRITE, |mut stream| stream.write(buffer))?
            .ok_or_else(|| ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
