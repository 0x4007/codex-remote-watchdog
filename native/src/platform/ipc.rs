//! Bounded private worker channel with optional Unix descriptor transfer.
//!
//! Every frame is a big-endian 32-bit length followed by one JSON value. The
//! channel is a socketpair created for one invocation; it is never a named
//! socket. At most one descriptor may accompany a response, is installed with
//! close-on-exec immediately, and is rejected unless the receiver expected that
//! descriptor role.

use serde::de::DeserializeOwned;
use serde::Serialize;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

pub const MAX_FRAME_BYTES: usize = 320 * 1024;
/// Supervisor-to-worker replies may contain two raw process streams of at most
pub const MAX_SUPERVISOR_REPLY_FRAME_BYTES: usize = 4 * (2 * 1024 * 1024) + 64 * 1024;
const HEADER_BYTES: usize = 4;
const MAX_DESCRIPTORS: usize = 1;

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("worker channel I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("worker channel frame exceeds the bound")]
    FrameTooLarge,
    #[error("worker channel JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("worker channel descriptor contract was violated")]
    DescriptorContract,
    #[error("worker channel timed out")]
    Timeout,
}

#[derive(Debug)]
pub struct Received<T> {
    pub value: T,
    pub descriptor: Option<OwnedFd>,
}

struct BoundedWriter {
    bytes: Vec<u8>,
    limit: usize,
    too_large: bool,
}

impl BoundedWriter {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
            too_large: false,
        }
    }
}

impl Write for BoundedWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if self.bytes.len().saturating_add(buffer.len()) > self.limit {
            self.too_large = true;
            return Err(io::Error::other("worker-channel frame exceeds the bound"));
        }
        self.bytes.extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug)]
pub struct FdChannel {
    stream: UnixStream,
    send_max_frame: usize,
    recv_max_frame: usize,
}

impl FdChannel {
    pub fn pair() -> io::Result<(Self, Self)> {
        let (a, b) = UnixStream::pair()?;
        Ok((Self::from_stream(a), Self::from_stream(b)))
    }

    pub fn broker_pair() -> io::Result<(Self, Self)> {
        let (supervisor, worker) = UnixStream::pair()?;
        Ok((
            Self {
                stream: supervisor,
                send_max_frame: MAX_SUPERVISOR_REPLY_FRAME_BYTES,
                recv_max_frame: MAX_FRAME_BYTES,
            },
            Self {
                stream: worker,
                send_max_frame: MAX_FRAME_BYTES,
                recv_max_frame: MAX_SUPERVISOR_REPLY_FRAME_BYTES,
            },
        ))
    }

    pub fn from_stream(stream: UnixStream) -> Self {
        Self {
            stream,
            send_max_frame: MAX_FRAME_BYTES,
            recv_max_frame: MAX_FRAME_BYTES,
        }
    }

    pub(crate) fn from_worker_stream(stream: UnixStream) -> Self {
        Self {
            stream,
            send_max_frame: MAX_FRAME_BYTES,
            recv_max_frame: MAX_SUPERVISOR_REPLY_FRAME_BYTES,
        }
    }

    pub fn into_owned_fd(self) -> std::os::fd::OwnedFd {
        self.stream.into()
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            stream: self.stream.try_clone()?,
            send_max_frame: self.send_max_frame,
            recv_max_frame: self.recv_max_frame,
        })
    }

    pub fn set_deadline(&self, deadline: Duration) -> io::Result<()> {
        self.stream.set_read_timeout(Some(deadline))?;
        self.stream.set_write_timeout(Some(deadline))
    }

    pub fn send<T: Serialize>(&mut self, value: &T) -> Result<(), IpcError> {
        self.send_with_descriptor(value, None)
    }

    pub fn send_with_descriptor<T: Serialize>(
        &mut self,
        value: &T,
        descriptor: Option<RawFd>,
    ) -> Result<(), IpcError> {
        let mut writer = BoundedWriter::new(self.send_max_frame);
        let result = serde_json::to_writer(&mut writer, value);
        if writer.too_large {
            return Err(IpcError::FrameTooLarge);
        }
        result?;
        send_frame(&self.stream, &writer.bytes, descriptor)
    }

    pub fn recv<T: DeserializeOwned>(&mut self) -> Result<Received<T>, IpcError> {
        let (body, descriptors) = recv_frame(&self.stream, self.recv_max_frame)?;
        if descriptors.len() > MAX_DESCRIPTORS {
            for descriptor in descriptors {
                drop(descriptor);
            }
            return Err(IpcError::DescriptorContract);
        }
        let value = serde_json::from_slice(&body)?;
        Ok(Received {
            value,
            descriptor: descriptors.into_iter().next(),
        })
    }

    pub fn request<T: Serialize, R: DeserializeOwned>(
        &mut self,
        value: &T,
        deadline: Duration,
    ) -> Result<Received<R>, IpcError> {
        self.set_deadline(deadline)?;
        self.send(value)?;
        self.recv()
    }
}

impl IpcError {
    pub fn is_closed(&self) -> bool {
        matches!(
            self,
            Self::Io(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::BrokenPipe
                )
        )
    }
}

fn send_frame(stream: &UnixStream, body: &[u8], descriptor: Option<RawFd>) -> Result<(), IpcError> {
    let header = (body.len() as u32).to_be_bytes();
    let mut header_offset = 0;
    let mut body_offset = 0;
    let mut descriptor = descriptor;
    while header_offset < HEADER_BYTES || body_offset < body.len() {
        let (pointer, length) = if header_offset < HEADER_BYTES {
            (
                header[header_offset..].as_ptr() as *mut libc::c_void,
                HEADER_BYTES - header_offset,
            )
        } else {
            (
                body[body_offset..].as_ptr() as *mut libc::c_void,
                body.len() - body_offset,
            )
        };
        let mut iov = [libc::iovec {
            iov_base: pointer,
            iov_len: length,
        }];
        let mut control = [0_u8; 64];
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = iov.as_mut_ptr();
        message.msg_iovlen = 1;
        if let Some(fd) = descriptor {
            message.msg_control = control.as_mut_ptr() as *mut libc::c_void;
            message.msg_controllen =
                unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as _;
            let cmsg = unsafe { libc::CMSG_FIRSTHDR(&message) };
            if cmsg.is_null() {
                return Err(IpcError::DescriptorContract);
            }
            unsafe {
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
                std::ptr::write_unaligned(libc::CMSG_DATA(cmsg) as *mut RawFd, fd);
            }
        }
        // SAFETY: the current header/body slice and optional control buffer are
        // live for the duration of the call.
        let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &message, libc::MSG_NOSIGNAL) };
        if sent < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(IpcError::Io(error));
        }
        if sent == 0 {
            return Err(IpcError::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                "short worker-channel send",
            )));
        }
        let sent = sent as usize;
        if header_offset < HEADER_BYTES {
            header_offset += sent;
        } else {
            body_offset += sent;
        }
        descriptor = None;
    }
    Ok(())
}

fn recv_frame(stream: &UnixStream, max_frame: usize) -> Result<(Vec<u8>, Vec<OwnedFd>), IpcError> {
    let mut stream = stream;
    let mut header = [0_u8; HEADER_BYTES];
    let mut filled = 0;
    let mut descriptors = Vec::new();
    while filled < HEADER_BYTES {
        let mut control = [0_u8; 64];
        let mut iov = [libc::iovec {
            iov_base: header[filled..].as_mut_ptr() as *mut libc::c_void,
            iov_len: HEADER_BYTES - filled,
        }];
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = iov.as_mut_ptr();
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr() as *mut libc::c_void;
        message.msg_controllen = control.len() as _;
        // SAFETY: all pointers in `message` refer to live stack storage.
        let received = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut message, 0) };
        if received < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(IpcError::Io(error));
        }
        if received == 0 {
            return Err(IpcError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "worker channel closed",
            )));
        }
        if (message.msg_flags & libc::MSG_TRUNC) != 0 {
            let _ = receive_descriptors(&message);
            return Err(IpcError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "short worker-channel header",
            )));
        }
        if (message.msg_flags & libc::MSG_CTRUNC) != 0 {
            let _ = receive_descriptors(&message);
            return Err(IpcError::DescriptorContract);
        }
        let received_descriptors = receive_descriptors(&message)?;
        if filled == 0 {
            descriptors = received_descriptors;
        } else if !received_descriptors.is_empty() {
            return Err(IpcError::DescriptorContract);
        }
        filled += received as usize;
    }
    let length = u32::from_be_bytes(header) as usize;
    if length > max_frame {
        return Err(IpcError::FrameTooLarge);
    }
    let mut body = vec![0_u8; length];
    let mut read = 0;
    while read < body.len() {
        match stream.read(&mut body[read..]) {
            Ok(0) => {
                return Err(IpcError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "worker channel closed",
                )));
            }
            Ok(count) => read += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(IpcError::Io(error)),
        }
    }
    Ok((body, descriptors))
}

fn receive_descriptors(message: &libc::msghdr) -> Result<Vec<OwnedFd>, IpcError> {
    let mut descriptors = Vec::new();
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(message) };
    while !cmsg.is_null() {
        let header = unsafe { &*cmsg };
        if header.cmsg_level == libc::SOL_SOCKET && header.cmsg_type == libc::SCM_RIGHTS {
            let payload = header.cmsg_len as usize - unsafe { libc::CMSG_LEN(0) } as usize;
            let count = payload / std::mem::size_of::<RawFd>();
            for index in 0..count {
                let slot = unsafe {
                    (libc::CMSG_DATA(cmsg) as *const u8).add(index * std::mem::size_of::<RawFd>())
                        as *const RawFd
                };
                let raw = unsafe { std::ptr::read_unaligned(slot) };
                if raw < 0 {
                    return Err(IpcError::DescriptorContract);
                }
                // SAFETY: recvmsg transferred ownership of each SCM_RIGHTS fd.
                let descriptor = unsafe { OwnedFd::from_raw_fd(raw) };
                set_cloexec(descriptor.as_raw_fd())?;
                descriptors.push(descriptor);
            }
        }
        cmsg = unsafe { libc::CMSG_NXTHDR(message, cmsg) };
    }
    if descriptors.len() > MAX_DESCRIPTORS {
        return Err(IpcError::DescriptorContract);
    }
    Ok(descriptors)
}

fn set_cloexec(fd: RawFd) -> Result<(), IpcError> {
    // SAFETY: fcntl only inspects or changes flags on the transferred descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(IpcError::Io(io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use std::io::Write;

    #[derive(Debug, Deserialize, PartialEq, Serialize)]
    struct Fixture {
        id: u64,
        value: String,
    }

    #[test]
    fn bounded_frame_round_trip_and_descriptor_contract() {
        let (mut a, mut b) = FdChannel::pair().unwrap();
        let value = Fixture {
            id: 7,
            value: "worker".to_owned(),
        };
        a.send(&value).unwrap();
        let received: Received<Fixture> = b.recv().unwrap();
        assert_eq!(received.value, value);
        assert!(received.descriptor.is_none());

        let file = std::fs::File::open("/dev/null").unwrap();
        a.send_with_descriptor(&value, Some(file.as_raw_fd()))
            .unwrap();
        let received: Received<Fixture> = b.recv().unwrap();
        assert_eq!(received.value.id, 7);
        assert!(received.descriptor.is_some());

        let mut oversized = Vec::new();
        oversized.extend_from_slice(&((MAX_FRAME_BYTES + 1) as u32).to_be_bytes());
        let mut writer = &a.stream;
        writer.write_all(&oversized).unwrap();
        assert!(matches!(b.recv::<Fixture>(), Err(IpcError::FrameTooLarge)));
    }

    #[test]
    fn wrong_descriptor_count_is_rejected_without_leaking() {
        let (a, mut b) = FdChannel::pair().unwrap();
        let value = Fixture {
            id: 1,
            value: "x".to_owned(),
        };
        let f1 = std::fs::File::open("/dev/null").unwrap();
        let f2 = std::fs::File::open("/dev/null").unwrap();
        // Send two descriptors manually to exercise the receiver's invariant.
        let body = serde_json::to_vec(&value).unwrap();
        let header = (body.len() as u32).to_be_bytes();
        let mut iov = [
            libc::iovec {
                iov_base: header.as_ptr() as *mut libc::c_void,
                iov_len: header.len(),
            },
            libc::iovec {
                iov_base: body.as_ptr() as *mut libc::c_void,
                iov_len: body.len(),
            },
        ];
        let mut control = [0_u8; 128];
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = iov.as_mut_ptr();
        message.msg_iovlen = 2;
        message.msg_control = control.as_mut_ptr() as *mut libc::c_void;
        message.msg_controllen = unsafe { libc::CMSG_SPACE(8) } as _;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&message);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(8) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(cmsg) as *mut RawFd, f1.as_raw_fd());
            std::ptr::write_unaligned((libc::CMSG_DATA(cmsg) as *mut RawFd).add(1), f2.as_raw_fd());
            assert_eq!(
                libc::sendmsg(a.stream.as_raw_fd(), &message, libc::MSG_NOSIGNAL),
                (HEADER_BYTES + body.len()) as isize
            );
        }
        assert!(matches!(
            b.recv::<Fixture>(),
            Err(IpcError::DescriptorContract)
        ));
    }
}
