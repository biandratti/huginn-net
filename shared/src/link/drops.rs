//! What the kernel drops from a socket because it is not read in time (Linux).

use super::capture::invalid;
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, netlink, recv, send, socket_with,
};
use std::fs::File;
use std::io;
use std::os::fd::{IntoRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;

/// Size of a message header (`struct nlmsghdr`).
const HEADER: usize = 16;
/// Size of what comes before the attributes of a socket (`struct packet_diag_msg`).
const SOCKET: usize = 16;
/// `NLMSG_ERROR` and `NLMSG_DONE` of `linux/netlink.h`.
const ERROR: u16 = 2;
const DONE: u16 = 3;
/// `SOCK_DIAG_BY_FAMILY` of `linux/sock_diag.h`.
const SOCK_DIAG_BY_FAMILY: u16 = 20;
/// `NLM_F_REQUEST | NLM_F_DUMP` of `linux/netlink.h`: every socket.
const REQUEST_ALL: u16 = 0x0301;
/// `AF_PACKET`.
const PACKET: u8 = 17;
/// `PACKET_SHOW_MEMINFO` and `PACKET_DIAG_MEMINFO` of `linux/packet_diag.h`.
const SHOW_MEMORY: u32 = 0x10;
const MEMORY: u16 = 6;
/// Where the drops are in the memory attribute: `SK_MEMINFO_DROPS` of `linux/sock_diag.h`.
const DROPS_AT: usize = 8 * 4;
/// The kernel sends at most this in one read.
const REPLY_SIZE: usize = 32_768;

/// A new socket for packets without their link header, and its number. It gets none until it is
/// bound to an interface.
pub(super) fn packet_socket() -> io::Result<(RawFd, u64)> {
    let socket = socket_with(AddressFamily::PACKET, SocketType::DGRAM, SocketFlags::CLOEXEC, None)?;
    let socket = File::from(socket);
    let number = socket.metadata()?.ino();
    Ok((socket.into_raw_fd(), number))
}

/// Reads how many packets a socket has lost, from the same place as `ss`.
///
/// `getsockopt` also tells it, but only with `unsafe` code.
pub(super) struct SocketDrops {
    kernel: OwnedFd,
    request: Vec<u8>,
    reply: Vec<u8>,
    /// The number of the socket.
    socket: u32,
    /// What was counted. The one of the kernel wraps.
    counted: u32,
}

impl SocketDrops {
    /// Counts from now what `socket` loses.
    pub(super) fn new(socket: u64) -> io::Result<Self> {
        let kernel = socket_with(
            AddressFamily::NETLINK,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC,
            Some(netlink::SOCK_DIAG),
        )?;
        let mut drops = Self {
            kernel,
            request: request(),
            reply: vec![0; REPLY_SIZE],
            socket: u32::try_from(socket).map_err(invalid)?,
            counted: 0,
        };
        drops.take()?;
        Ok(drops)
    }

    /// The packets lost since the last call.
    pub(super) fn take(&mut self) -> io::Result<u64> {
        send(&self.kernel, &self.request, SendFlags::empty())?;
        let mut total = None;
        loop {
            let (_, len) = rustix::io::retry_on_intr(|| {
                recv(&self.kernel, self.reply.as_mut_slice(), RecvFlags::empty())
            })?;
            let reply = self
                .reply
                .get(..len)
                .ok_or_else(|| invalid("reply cut off"))?;
            let part = read_reply(reply, self.socket)?;
            total = total.or(part.drops);
            if part.is_last {
                break;
            }
        }
        let total = total.ok_or_else(|| invalid("the system does not list the socket"))?;
        let new = total.wrapping_sub(self.counted);
        self.counted = total;
        Ok(u64::from(new))
    }
}

/// Asks for the memory of every packet socket: a header and a `struct packet_diag_req`.
fn request() -> Vec<u8> {
    const BODY: usize = 20;
    let size = HEADER.saturating_add(BODY);
    let mut request = Vec::with_capacity(size);
    request.extend((size as u32).to_ne_bytes());
    request.extend(SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    request.extend(REQUEST_ALL.to_ne_bytes());
    // Sequence and port.
    request.extend([0; 8]);
    request.extend([PACKET, 0, 0, 0]);
    // The number of one socket, which the kernel does not use.
    request.extend([0; 4]);
    request.extend(SHOW_MEMORY.to_ne_bytes());
    request.extend([0; 8]);
    request
}

/// One read of the reply.
#[doc(hidden)]
#[derive(Debug, PartialEq, Eq)]
pub struct Reply {
    /// The drops of the socket, if it is in this part.
    pub drops: Option<u32>,
    /// Whether there are no more parts.
    pub is_last: bool,
}

/// Looks for `socket` in a part of the reply.
///
/// # Errors
///
/// The error of the kernel, for example if it cannot list these sockets, or if the reply is cut off.
#[doc(hidden)]
pub fn read_reply(mut reply: &[u8], socket: u32) -> io::Result<Reply> {
    let cut_off = || invalid("reply cut off");
    let mut drops = None;
    while !reply.is_empty() {
        let size = number(reply, 0).ok_or_else(cut_off)?;
        let kind = short(reply, 4).ok_or_else(cut_off)?;
        let size = usize::try_from(size).map_err(invalid)?;
        let body = reply.get(HEADER..size).ok_or_else(cut_off)?;
        match kind {
            DONE => return Ok(Reply { drops, is_last: true }),
            ERROR => {
                let error = number(body, 0).ok_or_else(cut_off)?;
                let code = i32::from_ne_bytes(error.to_ne_bytes()).saturating_neg();
                return Err(io::Error::from_raw_os_error(code));
            }
            SOCK_DIAG_BY_FAMILY if number(body, 4) == Some(socket) => {
                let attributes = body.get(SOCKET..).ok_or_else(cut_off)?;
                drops = Some(memory_drops(attributes).ok_or_else(cut_off)?);
            }
            // Another socket.
            _ => {}
        }
        reply = after(reply, size);
    }
    Ok(Reply { drops, is_last: false })
}

/// The drops in the attributes of a socket.
fn memory_drops(mut attributes: &[u8]) -> Option<u32> {
    loop {
        let size = usize::from(short(attributes, 0)?);
        let value = attributes.get(4..size)?;
        if short(attributes, 2)? == MEMORY {
            return number(value, DROPS_AT);
        }
        attributes = after(attributes, size);
    }
}

/// What follows a part of `size` bytes. They start at a multiple of 4.
fn after(data: &[u8], size: usize) -> &[u8] {
    match data.get(size.next_multiple_of(4)..) {
        Some(rest) => rest,
        None => &[],
    }
}

fn number(data: &[u8], at: usize) -> Option<u32> {
    data.get(at..)?
        .first_chunk()
        .map(|bytes| u32::from_ne_bytes(*bytes))
}

fn short(data: &[u8], at: usize) -> Option<u16> {
    data.get(at..)?
        .first_chunk()
        .map(|bytes| u16::from_ne_bytes(*bytes))
}
