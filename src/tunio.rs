// Packet interface abstraction: Linux TUN for deployment, channel-backed
// SimPort for the Mac bench harness. `recv` may time out (WouldBlock /
// TimedOut) so engine threads can observe shutdown.

use std::io;
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::Mutex;
use std::time::Duration;

pub trait PacketIf: Send + Sync {
    fn recv(&self, buf: &mut [u8]) -> io::Result<usize>;
    fn send(&self, pkt: &[u8]) -> io::Result<()>;
}

// ------------------------------------------------------------------ sim ---

/// Engine-facing endpoint backed by channels.
pub struct SimPort {
    rx: Mutex<Receiver<Vec<u8>>>,
    tx: SyncSender<Vec<u8>>,
}

/// Harness-facing endpoint: inject packets into the engine's "TUN" and
/// collect what the engine writes out.
pub struct SimHost {
    pub inject: SyncSender<Vec<u8>>,
    pub out: Mutex<Receiver<Vec<u8>>>,
}

pub fn sim_pair(depth: usize) -> (SimPort, SimHost) {
    let (in_tx, in_rx) = sync_channel(depth);
    let (out_tx, out_rx) = sync_channel(depth);
    (
        SimPort { rx: Mutex::new(in_rx), tx: out_tx },
        SimHost { inject: in_tx, out: Mutex::new(out_rx) },
    )
}

impl PacketIf for SimPort {
    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let rx = self.rx.lock().unwrap();
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(p) => {
                let n = p.len().min(buf.len());
                buf[..n].copy_from_slice(&p[..n]);
                Ok(n)
            }
            Err(RecvTimeoutError::Timeout) => Err(io::Error::from(io::ErrorKind::TimedOut)),
            Err(RecvTimeoutError::Disconnected) => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
        }
    }
    fn send(&self, pkt: &[u8]) -> io::Result<()> {
        // Drop-on-full mirrors a real TUN queue overflowing.
        let _ = self.tx.try_send(pkt.to_vec());
        Ok(())
    }
}

// ---------------------------------------------------------------- linux ---

#[cfg(target_os = "linux")]
pub mod linux {
    use super::PacketIf;
    use std::io;
    use std::os::fd::RawFd;

    pub struct LinuxTun {
        fd: RawFd,
        pub name: String,
    }

    // struct ifreq { char ifr_name[16]; short ifr_flags; ... pad to 40 }
    #[repr(C)]
    struct IfReq {
        name: [u8; 16],
        flags: u16,
        _pad: [u8; 22],
    }

    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const IFF_TUN: u16 = 0x0001;
    const IFF_NO_PI: u16 = 0x1000;

    impl LinuxTun {
        pub fn open(name: &str) -> io::Result<LinuxTun> {
            unsafe {
                let fd = libc::open(b"/dev/net/tun\0".as_ptr() as *const libc::c_char, libc::O_RDWR);
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                let mut req = IfReq { name: [0; 16], flags: IFF_TUN | IFF_NO_PI, _pad: [0; 22] };
                let nb = name.as_bytes();
                if nb.len() >= 16 {
                    libc::close(fd);
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "tun name too long"));
                }
                req.name[..nb.len()].copy_from_slice(nb);
                // musl declares the ioctl request as c_int, glibc as c_ulong
                if libc::ioctl(fd, TUNSETIFF as _, &mut req as *mut IfReq) < 0 {
                    let e = io::Error::last_os_error();
                    libc::close(fd);
                    return Err(e);
                }
                let end = req.name.iter().position(|c| *c == 0).unwrap_or(16);
                let name = String::from_utf8_lossy(&req.name[..end]).into_owned();
                Ok(LinuxTun { fd, name })
            }
        }
    }

    /// Set the interface MTU and bring it up (addresses/routes stay with
    /// the operator).
    pub fn set_mtu_up(name: &str, mtu: u32) -> io::Result<()> {
        let nb = name.as_bytes();
        if nb.len() >= 16 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "ifname too long"));
        }
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // struct ifreq: name[16] + 24-byte union
            let mut req = [0u8; 40];
            req[..nb.len()].copy_from_slice(nb);
            req[16..20].copy_from_slice(&(mtu as i32).to_ne_bytes());
            let mut err = None;
            if libc::ioctl(fd, libc::SIOCSIFMTU as _, req.as_mut_ptr()) < 0 {
                err = Some(io::Error::last_os_error());
            }
            let mut fr = [0u8; 40];
            fr[..nb.len()].copy_from_slice(nb);
            if libc::ioctl(fd, libc::SIOCGIFFLAGS as _, fr.as_mut_ptr()) == 0 {
                let fl = i16::from_ne_bytes([fr[16], fr[17]]) | (libc::IFF_UP | libc::IFF_RUNNING) as i16;
                fr[16..18].copy_from_slice(&fl.to_ne_bytes());
                if libc::ioctl(fd, libc::SIOCSIFFLAGS as _, fr.as_mut_ptr()) < 0 && err.is_none() {
                    err = Some(io::Error::last_os_error());
                }
            }
            libc::close(fd);
            match err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        }
    }

    impl PacketIf for LinuxTun {
        fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                let n = unsafe { libc::read(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                if n >= 0 {
                    return Ok(n as usize);
                }
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
        }
        fn send(&self, pkt: &[u8]) -> io::Result<()> {
            let n = unsafe { libc::write(self.fd, pkt.as_ptr() as *const libc::c_void, pkt.len()) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }

    impl Drop for LinuxTun {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sim_pair_roundtrip() {
        let (port, host) = sim_pair(16);
        host.inject.send(vec![1, 2, 3]).unwrap();
        let mut buf = [0u8; 64];
        assert_eq!(port.recv(&mut buf).unwrap(), 3);
        assert_eq!(&buf[..3], &[1, 2, 3]);
        port.send(&[9, 9]).unwrap();
        assert_eq!(host.out.lock().unwrap().try_recv().unwrap(), vec![9, 9]);
    }
}
