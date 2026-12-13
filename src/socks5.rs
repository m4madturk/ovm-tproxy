//! Zero-allocation RFC 1928 & RFC 1929 SOCKS5 protocol codec.
//!
//! CRITICAL INVARIANT:
//! Reply parsing computes the EXACT reply byte length from the 4-byte header
//! (`[VER, REP, RSV, ATYP]`) so we NEVER read even 1 byte past the SOCKS5 reply
//! into the application's TCP stream before handing the socket to `splice(2)`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const VER: u8 = 0x05;
pub const AUTH_NONE: u8 = 0x00;
pub const AUTH_USERPASS: u8 = 0x02;
pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;
pub const ATYP_V4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_V6: u8 = 0x04;

/// Encode greeting offering a SINGLE unambiguous auth method for 0-RTT pipelining:
/// `[0x05, 0x01, 0x02]` when credentials are configured, or `[0x05, 0x01, 0x00]` otherwise.
#[inline]
pub fn encode_greeting_strict(use_auth: bool, out: &mut [u8]) -> usize {
    out[0] = VER;
    out[1] = 1;
    out[2] = if use_auth { AUTH_USERPASS } else { AUTH_NONE };
    3
}

/// Encode greeting `[0x05, 0x01, method]` into `out`, returning bytes written.
#[inline]
pub fn encode_greeting(has_auth: bool, out: &mut [u8]) -> usize {
    out[0] = VER;
    if has_auth {
        out[1] = 2;
        out[2] = AUTH_NONE;
        out[3] = AUTH_USERPASS;
        4
    } else {
        out[1] = 1;
        out[2] = AUTH_NONE;
        3
    }
}

/// Encode RFC 1929 username/password request into `out`, returning bytes written.
#[inline]
pub fn encode_userpass(user: &str, pass: &str, out: &mut [u8]) -> Result<usize, &'static str> {
    let ub = user.as_bytes();
    let pb = pass.as_bytes();
    if ub.len() > 255 || pb.len() > 255 {
        return Err("socks5 credentials exceed 255 bytes");
    }
    let total = 3 + ub.len() + pb.len();
    if out.len() < total {
        return Err("auth buffer too small");
    }
    out[0] = 0x01;
    out[1] = ub.len() as u8;
    out[2..2 + ub.len()].copy_from_slice(ub);
    let p_off = 2 + ub.len();
    out[p_off] = pb.len() as u8;
    out[p_off + 1..p_off + 1 + pb.len()].copy_from_slice(pb);
    Ok(total)
}

/// Encode RFC 1928 CONNECT or UDP ASSOCIATE request into `out`, returning bytes written.
#[inline]
pub fn encode_request(cmd: u8, target: SocketAddr, out: &mut [u8]) -> usize {
    out[0] = VER;
    out[1] = cmd;
    out[2] = 0x00;
    match target {
        SocketAddr::V4(v4) => {
            out[3] = ATYP_V4;
            out[4..8].copy_from_slice(&v4.ip().octets());
            out[8..10].copy_from_slice(&v4.port().to_be_bytes());
            10
        }
        SocketAddr::V6(v6) => {
            if let Some(mapped) = v6.ip().to_ipv4_mapped() {
                out[3] = ATYP_V4;
                out[4..8].copy_from_slice(&mapped.octets());
                out[8..10].copy_from_slice(&v6.port().to_be_bytes());
                10
            } else {
                out[3] = ATYP_V6;
                out[4..20].copy_from_slice(&v6.ip().octets());
                out[20..22].copy_from_slice(&v6.port().to_be_bytes());
                22
            }
        }
    }
}

/// Given the first 4 bytes (or 5 bytes if ATYP == DOMAIN) of a SOCKS5 reply,
/// return the exact total reply length in bytes (or `None` if 1 more byte for
/// domain length is needed).
#[inline]
pub fn reply_expected_len(buf: &[u8]) -> Result<Option<usize>, &'static str> {
    if buf.len() < 4 {
        return Ok(None);
    }
    if buf[0] != VER {
        return Err("invalid socks5 reply version");
    }
    if buf[1] != 0x00 {
        return Err("socks5 upstream rejected request");
    }
    match buf[3] {
        ATYP_V4 => Ok(Some(10)),
        ATYP_V6 => Ok(Some(22)),
        ATYP_DOMAIN => {
            if buf.len() < 5 {
                Ok(None)
            } else {
                Ok(Some(4 + 1 + buf[4] as usize + 2))
            }
        }
        _ => Err("unknown socks5 reply ATYP"),
    }
}

/// Extract BND.ADDR:BND.PORT from a complete SOCKS5 reply buffer.
/// Substitutes `fallback_ip` when server returns unspecified `0.0.0.0` / `::`.
pub fn parse_reply_bind_addr(buf: &[u8], fallback_ip: IpAddr) -> Result<SocketAddr, &'static str> {
    if buf.len() < 5 {
        return Err("short socks5 reply");
    }
    match buf[3] {
        ATYP_V4 => {
            if buf.len() < 10 {
                return Err("short ipv4 socks5 reply");
            }
            let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
            let port = u16::from_be_bytes([buf[8], buf[9]]);
            let final_ip = if ip.is_unspecified() {
                fallback_ip
            } else {
                IpAddr::V4(ip)
            };
            Ok(SocketAddr::new(final_ip, port))
        }
        ATYP_V6 => {
            if buf.len() < 22 {
                return Err("short ipv6 socks5 reply");
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&buf[4..20]);
            let ip = Ipv6Addr::from(oct);
            let port = u16::from_be_bytes([buf[20], buf[21]]);
            let final_ip = if ip.is_unspecified() {
                fallback_ip
            } else if let Some(mapped) = ip.to_ipv4_mapped() {
                if mapped.is_unspecified() {
                    fallback_ip
                } else {
                    IpAddr::V4(mapped)
                }
            } else {
                IpAddr::V6(ip)
            };
            Ok(SocketAddr::new(final_ip, port))
        }
        ATYP_DOMAIN => {
            let dlen = buf[4] as usize;
            if buf.len() < 7 + dlen {
                return Err("short domain socks5 reply");
            }
            let port = u16::from_be_bytes([buf[5 + dlen], buf[6 + dlen]]);
            Ok(SocketAddr::new(fallback_ip, port))
        }
        _ => Err("unsupported ATYP"),
    }
}

/// Pack an RFC 1928 UDP datagram `[0x00, 0x00, 0x00, ATYP, DST.ADDR, DST.PORT, DATA]` into `out`.
#[inline]
pub fn pack_udp(dst: SocketAddr, payload: &[u8], out: &mut [u8]) -> Option<usize> {
    let hdr_len = match dst {
        SocketAddr::V4(_) => 10,
        SocketAddr::V6(v6) if v6.ip().to_ipv4_mapped().is_some() => 10,
        SocketAddr::V6(_) => 22,
    };
    if out.len() < hdr_len + payload.len() {
        return None;
    }
    out[0] = 0;
    out[1] = 0;
    out[2] = 0;
    match dst {
        SocketAddr::V4(v4) => {
            out[3] = ATYP_V4;
            out[4..8].copy_from_slice(&v4.ip().octets());
            out[8..10].copy_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            if let Some(mapped) = v6.ip().to_ipv4_mapped() {
                out[3] = ATYP_V4;
                out[4..8].copy_from_slice(&mapped.octets());
                out[8..10].copy_from_slice(&v6.port().to_be_bytes());
            } else {
                out[3] = ATYP_V6;
                out[4..20].copy_from_slice(&v6.ip().octets());
                out[20..22].copy_from_slice(&v6.port().to_be_bytes());
            }
        }
    }
    out[hdr_len..hdr_len + payload.len()].copy_from_slice(payload);
    Some(hdr_len + payload.len())
}

/// Unpack an RFC 1928 UDP reply datagram, returning `(remote_src_addr, payload_slice)`.
/// Rejects fragmented UDP (`FRAG != 0`) per RFC 1928.
#[inline]
pub fn unpack_udp(pkt: &[u8]) -> Option<(SocketAddr, &[u8])> {
    if pkt.len() < 10 || pkt[2] != 0 {
        return None;
    }
    match pkt[3] {
        ATYP_V4 => {
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            Some((SocketAddr::new(IpAddr::V4(ip), port), &pkt[10..]))
        }
        ATYP_V6 => {
            if pkt.len() < 22 {
                return None;
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&pkt[4..20]);
            let ip = Ipv6Addr::from(oct);
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            let addr_ip = if let Some(mapped) = ip.to_ipv4_mapped() {
                IpAddr::V4(mapped)
            } else {
                IpAddr::V6(ip)
            };
            Some((SocketAddr::new(addr_ip, port), &pkt[22..]))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_pack_unpack_roundtrip() {
        let dst: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let mut buf = [0u8; 64];
        let n = pack_udp(dst, b"hello-dns", &mut buf).unwrap();
        assert_eq!(n, 19);
        let (parsed_dst, payload) = unpack_udp(&buf[..n]).unwrap();
        assert_eq!(parsed_dst, dst);
        assert_eq!(payload, b"hello-dns");
    }

    #[test]
    fn reply_exact_length_v4_and_v6() {
        let rep4 = [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0x04, 0x38];
        assert_eq!(reply_expected_len(&rep4[..4]).unwrap(), Some(10));
        let addr = parse_reply_bind_addr(&rep4, "10.0.0.2".parse().unwrap()).unwrap();
        assert_eq!(addr, "10.0.0.2:1080".parse().unwrap());

        // Short ATYP_DOMAIN reply (total 8 bytes < 10)
        let rep_dom = [0x05, 0x00, 0x00, 0x03, 1, b'a', 0x04, 0x38];
        assert_eq!(reply_expected_len(&rep_dom[..5]).unwrap(), Some(8));
        let daddr = parse_reply_bind_addr(&rep_dom, "10.0.0.2".parse().unwrap()).unwrap();
        assert_eq!(daddr, "10.0.0.2:1080".parse().unwrap());

        // IPv4-mapped IPv6 UDP packet unwraps to V4
        let mut v6_mapped = [0u8; 25];
        v6_mapped[3] = ATYP_V6;
        v6_mapped[14] = 0xFF;
        v6_mapped[15] = 0xFF;
        v6_mapped[16..20].copy_from_slice(&[1, 1, 1, 1]);
        v6_mapped[20..22].copy_from_slice(&53u16.to_be_bytes());
        v6_mapped[22..25].copy_from_slice(b"abc");
        let (src, pl) = unpack_udp(&v6_mapped).unwrap();
        assert_eq!(src, "1.1.1.1:53".parse::<SocketAddr>().unwrap());
        assert_eq!(pl, b"abc");
    }
}
