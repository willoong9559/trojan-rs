use anyhow::{anyhow, Result};
use bytes::Bytes;

use crate::socks5;

pub const VERSION: u8 = 0;
pub const COMMAND_TCP: u8 = 0x01;
pub const COMMAND_UDP: u8 = 0x02;
pub const COMMAND_MUX: u8 = 0x03;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    None,
    Vision,
    Direct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Tcp,
    Udp,
    Mux,
}

#[derive(Debug)]
pub struct Request {
    pub version: u8,
    pub user_id: [u8; 16],
    pub command: Command,
    pub flow: Flow,
    pub addr: socks5::Address,
    pub payload: Bytes,
}

impl Request {
    pub fn decode(buf: &[u8]) -> Result<Option<(Self, usize)>> {
        // Version, UUID, and addons length.
        if buf.len() < 18 {
            return Ok(None);
        }
        if buf[0] != VERSION {
            return Err(anyhow!("unsupported VLESS version {}", buf[0]));
        }

        let mut user_id = [0_u8; 16];
        user_id.copy_from_slice(&buf[1..17]);
        let addons_len = buf[17] as usize;
        let mut cursor = 18;
        if buf.len() < cursor + addons_len + 1 {
            return Ok(None);
        }
        let flow = decode_addons(&buf[cursor..cursor + addons_len])?;
        cursor += addons_len;

        let command = match buf[cursor] {
            COMMAND_TCP => Command::Tcp,
            COMMAND_UDP => Command::Udp,
            COMMAND_MUX => Command::Mux,
            command => return Err(anyhow!("unsupported VLESS command {command}")),
        };
        cursor += 1;
        if command == Command::Mux {
            return Ok(Some((
                Self {
                    version: VERSION,
                    user_id,
                    command,
                    flow,
                    addr: socks5::Address::Domain("v1.mux.cool".to_string(), 0),
                    payload: Bytes::copy_from_slice(&buf[cursor..]),
                },
                cursor,
            )));
        }
        if buf.len() < cursor + 3 {
            return Ok(None);
        }
        let port = u16::from_be_bytes([buf[cursor], buf[cursor + 1]]);
        cursor += 2;

        let addr = match buf[cursor] {
            1 => {
                cursor += 1;
                if buf.len() < cursor + 4 {
                    return Ok(None);
                }
                let mut ip = [0_u8; 4];
                ip.copy_from_slice(&buf[cursor..cursor + 4]);
                cursor += 4;
                socks5::Address::IPv4(ip, port)
            }
            2 => {
                cursor += 1;
                if buf.len() <= cursor {
                    return Ok(None);
                }
                let length = buf[cursor] as usize;
                cursor += 1;
                if length == 0 {
                    return Err(anyhow!("invalid VLESS domain address"));
                }
                if buf.len() < cursor + length {
                    return Ok(None);
                }
                let domain = std::str::from_utf8(&buf[cursor..cursor + length])
                    .map_err(|error| anyhow!("invalid VLESS domain address: {error}"))?
                    .to_string();
                cursor += length;
                socks5::Address::Domain(domain, port)
            }
            3 => {
                cursor += 1;
                if buf.len() < cursor + 16 {
                    return Ok(None);
                }
                let mut ip = [0_u8; 16];
                ip.copy_from_slice(&buf[cursor..cursor + 16]);
                cursor += 16;
                socks5::Address::IPv6(ip, port)
            }
            atyp => return Err(anyhow!("unsupported VLESS address type {atyp}")),
        };

        Ok(Some((
            Self {
                version: VERSION,
                user_id,
                command,
                flow,
                addr,
                payload: Bytes::copy_from_slice(&buf[cursor..]),
            },
            cursor,
        )))
    }

    pub fn response_header(&self) -> [u8; 2] {
        [self.version, 0]
    }
}

// Addons are a protobuf message: Flow is string field 1, Seed bytes field 2.
// Unknown fields are skipped for protobuf forward compatibility.
fn decode_addons(mut bytes: &[u8]) -> Result<Flow> {
    let mut flow = Flow::None;
    while !bytes.is_empty() {
        let tag = read_varint(&mut bytes)?;
        if tag >> 3 == 0 {
            return Err(anyhow!("invalid VLESS addon field"));
        }
        let wire = tag & 7;
        if tag >> 3 == 1 && wire != 2 {
            return Err(anyhow!("invalid VLESS flow field"));
        }
        match wire {
            0 => {
                read_varint(&mut bytes)?;
            }
            1 => {
                take_addon(&mut bytes, 8)?;
            }
            2 => {
                let len = usize::try_from(read_varint(&mut bytes)?)
                    .map_err(|_| anyhow!("invalid VLESS addon length"))?;
                let value = take_addon(&mut bytes, len)?;
                if tag >> 3 == 1 {
                    flow = match value {
                        b"" => Flow::None,
                        b"xtls-rprx-vision" => Flow::Vision,
                        b"xtls-rprx-direct" => Flow::Direct,
                        _ => return Err(anyhow!("unsupported VLESS flow")),
                    };
                }
            }
            5 => {
                take_addon(&mut bytes, 4)?;
            }
            _ => return Err(anyhow!("unsupported VLESS addon wire type")),
        }
    }
    Ok(flow)
}

fn take_addon<'a>(bytes: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    if bytes.len() < len {
        return Err(anyhow!("truncated VLESS addon"));
    }
    let (value, rest) = bytes.split_at(len);
    *bytes = rest;
    Ok(value)
}

fn read_varint(bytes: &mut &[u8]) -> Result<u64> {
    let mut value = 0u64;
    for i in 0..10 {
        let byte = *take_addon(bytes, 1)?.first().unwrap();
        if i == 9 && byte > 1 {
            return Err(anyhow!("invalid VLESS addon varint"));
        }
        value |= ((byte & 0x7f) as u64) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(anyhow!("invalid VLESS addon varint"))
}

pub fn parse_uuid(value: &str) -> Result<[u8; 16]> {
    let value = value.trim();
    if value.len() != 36
        || [8, 13, 18, 23]
            .iter()
            .any(|&index| value.as_bytes()[index] != b'-')
    {
        return Err(anyhow!("VLESS password must be a UUID"));
    }

    let mut id = [0_u8; 16];
    let mut output = 0;
    let mut high_nibble = None;
    for (index, byte) in value.bytes().enumerate() {
        if [8, 13, 18, 23].contains(&index) {
            continue;
        }
        let nibble = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => return Err(anyhow!("VLESS password must be a UUID")),
        };
        if let Some(high) = high_nibble.take() {
            id[output] = (high << 4) | nibble;
            output += 1;
        } else {
            high_nibble = Some(nibble);
        }
    }
    if output != id.len() || high_nibble.is_some() {
        return Err(anyhow!("VLESS password must be a UUID"));
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::{parse_uuid, Command, Flow, Request, COMMAND_TCP};

    #[test]
    fn parses_standard_tcp_request() {
        let mut request = vec![0];
        request.extend_from_slice(&parse_uuid("01234567-89ab-cdef-0123-456789abcdef").unwrap());
        request.extend_from_slice(&[0, 1, 0x01, 0xbb, 1, 127, 0, 0, 1]);
        request.extend_from_slice(b"payload");

        let (decoded, consumed) = Request::decode(&request).unwrap().unwrap();
        assert_eq!(decoded.command, Command::Tcp);
        assert_eq!(decoded.addr.to_key(), "127.0.0.1:443");
        assert_eq!(decoded.payload, "payload");
        assert_eq!(consumed, request.len() - "payload".len());
    }

    #[test]
    fn rejects_non_empty_addons() {
        let mut request = vec![0];
        request.extend_from_slice(&[0; 16]);
        request.extend_from_slice(&[1, 0, COMMAND_TCP]);
        assert!(Request::decode(&request).is_err());
    }

    #[test]
    fn parses_mux_without_address_and_preserves_payload() {
        let mut request = vec![0];
        request.extend_from_slice(&[9; 16]);
        request.extend_from_slice(&[0, super::COMMAND_MUX, 0, 4, 0, 1]);
        let (decoded, consumed) = Request::decode(&request).unwrap().unwrap();
        assert_eq!(decoded.command, Command::Mux);
        assert_eq!(decoded.payload.as_ref(), &[0, 4, 0, 1]);
        assert_eq!(consumed, 19);
    }

    #[test]
    fn parses_vision_flow_addon_and_preserves_payload() {
        let mut request = vec![0];
        request.extend_from_slice(&[9; 16]);
        request.extend_from_slice(&[18, 0x0a, 16]);
        request.extend_from_slice(b"xtls-rprx-vision");
        request.extend_from_slice(&[COMMAND_TCP, 1, 187, 1, 127, 0, 0, 1]);
        request.extend_from_slice(b"payload");
        let (decoded, _) = Request::decode(&request).unwrap().unwrap();
        assert_eq!(decoded.flow, Flow::Vision);
        assert_eq!(decoded.payload, "payload");
    }

    #[test]
    fn parses_legacy_direct_flow() {
        assert_eq!(
            super::decode_addons(&[b"\x0a\x10".as_slice(), b"xtls-rprx-direct"].concat()).unwrap(),
            Flow::Direct
        );
    }

    #[test]
    fn rejects_unknown_flow_and_truncated_protobuf() {
        assert!(super::decode_addons(&[0x0a, 3, b'b', b'a', b'd']).is_err());
        assert!(super::decode_addons(&[0x0a, 16, b'x']).is_err());
        assert!(super::decode_addons(&[0x80]).is_err());
        assert_eq!(super::decode_addons(&[0x12, 2, 1, 2]).unwrap(), Flow::None);
    }
}
