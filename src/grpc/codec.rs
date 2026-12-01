use bytes::{BufMut, BytesMut};
use std::io;

pub struct ParsedGrpcHeader {
    pub header_len: usize,
    pub payload_len: usize,
}

/// 解析 gRPC 帧头（兼容 v2ray 格式）
///
/// 帧结构: compression(1) + length(4) + protobuf tag(1) + varint(payload_len) + payload
/// 当数据不足以完成头部解析时，返回 Ok(None)。
pub fn parse_grpc_header(buf: &[u8]) -> io::Result<Option<ParsedGrpcHeader>> {
    if buf.len() < 5 {
        return Ok(None);
    }

    if buf[0] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "compressed gRPC not supported",
        ));
    }

    let grpc_frame_len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    // A proto3 Hunk with an unset/empty bytes field is encoded as an empty
    // protobuf message. It is a valid empty Hunk, not the start of the next.
    if grpc_frame_len == 0 {
        return Ok(Some(ParsedGrpcHeader {
            header_len: 5,
            payload_len: 0,
        }));
    }
    if buf.len() < 6 {
        return Ok(None);
    }
    if buf[5] != 0x0A {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected protobuf tag, expected 0x0A",
        ));
    }

    // Never read a length varint from the following gRPC message.
    let available_varint = (buf.len() - 6).min(grpc_frame_len - 1);
    let (payload_len_u64, varint_bytes) =
        match decode_varint_partial(&buf[6..6 + available_varint])? {
            Some(v) => v,
            None if buf.len() - 5 >= grpc_frame_len => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "incomplete protobuf length",
                ));
            }
            None => return Ok(None),
        };
    let payload_len = usize::try_from(payload_len_u64)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "protobuf length overflow"))?;
    let msg_len = payload_len
        .checked_add(1 + varint_bytes)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "protobuf length overflow"))?;

    if msg_len != grpc_frame_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "payload length mismatch: protobuf section {} != gRPC frame length {}",
                msg_len, grpc_frame_len
            ),
        ));
    }

    Ok(Some(ParsedGrpcHeader {
        header_len: 6 + varint_bytes,
        payload_len,
    }))
}

/// 编码 gRPC 消息帧
pub fn encode_grpc_message(payload: &[u8]) -> BytesMut {
    let varint_len = varint_len(payload.len() as u64);
    let grpc_payload_len = (1 + varint_len + payload.len()) as u32;
    let mut buf = BytesMut::with_capacity(6 + varint_len + payload.len());
    buf.put_u8(0x00);
    buf.put_u32(grpc_payload_len);
    buf.put_u8(0x0A);
    encode_varint(payload.len() as u64, &mut buf);
    buf.extend_from_slice(payload);

    buf
}

fn varint_len(mut value: u64) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

fn decode_varint_partial(data: &[u8]) -> io::Result<Option<(u64, usize)>> {
    let mut result = 0u64;
    let mut shift = 0;

    for (i, &byte) in data.iter().enumerate() {
        if i >= 10 || (i == 9 && byte > 1) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "varint overflow",
            ));
        }

        result |= ((byte & 0x7F) as u64) << shift;

        if (byte & 0x80) == 0 {
            return Ok(Some((result, i + 1)));
        }

        shift += 7;
    }

    Ok(None)
}

fn encode_varint(mut value: u64, buf: &mut BytesMut) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        buf.put_u8(byte);
        if value == 0 {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{encode_grpc_message, parse_grpc_header};

    #[test]
    fn encoded_message_has_a_matching_header_at_32_kib() {
        let payload = vec![0xA5; 32 * 1024];
        let frame = encode_grpc_message(&payload);
        let header = parse_grpc_header(&frame).unwrap().unwrap();

        assert_eq!(header.payload_len, payload.len());
        assert_eq!(header.header_len + header.payload_len, frame.len());
    }
}

#[cfg(test)]
mod boundary_tests {
    use super::{encode_grpc_message, parse_grpc_header};

    #[test]
    fn accepts_empty_message_before_nonempty_hunk() {
        let mut frames = vec![0, 0, 0, 0, 0];
        frames.extend_from_slice(&encode_grpc_message(b"A"));
        let empty = parse_grpc_header(&frames).unwrap().unwrap();
        assert_eq!((empty.header_len, empty.payload_len), (5, 0));
        let next = parse_grpc_header(&frames[empty.header_len..])
            .unwrap()
            .unwrap();
        assert_eq!(next.payload_len, 1);
        assert_eq!(&frames[empty.header_len + next.header_len..], b"A");
    }

    #[test]
    fn rejects_overflowing_and_too_large_varints() {
        for last in [1, 2, 0x80] {
            let mut frame = vec![0, 0, 0, 0, 11, 10];
            frame.extend_from_slice(&[255; 9]);
            frame.push(last);
            assert!(parse_grpc_header(&frame).is_err());
        }
    }

    #[test]
    fn varint_must_not_read_the_next_message() {
        let mut frame = vec![0, 0, 0, 0, 2, 10, 0x80];
        frame.extend_from_slice(&encode_grpc_message(b"A"));
        assert!(parse_grpc_header(&frame).is_err());
    }

    #[test]
    fn partial_header_waits_for_more_data() {
        let frame = encode_grpc_message(&vec![3; 16384]);
        for end in 0..9 {
            assert!(parse_grpc_header(&frame[..end]).unwrap().is_none());
        }
        assert_eq!(
            parse_grpc_header(&frame[..9]).unwrap().unwrap().payload_len,
            16384
        );
    }
}
