use thiserror::Error;

/// Exact header / frame sizes defined in `docs/03-wire-protocol-spec.md §2.2`.
pub const PTY_STDOUT_HEADER_LEN: usize = 29;
pub const PTY_STDIN_HEADER_LEN: usize = 18;
pub const SCREEN_SNAPSHOT_HEADER_LEN: usize = 34;
pub const FLOW_ACK_FRAME_LEN: usize = 13;
pub const INPUT_ACK_FRAME_LEN: usize = 10;
pub const PLUGIN_READONLY_HEADER_LEN: usize = 14;
pub const HEARTBEAT_FRAME_LEN: usize = 9;

/// Defensive maximum payload bounds to prevent OOM DoS on binary WebSocket frames.
pub const MAX_DISPLAY_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_STDIN_PAYLOAD_BYTES: usize = 1 * 1024 * 1024;
pub const MAX_CONTROL_RPC_PAYLOAD_BYTES: usize = 1 * 1024 * 1024;
pub const MAX_PLUGIN_READONLY_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;

/// Wire frame type discriminant (Byte 0 of every WebSocket binary message).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameType {
    PtyStdout = 0x01,
    PtyStdin = 0x02,
    ScreenSnapshot = 0x03,
    FlowAck = 0x04,
    InputAck = 0x05,
    ControlRpc = 0x10,
    PluginReadonly = 0x20,
    Ping = 0xFE,
    Pong = 0xFF,
}

impl TryFrom<u8> for FrameType {
    type Error = FrameError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::PtyStdout),
            0x02 => Ok(Self::PtyStdin),
            0x03 => Ok(Self::ScreenSnapshot),
            0x04 => Ok(Self::FlowAck),
            0x05 => Ok(Self::InputAck),
            0x10 => Ok(Self::ControlRpc),
            0x20 => Ok(Self::PluginReadonly),
            0xFE => Ok(Self::Ping),
            0xFF => Ok(Self::Pong),
            other => Err(FrameError::UnknownFrameType(other)),
        }
    }
}

/// Manual input framing mode carried by `0x02 PTY_STDIN` (Byte 17).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum InputMode {
    RawBytes = 0x00,
    BracketedPaste = 0x01,
}

impl TryFrom<u8> for InputMode {
    type Error = FrameError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::RawBytes),
            0x01 => Ok(Self::BracketedPaste),
            other => Err(FrameError::InvalidInputMode(other)),
        }
    }
}

/// Authoritative input acknowledgement status carried by `0x05 INPUT_ACK` (Byte 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum InputAckStatus {
    /// 100% of frame bytes (including bracketed-paste wrappers) written to OS PTY.
    Delivered = 0x00,
    /// Device lacks `write` permission on target workspace (0 bytes written).
    RejectedViewOnly = 0x01,
    /// Connection is not the current writer or queued frame cleared on preemption/revocation (0 bytes written).
    RejectedNotWriter = 0x02,
    /// Target session has exited (0 bytes written).
    RejectedSessionDead = 0x03,
    /// Input rate limit exceeded (0 bytes written).
    RejectedRateLimited = 0x04,
    /// Writer has not yet confirmed rendering the latest snapshot via `0x04 FLOW_ACK` (0 bytes written).
    RejectedSyncPending = 0x05,
    /// I/O interruption or preemption occurred after partial write (`0 < written < total`):
    /// frontend MUST display "unknown" warning and MUST NOT auto-resend.
    AmbiguousPartial = 0x06,
}

impl TryFrom<u8> for InputAckStatus {
    type Error = FrameError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::Delivered),
            0x01 => Ok(Self::RejectedViewOnly),
            0x02 => Ok(Self::RejectedNotWriter),
            0x03 => Ok(Self::RejectedSessionDead),
            0x04 => Ok(Self::RejectedRateLimited),
            0x05 => Ok(Self::RejectedSyncPending),
            0x06 => Ok(Self::AmbiguousPartial),
            other => Err(FrameError::InvalidInputAckStatus(other)),
        }
    }
}

/// Bitflags carried in Byte 33 of `0x03 SCREEN_SNAPSHOT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SnapshotFlags(u8);

impl SnapshotFlags {
    pub const ZSTD_COMPRESSED: u8 = 0x01;
    pub const ALT_SCREEN: u8 = 0x02;
    const VALID_MASK: u8 = Self::ZSTD_COMPRESSED | Self::ALT_SCREEN;

    pub const fn new(zstd_compressed: bool, alt_screen: bool) -> Self {
        let mut bits = 0u8;
        if zstd_compressed {
            bits |= Self::ZSTD_COMPRESSED;
        }
        if alt_screen {
            bits |= Self::ALT_SCREEN;
        }
        Self(bits)
    }

    pub const fn from_bits(bits: u8) -> Result<Self, FrameError> {
        if bits & !Self::VALID_MASK != 0 {
            Err(FrameError::InvalidSnapshotFlags(bits))
        } else {
            Ok(Self(bits))
        }
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn is_zstd_compressed(self) -> bool {
        (self.0 & Self::ZSTD_COMPRESSED) != 0
    }

    pub const fn is_alt_screen(self) -> bool {
        (self.0 & Self::ALT_SCREEN) != 0
    }
}

/// Bitflags carried in Byte 13 of `0x20 PLUGIN_READONLY` (`docs/05 §3.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct PluginReadonlyFlags(u8);

impl PluginReadonlyFlags {
    pub const EOF: u8 = 0x01;
    const VALID_MASK: u8 = Self::EOF;

    pub const fn new(eof: bool) -> Self {
        Self(if eof { Self::EOF } else { 0 })
    }

    pub const fn from_bits(bits: u8) -> Result<Self, FrameError> {
        if bits & !Self::VALID_MASK != 0 {
            Err(FrameError::InvalidPluginReadonlyFlags(bits))
        } else {
            Ok(Self(bits))
        }
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn is_eof(self) -> bool {
        (self.0 & Self::EOF) != 0
    }
}

/// Decoded MLCA Wire Protocol v1 binary frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireFrame {
    /// `0x01 PTY_STDOUT`: 29-byte header + raw terminal output slice.
    PtyStdout {
        session_id: u32,
        wire_seq: u64,
        pty_offset: u64,
        screen_gen: u64,
        payload: Vec<u8>,
    },
    /// `0x02 PTY_STDIN`: 18-byte header + manual keyboard/paste input bytes.
    PtyStdin {
        session_id: u32,
        lease_epoch: u64,
        client_input_id: u32,
        input_mode: InputMode,
        payload: Vec<u8>,
    },
    /// `0x03 SCREEN_SNAPSHOT`: 34-byte header + complete ANSI screen redraw payload.
    ScreenSnapshot {
        session_id: u32,
        wire_seq: u64,
        pty_offset: u64,
        screen_gen: u64,
        cols: u16,
        rows: u16,
        flags: SnapshotFlags,
        payload: Vec<u8>,
    },
    /// `0x04 FLOW_ACK`: fixed 13-byte frame confirming rendered wire bytes & unlocking SyncPending barrier.
    FlowAck {
        session_id: u32,
        acked_wire_bytes: u64,
    },
    /// `0x05 INPUT_ACK`: fixed 10-byte frame acknowledging PTY write outcome.
    InputAck {
        session_id: u32,
        client_input_id: u32,
        status: InputAckStatus,
    },
    /// `0x10 CONTROL_RPC`: 1-byte header + UTF-8 JSON-RPC 2.0 message.
    ControlRpc {
        json: String,
    },
    /// `0x20 PLUGIN_READONLY`: unidirectional server -> client read-only payload (`docs/05 §3.2`).
    /// 14-byte header (`[0x20, stream_id: u32 BE, byte_offset: u64 BE, flags: u8]`) + read-only slice.
    PluginReadonly {
        stream_id: u32,
        byte_offset: u64,
        flags: PluginReadonlyFlags,
        payload: Vec<u8>,
    },
    /// `0xFE PING`: fixed 9-byte keepalive ping.
    Ping {
        timestamp_ms: u64,
    },
    /// `0xFF PONG`: fixed 9-byte keepalive pong.
    Pong {
        timestamp_ms: u64,
    },
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("empty binary frame")]
    EmptyFrame,
    #[error("unknown wire frame type: 0x{0:02x}")]
    UnknownFrameType(u8),
    #[error("frame 0x{frame_type:02x} too short: expected at least {min_len} bytes, got {actual_len}")]
    TooShort {
        frame_type: u8,
        min_len: usize,
        actual_len: usize,
    },
    #[error("frame 0x{frame_type:02x} invalid fixed length: expected {expected_len} bytes, got {actual_len}")]
    InvalidFixedLength {
        frame_type: u8,
        expected_len: usize,
        actual_len: usize,
    },
    #[error("frame 0x{frame_type:02x} payload too large: {actual_len} > max {max_len}")]
    PayloadTooLarge {
        frame_type: u8,
        actual_len: usize,
        max_len: usize,
    },
    #[error("invalid PTY_STDIN input_mode byte: 0x{0:02x}")]
    InvalidInputMode(u8),
    #[error("invalid INPUT_ACK status byte: 0x{0:02x}")]
    InvalidInputAckStatus(u8),
    #[error("invalid SCREEN_SNAPSHOT flags byte: 0x{0:02x}")]
    InvalidSnapshotFlags(u8),
    #[error("invalid PLUGIN_READONLY flags byte: 0x{0:02x}")]
    InvalidPluginReadonlyFlags(u8),
    #[error("invalid UTF-8 in CONTROL_RPC frame")]
    InvalidUtf8,
}

impl WireFrame {
    pub fn frame_type(&self) -> FrameType {
        match self {
            Self::PtyStdout { .. } => FrameType::PtyStdout,
            Self::PtyStdin { .. } => FrameType::PtyStdin,
            Self::ScreenSnapshot { .. } => FrameType::ScreenSnapshot,
            Self::FlowAck { .. } => FrameType::FlowAck,
            Self::InputAck { .. } => FrameType::InputAck,
            Self::ControlRpc { .. } => FrameType::ControlRpc,
            Self::PluginReadonly { .. } => FrameType::PluginReadonly,
            Self::Ping { .. } => FrameType::Ping,
            Self::Pong { .. } => FrameType::Pong,
        }
    }

    /// Encode frame to Big-Endian Wire Protocol v1 bytes.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::PtyStdout {
                session_id,
                wire_seq,
                pty_offset,
                screen_gen,
                payload,
            } => {
                let mut buf = Vec::with_capacity(PTY_STDOUT_HEADER_LEN + payload.len());
                buf.push(FrameType::PtyStdout as u8);
                buf.extend_from_slice(&session_id.to_be_bytes());
                buf.extend_from_slice(&wire_seq.to_be_bytes());
                buf.extend_from_slice(&pty_offset.to_be_bytes());
                buf.extend_from_slice(&screen_gen.to_be_bytes());
                buf.extend_from_slice(payload);
                buf
            }
            Self::PtyStdin {
                session_id,
                lease_epoch,
                client_input_id,
                input_mode,
                payload,
            } => {
                let mut buf = Vec::with_capacity(PTY_STDIN_HEADER_LEN + payload.len());
                buf.push(FrameType::PtyStdin as u8);
                buf.extend_from_slice(&session_id.to_be_bytes());
                buf.extend_from_slice(&lease_epoch.to_be_bytes());
                buf.extend_from_slice(&client_input_id.to_be_bytes());
                buf.push(*input_mode as u8);
                buf.extend_from_slice(payload);
                buf
            }
            Self::ScreenSnapshot {
                session_id,
                wire_seq,
                pty_offset,
                screen_gen,
                cols,
                rows,
                flags,
                payload,
            } => {
                let mut buf = Vec::with_capacity(SCREEN_SNAPSHOT_HEADER_LEN + payload.len());
                buf.push(FrameType::ScreenSnapshot as u8);
                buf.extend_from_slice(&session_id.to_be_bytes());
                buf.extend_from_slice(&wire_seq.to_be_bytes());
                buf.extend_from_slice(&pty_offset.to_be_bytes());
                buf.extend_from_slice(&screen_gen.to_be_bytes());
                buf.extend_from_slice(&cols.to_be_bytes());
                buf.extend_from_slice(&rows.to_be_bytes());
                buf.push(flags.bits());
                buf.extend_from_slice(payload);
                buf
            }
            Self::FlowAck {
                session_id,
                acked_wire_bytes,
            } => {
                let mut buf = Vec::with_capacity(FLOW_ACK_FRAME_LEN);
                buf.push(FrameType::FlowAck as u8);
                buf.extend_from_slice(&session_id.to_be_bytes());
                buf.extend_from_slice(&acked_wire_bytes.to_be_bytes());
                buf
            }
            Self::InputAck {
                session_id,
                client_input_id,
                status,
            } => {
                let mut buf = Vec::with_capacity(INPUT_ACK_FRAME_LEN);
                buf.push(FrameType::InputAck as u8);
                buf.extend_from_slice(&session_id.to_be_bytes());
                buf.extend_from_slice(&client_input_id.to_be_bytes());
                buf.push(*status as u8);
                buf
            }
            Self::ControlRpc { json } => {
                let mut buf = Vec::with_capacity(1 + json.len());
                buf.push(FrameType::ControlRpc as u8);
                buf.extend_from_slice(json.as_bytes());
                buf
            }
            Self::PluginReadonly {
                stream_id,
                byte_offset,
                flags,
                payload,
            } => {
                let mut buf = Vec::with_capacity(PLUGIN_READONLY_HEADER_LEN + payload.len());
                buf.push(FrameType::PluginReadonly as u8);
                buf.extend_from_slice(&stream_id.to_be_bytes());
                buf.extend_from_slice(&byte_offset.to_be_bytes());
                buf.push(flags.bits());
                buf.extend_from_slice(payload);
                buf
            }
            Self::Ping { timestamp_ms } => {
                let mut buf = Vec::with_capacity(HEARTBEAT_FRAME_LEN);
                buf.push(FrameType::Ping as u8);
                buf.extend_from_slice(&timestamp_ms.to_be_bytes());
                buf
            }
            Self::Pong { timestamp_ms } => {
                let mut buf = Vec::with_capacity(HEARTBEAT_FRAME_LEN);
                buf.push(FrameType::Pong as u8);
                buf.extend_from_slice(&timestamp_ms.to_be_bytes());
                buf
            }
        }
    }

    /// Decode a Big-Endian Wire Protocol v1 binary message.
    pub fn decode(data: &[u8]) -> Result<Self, FrameError> {
        if data.is_empty() {
            return Err(FrameError::EmptyFrame);
        }
        let frame_type = FrameType::try_from(data[0])?;
        match frame_type {
            FrameType::PtyStdout => {
                if data.len() < PTY_STDOUT_HEADER_LEN {
                    return Err(FrameError::TooShort {
                        frame_type: data[0],
                        min_len: PTY_STDOUT_HEADER_LEN,
                        actual_len: data.len(),
                    });
                }
                let payload_len = data.len() - PTY_STDOUT_HEADER_LEN;
                if payload_len > MAX_DISPLAY_PAYLOAD_BYTES {
                    return Err(FrameError::PayloadTooLarge {
                        frame_type: data[0],
                        actual_len: payload_len,
                        max_len: MAX_DISPLAY_PAYLOAD_BYTES,
                    });
                }
                let session_id = read_u32_be(data, 1);
                let wire_seq = read_u64_be(data, 5);
                let pty_offset = read_u64_be(data, 13);
                let screen_gen = read_u64_be(data, 21);
                let payload = data[PTY_STDOUT_HEADER_LEN..].to_vec();
                Ok(Self::PtyStdout {
                    session_id,
                    wire_seq,
                    pty_offset,
                    screen_gen,
                    payload,
                })
            }
            FrameType::PtyStdin => {
                if data.len() < PTY_STDIN_HEADER_LEN {
                    return Err(FrameError::TooShort {
                        frame_type: data[0],
                        min_len: PTY_STDIN_HEADER_LEN,
                        actual_len: data.len(),
                    });
                }
                let payload_len = data.len() - PTY_STDIN_HEADER_LEN;
                if payload_len > MAX_STDIN_PAYLOAD_BYTES {
                    return Err(FrameError::PayloadTooLarge {
                        frame_type: data[0],
                        actual_len: payload_len,
                        max_len: MAX_STDIN_PAYLOAD_BYTES,
                    });
                }
                let session_id = read_u32_be(data, 1);
                let lease_epoch = read_u64_be(data, 5);
                let client_input_id = read_u32_be(data, 13);
                let input_mode = InputMode::try_from(data[17])?;
                let payload = data[PTY_STDIN_HEADER_LEN..].to_vec();
                Ok(Self::PtyStdin {
                    session_id,
                    lease_epoch,
                    client_input_id,
                    input_mode,
                    payload,
                })
            }
            FrameType::ScreenSnapshot => {
                if data.len() < SCREEN_SNAPSHOT_HEADER_LEN {
                    return Err(FrameError::TooShort {
                        frame_type: data[0],
                        min_len: SCREEN_SNAPSHOT_HEADER_LEN,
                        actual_len: data.len(),
                    });
                }
                let payload_len = data.len() - SCREEN_SNAPSHOT_HEADER_LEN;
                if payload_len > MAX_DISPLAY_PAYLOAD_BYTES {
                    return Err(FrameError::PayloadTooLarge {
                        frame_type: data[0],
                        actual_len: payload_len,
                        max_len: MAX_DISPLAY_PAYLOAD_BYTES,
                    });
                }
                let session_id = read_u32_be(data, 1);
                let wire_seq = read_u64_be(data, 5);
                let pty_offset = read_u64_be(data, 13);
                let screen_gen = read_u64_be(data, 21);
                let cols = read_u16_be(data, 29);
                let rows = read_u16_be(data, 31);
                let flags = SnapshotFlags::from_bits(data[33])?;
                let payload = data[SCREEN_SNAPSHOT_HEADER_LEN..].to_vec();
                Ok(Self::ScreenSnapshot {
                    session_id,
                    wire_seq,
                    pty_offset,
                    screen_gen,
                    cols,
                    rows,
                    flags,
                    payload,
                })
            }
            FrameType::FlowAck => {
                if data.len() != FLOW_ACK_FRAME_LEN {
                    return Err(FrameError::InvalidFixedLength {
                        frame_type: data[0],
                        expected_len: FLOW_ACK_FRAME_LEN,
                        actual_len: data.len(),
                    });
                }
                Ok(Self::FlowAck {
                    session_id: read_u32_be(data, 1),
                    acked_wire_bytes: read_u64_be(data, 5),
                })
            }
            FrameType::InputAck => {
                if data.len() != INPUT_ACK_FRAME_LEN {
                    return Err(FrameError::InvalidFixedLength {
                        frame_type: data[0],
                        expected_len: INPUT_ACK_FRAME_LEN,
                        actual_len: data.len(),
                    });
                }
                Ok(Self::InputAck {
                    session_id: read_u32_be(data, 1),
                    client_input_id: read_u32_be(data, 5),
                    status: InputAckStatus::try_from(data[9])?,
                })
            }
            FrameType::ControlRpc => {
                let payload_len = data.len() - 1;
                if payload_len == 0 {
                    return Err(FrameError::TooShort {
                        frame_type: data[0],
                        min_len: 2,
                        actual_len: data.len(),
                    });
                }
                if payload_len > MAX_CONTROL_RPC_PAYLOAD_BYTES {
                    return Err(FrameError::PayloadTooLarge {
                        frame_type: data[0],
                        actual_len: payload_len,
                        max_len: MAX_CONTROL_RPC_PAYLOAD_BYTES,
                    });
                }
                let json =
                    std::str::from_utf8(&data[1..]).map_err(|_| FrameError::InvalidUtf8)?;
                Ok(Self::ControlRpc {
                    json: json.to_owned(),
                })
            }
            FrameType::PluginReadonly => {
                if data.len() < PLUGIN_READONLY_HEADER_LEN {
                    return Err(FrameError::TooShort {
                        frame_type: data[0],
                        min_len: PLUGIN_READONLY_HEADER_LEN,
                        actual_len: data.len(),
                    });
                }
                let payload_len = data.len() - PLUGIN_READONLY_HEADER_LEN;
                if payload_len > MAX_PLUGIN_READONLY_PAYLOAD_BYTES {
                    return Err(FrameError::PayloadTooLarge {
                        frame_type: data[0],
                        actual_len: payload_len,
                        max_len: MAX_PLUGIN_READONLY_PAYLOAD_BYTES,
                    });
                }
                let stream_id = read_u32_be(data, 1);
                let byte_offset = read_u64_be(data, 5);
                let flags = PluginReadonlyFlags::from_bits(data[13])?;
                let payload = data[PLUGIN_READONLY_HEADER_LEN..].to_vec();
                Ok(Self::PluginReadonly {
                    stream_id,
                    byte_offset,
                    flags,
                    payload,
                })
            }
            FrameType::Ping => {
                if data.len() != HEARTBEAT_FRAME_LEN {
                    return Err(FrameError::InvalidFixedLength {
                        frame_type: data[0],
                        expected_len: HEARTBEAT_FRAME_LEN,
                        actual_len: data.len(),
                    });
                }
                Ok(Self::Ping {
                    timestamp_ms: read_u64_be(data, 1),
                })
            }
            FrameType::Pong => {
                if data.len() != HEARTBEAT_FRAME_LEN {
                    return Err(FrameError::InvalidFixedLength {
                        frame_type: data[0],
                        expected_len: HEARTBEAT_FRAME_LEN,
                        actual_len: data.len(),
                    });
                }
                Ok(Self::Pong {
                    timestamp_ms: read_u64_be(data, 1),
                })
            }
        }
    }
}

#[inline]
fn read_u16_be(data: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([data[offset], data[offset + 1]])
}

#[inline]
fn read_u32_be(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

#[inline]
fn read_u64_be(data: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
        data[offset + 4],
        data[offset + 5],
        data[offset + 6],
        data[offset + 7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pty_stdout_exact_byte_layout() {
        let frame = WireFrame::PtyStdout {
            session_id: 0x0102_0304,
            wire_seq: 0x0506_0708_090A_0B0C,
            pty_offset: 0x1112_1314_1516_1718,
            screen_gen: 0x2122_2324_2526_2728,
            payload: b"hello".to_vec(),
        };
        let encoded = frame.encode();
        assert_eq!(encoded.len(), 29 + 5);
        assert_eq!(encoded[0], 0x01);
        assert_eq!(&encoded[1..5], &[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(
            &encoded[5..13],
            &[0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C]
        );
        assert_eq!(
            &encoded[13..21],
            &[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18]
        );
        assert_eq!(
            &encoded[21..29],
            &[0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28]
        );
        assert_eq!(&encoded[29..], b"hello");
        assert_eq!(WireFrame::decode(&encoded).unwrap(), frame);
    }

    #[test]
    fn pty_stdin_exact_byte_layout() {
        let frame = WireFrame::PtyStdin {
            session_id: 42,
            lease_epoch: 7,
            client_input_id: 99,
            input_mode: InputMode::BracketedPaste,
            payload: b"cargo test\n".to_vec(),
        };
        let encoded = frame.encode();
        assert_eq!(encoded.len(), 18 + 11);
        assert_eq!(encoded[0], 0x02);
        assert_eq!(&encoded[1..5], &42u32.to_be_bytes());
        assert_eq!(&encoded[5..13], &7u64.to_be_bytes());
        assert_eq!(&encoded[13..17], &99u32.to_be_bytes());
        assert_eq!(encoded[17], 0x01);
        assert_eq!(&encoded[18..], b"cargo test\n");
        assert_eq!(WireFrame::decode(&encoded).unwrap(), frame);
    }

    #[test]
    fn screen_snapshot_exact_byte_layout() {
        let frame = WireFrame::ScreenSnapshot {
            session_id: 3,
            wire_seq: 9200,
            pty_offset: 123456,
            screen_gen: 5,
            cols: 88,
            rows: 34,
            flags: SnapshotFlags::new(true, true),
            payload: vec![0x1b, b'c'],
        };
        let encoded = frame.encode();
        assert_eq!(encoded.len(), 34 + 2);
        assert_eq!(encoded[0], 0x03);
        assert_eq!(&encoded[1..5], &3u32.to_be_bytes());
        assert_eq!(&encoded[5..13], &9200u64.to_be_bytes());
        assert_eq!(&encoded[13..21], &123456u64.to_be_bytes());
        assert_eq!(&encoded[21..29], &5u64.to_be_bytes());
        assert_eq!(&encoded[29..31], &88u16.to_be_bytes());
        assert_eq!(&encoded[31..33], &34u16.to_be_bytes());
        assert_eq!(encoded[33], 0x03);
        assert_eq!(&encoded[34..], &[0x1b, b'c']);
        let decoded = WireFrame::decode(&encoded).unwrap();
        assert_eq!(decoded, frame);
    }

    #[test]
    fn flow_ack_and_input_ack_exact_lengths() {
        let flow = WireFrame::FlowAck {
            session_id: 1,
            acked_wire_bytes: 9200,
        };
        let enc_flow = flow.encode();
        assert_eq!(enc_flow.len(), 13);
        assert_eq!(enc_flow[0], 0x04);
        assert_eq!(&enc_flow[1..5], &1u32.to_be_bytes());
        assert_eq!(&enc_flow[5..13], &9200u64.to_be_bytes());
        assert_eq!(WireFrame::decode(&enc_flow).unwrap(), flow);

        for (code, expected) in [
            (0x00, InputAckStatus::Delivered),
            (0x01, InputAckStatus::RejectedViewOnly),
            (0x02, InputAckStatus::RejectedNotWriter),
            (0x03, InputAckStatus::RejectedSessionDead),
            (0x04, InputAckStatus::RejectedRateLimited),
            (0x05, InputAckStatus::RejectedSyncPending),
            (0x06, InputAckStatus::AmbiguousPartial),
        ] {
            let ack = WireFrame::InputAck {
                session_id: 9,
                client_input_id: 77,
                status: expected,
            };
            let enc = ack.encode();
            assert_eq!(enc.len(), 10);
            assert_eq!(enc[0], 0x05);
            assert_eq!(&enc[1..5], &9u32.to_be_bytes());
            assert_eq!(&enc[5..9], &77u32.to_be_bytes());
            assert_eq!(enc[9], code);
            assert_eq!(WireFrame::decode(&enc).unwrap(), ack);
        }
    }

    #[test]
    fn control_rpc_and_heartbeats_roundtrip() {
        let rpc = WireFrame::ControlRpc {
            json: r#"{"jsonrpc":"2.0","id":1,"method":"session.list","params":{}}"#.into(),
        };
        let enc_rpc = rpc.encode();
        assert_eq!(enc_rpc[0], 0x10);
        assert_eq!(WireFrame::decode(&enc_rpc).unwrap(), rpc);

        let ping = WireFrame::Ping {
            timestamp_ms: 1_796_659_200_123,
        };
        let enc_ping = ping.encode();
        assert_eq!(enc_ping.len(), 9);
        assert_eq!(enc_ping[0], 0xFE);
        assert_eq!(WireFrame::decode(&enc_ping).unwrap(), ping);

        let pong = WireFrame::Pong {
            timestamp_ms: 1_796_659_200_123,
        };
        let enc_pong = pong.encode();
        assert_eq!(enc_pong.len(), 9);
        assert_eq!(enc_pong[0], 0xFF);
        assert_eq!(WireFrame::decode(&enc_pong).unwrap(), pong);
    }

    #[test]
    fn rejects_malformed_frames() {
        assert_eq!(WireFrame::decode(&[]), Err(FrameError::EmptyFrame));
        assert_eq!(
            WireFrame::decode(&[0x99]),
            Err(FrameError::UnknownFrameType(0x99))
        );
        // Short PTY_STDOUT (28 bytes < 29)
        assert!(matches!(
            WireFrame::decode(&[0x01; 28]),
            Err(FrameError::TooShort {
                frame_type: 0x01,
                min_len: 29,
                actual_len: 28
            })
        ));
        // Invalid input mode
        let mut bad_stdin = vec![0u8; 18];
        bad_stdin[0] = 0x02;
        bad_stdin[17] = 0x02;
        assert_eq!(
            WireFrame::decode(&bad_stdin),
            Err(FrameError::InvalidInputMode(0x02))
        );
        // Invalid snapshot reserved flag bit
        let mut bad_snap = vec![0u8; 34];
        bad_snap[0] = 0x03;
        bad_snap[33] = 0x04;
        assert_eq!(
            WireFrame::decode(&bad_snap),
            Err(FrameError::InvalidSnapshotFlags(0x04))
        );
        // Invalid FLOW_ACK trailing byte
        assert!(matches!(
            WireFrame::decode(&[0x04; 14]),
            Err(FrameError::InvalidFixedLength {
                frame_type: 0x04,
                expected_len: 13,
                actual_len: 14
            })
        ));
        // Invalid INPUT_ACK status
        let mut bad_ack = vec![0u8; 10];
        bad_ack[0] = 0x05;
        bad_ack[9] = 0x07;
        assert_eq!(
            WireFrame::decode(&bad_ack),
            Err(FrameError::InvalidInputAckStatus(0x07))
        );
        // Invalid UTF-8 in CONTROL_RPC
        assert_eq!(
            WireFrame::decode(&[0x10, 0xFF, 0xFE]),
            Err(FrameError::InvalidUtf8)
        );
        // Invalid reserved bit in PLUGIN_READONLY flags
        let mut bad_ro = vec![0u8; 14];
        bad_ro[0] = 0x20;
        bad_ro[13] = 0x02;
        assert_eq!(
            WireFrame::decode(&bad_ro),
            Err(FrameError::InvalidPluginReadonlyFlags(0x02))
        );
    }

    #[test]
    fn plugin_readonly_0x20_exact_byte_layout() {
        let frame = WireFrame::PluginReadonly {
            stream_id: 7,
            byte_offset: 4096,
            flags: PluginReadonlyFlags::new(true),
            payload: b"{\"role\":\"assistant\"}\n".to_vec(),
        };
        let encoded = frame.encode();
        assert_eq!(encoded.len(), 14 + 21);
        assert_eq!(encoded[0], 0x20);
        assert_eq!(&encoded[1..5], &7u32.to_be_bytes());
        assert_eq!(&encoded[5..13], &4096u64.to_be_bytes());
        assert_eq!(encoded[13], 0x01);
        assert_eq!(&encoded[14..], b"{\"role\":\"assistant\"}\n");
        let decoded = WireFrame::decode(&encoded).unwrap();
        assert_eq!(decoded, frame);
    }
}
