use bytes::{BufMut, BytesMut};
use serde::{Deserialize, Serialize};
use std::io::Write;
use thiserror::Error;

pub const TLV_HEADER_SIZE: usize = 8;
pub const MAX_TLV_VALUE_SIZE: usize = 65527;
pub const MAX_TLV_MESSAGE_SIZE: usize = 65535;
pub const MAX_TLV_RECORDS_PER_MESSAGE: usize = 1024;
pub const MAX_STRING_LEN: usize = 4096;
pub const MAX_FIO_ESCRITA: usize = 512;
pub const MAX_UNIDADES_ESCRITA: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TlvTag(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TlvType {
    U32,
    U64,
    I32,
    Bool,
    Float,
    Double,
    Compound,
    Buffer,
    DateTime,
    StringUtf8,
    Object,
    List,
    Map,
    Guid,
    Raw,
    Unknown(u8),
}

impl TlvTag {
    pub const TAG_SESSION_TOKEN: TlvTag = TlvTag(0x010001df);
    pub const TAG_PEER_STATUS: TlvTag = TlvTag(0x0100032b);
    pub const TAG_RSA_PUBLIC_KEY: TlvTag = TlvTag(0x090001ca);
    pub const TAG_HANDSHAKE_ID: TlvTag = TlvTag(0x01000302);
    pub const TAG_HANDSHAKE_COOKIE: TlvTag = TlvTag(0x02000303);
    pub const TAG_HANDSHAKE_CRYPTO: TlvTag = TlvTag(0x09000304);
    pub const TAG_TIMESTAMP: TlvTag = TlvTag(0x020001e1);
    pub const TAG_CLIENT_VERSION: TlvTag = TlvTag(0x010001d8);
    pub const TAG_NETWORK_ID: TlvTag = TlvTag(0x020001d5);

    pub fn new(tlv_type: u8, field_id: u32) -> Self {
        Self(((tlv_type as u32) << 24) | (field_id & 0x00FFFFFF))
    }

    pub fn tlv_type(&self) -> TlvType {
        match (self.0 >> 24) as u8 {
            0x01 => TlvType::U32,
            0x02 => TlvType::U64,
            0x03 => TlvType::I32,
            0x04 => TlvType::Bool,
            0x05 => TlvType::Float,
            0x06 => TlvType::Double,
            0x08 => TlvType::Compound,
            0x09 => TlvType::Buffer,
            0x0A => TlvType::DateTime,
            0x0B => TlvType::StringUtf8,
            0x0C => TlvType::Object,
            0x0D => TlvType::List,
            0x0E => TlvType::Map,
            0x0F => TlvType::Raw,
            other => TlvType::Unknown(other),
        }
    }

    pub fn field_id(&self) -> u32 {
        self.0 & 0x00FFFFFF
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TlvValue {
    U32(u32),
    U64(u64),
    I32(i32),
    Bool { value: bool, raw: Vec<u8> },
    Float([u8; 4]),
    Double([u8; 8]),
    Buffer(Vec<u8>),
    StringUtf8(String),
    Raw(Vec<u8>),
}

impl TlvValue {
    pub fn type_name(&self) -> &'static str {
        match self {
            TlvValue::U32(_) => "U32",
            TlvValue::U64(_) => "U64",
            TlvValue::I32(_) => "I32",
            TlvValue::Bool { .. } => "Bool",
            TlvValue::Float(_) => "Float",
            TlvValue::Double(_) => "Double",
            TlvValue::Buffer(_) => "Buffer",
            TlvValue::StringUtf8(_) => "StringUtf8",
            TlvValue::Raw(_) => "Raw",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlvRecord {
    pub tag: TlvTag,
    pub value: TlvValue,
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum TlvError {
    #[error("buffer insuficiente para cabeçalho TLV: necessário 8 bytes, disponível {0}")]
    IncompleteHeader(usize),

    #[error(
        "buffer insuficiente para valor TLV: necessário {needed} bytes, disponível {available}"
    )]
    IncompleteValue { needed: usize, available: usize },

    #[error("tamanho inválido para tipo U32: esperado 4 bytes, encontrado {0}")]
    InvalidU32Length(usize),

    #[error("tamanho inválido para tipo U64: esperado 8 bytes, encontrado {0}")]
    InvalidU64Length(usize),

    #[error("tamanho inválido para tipo I32: esperado 4 bytes, encontrado {0}")]
    InvalidI32Length(usize),

    #[error("tamanho inválido para tipo BOOL: esperado 1 ou 4 bytes, encontrado {0}")]
    InvalidBoolLength(usize),

    #[error("divergência entre valor lógico e representação binária do tipo BOOL")]
    BoolValueMismatch,

    #[error("tamanho inválido para tipo FLOAT: esperado 4 bytes, encontrado {0}")]
    InvalidFloatLength(usize),

    #[error("tamanho inválido para tipo DOUBLE: esperado 8 bytes, encontrado {0}")]
    InvalidDoubleLength(usize),

    #[error("string UTF-8 excede o limite máximo permitido ({max} bytes, encontrado {size})")]
    StringTooLarge { size: usize, max: usize },

    #[error("conteúdo de string inválido para UTF-8: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),

    #[error("tamanho TLV ({0} bytes) excede o limite máximo permitido")]
    ValueTooLarge(usize),

    #[error("mensagem TLV excede o tamanho máximo permitido ({max} bytes, encontrado {size})")]
    MessageTooLarge { size: usize, max: usize },

    #[error("quantidade de registros TLV excede o limite permitido ({0})")]
    TooManyRecords(usize),

    #[error("estouro aritmético no cálculo de tamanho da mensagem TLV")]
    SizeOverflow,

    #[error("profundidade máxima excedida")]
    FundoDemais,

    #[error("caractere inválido em asciiz")]
    AsciizInvalido,

    #[error("tipo incompatível para tag TLV: esperado {expected:?}, encontrado {actual}")]
    TypeMismatch {
        expected: TlvType,
        actual: &'static str,
    },

    #[error("tamanho inválido para texto: esperado par entre 2 e 8192 bytes, encontrado {0}")]
    TextoTamanho(usize),

    #[error("texto sem terminador 0x0001")]
    SemTerminador,

    #[error("espaço insuficiente para conversão UTF-8")]
    SemEspaco,

    #[error("texto excede o limite de unidades de escrita (256)")]
    TextoLongo,

    #[error("caractere de controle não permitido no texto")]
    Controle,
}

impl TlvRecord {
    pub fn new_u32(tag: TlvTag, val: u32) -> Self {
        Self {
            tag,
            value: TlvValue::U32(val),
        }
    }

    pub fn new_u64(tag: TlvTag, val: u64) -> Self {
        Self {
            tag,
            value: TlvValue::U64(val),
        }
    }

    pub fn new_i32(tag: TlvTag, val: i32) -> Self {
        Self {
            tag,
            value: TlvValue::I32(val),
        }
    }

    pub fn new_bool_1(tag: TlvTag, val: bool) -> Self {
        Self {
            tag,
            value: TlvValue::Bool {
                value: val,
                raw: vec![if val { 1 } else { 0 }],
            },
        }
    }

    pub fn new_bool_4(tag: TlvTag, val: bool) -> Self {
        Self {
            tag,
            value: TlvValue::Bool {
                value: val,
                raw: if val {
                    vec![0, 0, 0, 1]
                } else {
                    vec![0, 0, 0, 0]
                },
            },
        }
    }

    pub fn new_bool_raw(tag: TlvTag, raw: Vec<u8>) -> Self {
        let value = match raw.len() {
            1 => raw[0] != 0,
            4 => u32::from_be_bytes(raw.as_slice().try_into().unwrap()) != 0,
            _ => false,
        };
        Self {
            tag,
            value: TlvValue::Bool { value, raw },
        }
    }

    pub fn new_buffer(tag: TlvTag, val: Vec<u8>) -> Self {
        Self {
            tag,
            value: TlvValue::Buffer(val),
        }
    }

    pub fn new_bytes(tag: TlvTag, val: Vec<u8>) -> Self {
        Self::new_buffer(tag, val)
    }

    pub fn new_string(tag: TlvTag, val: String) -> Self {
        Self {
            tag,
            value: TlvValue::StringUtf8(val),
        }
    }

    pub fn new_float_opaque(tag: TlvTag, val: [u8; 4]) -> Self {
        Self {
            tag,
            value: TlvValue::Float(val),
        }
    }

    pub fn new_double_opaque(tag: TlvTag, val: [u8; 8]) -> Self {
        Self {
            tag,
            value: TlvValue::Double(val),
        }
    }

    pub fn new_raw(tag: TlvTag, val: Vec<u8>) -> Self {
        Self {
            tag,
            value: TlvValue::Raw(val),
        }
    }

    pub fn as_u32(&self) -> Option<u32> {
        match self.value {
            TlvValue::U32(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self.value {
            TlvValue::U64(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_i32(&self) -> Option<i32> {
        match self.value {
            TlvValue::I32(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match &self.value {
            TlvValue::Bool { value, .. } => Some(*value),
            _ => None,
        }
    }

    pub fn bool_raw(&self) -> Option<&[u8]> {
        match &self.value {
            TlvValue::Bool { raw, .. } => Some(raw.as_slice()),
            _ => None,
        }
    }

    pub fn as_string(&self) -> Option<&str> {
        match &self.value {
            TlvValue::StringUtf8(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match &self.value {
            TlvValue::Buffer(b) | TlvValue::Raw(b) => b.as_slice(),
            TlvValue::StringUtf8(s) => s.as_bytes(),
            TlvValue::Float(f) => f.as_slice(),
            TlvValue::Double(d) => d.as_slice(),
            TlvValue::Bool { raw, .. } => raw.as_slice(),
            _ => &[],
        }
    }

    pub fn encoded_len(&self) -> usize {
        TLV_HEADER_SIZE
            + match &self.value {
                TlvValue::U32(_) | TlvValue::I32(_) | TlvValue::Float(_) => 4,
                TlvValue::U64(_) | TlvValue::Double(_) => 8,
                TlvValue::Bool { raw, .. } => raw.len(),
                TlvValue::Buffer(b) | TlvValue::Raw(b) => b.len(),
                TlvValue::StringUtf8(s) => s.len(),
            }
    }

    pub fn validate(&self) -> Result<(), TlvError> {
        let expected_type = self.tag.tlv_type();
        let compatible = matches!(
            (&self.value, expected_type),
            (TlvValue::U32(_), TlvType::U32)
                | (TlvValue::U64(_), TlvType::U64)
                | (TlvValue::I32(_), TlvType::I32)
                | (TlvValue::Bool { .. }, TlvType::Bool)
                | (TlvValue::Float(_), TlvType::Float)
                | (TlvValue::Double(_), TlvType::Double)
                | (TlvValue::Buffer(_), TlvType::Buffer)
                | (TlvValue::StringUtf8(_), TlvType::StringUtf8)
                | (
                    TlvValue::Raw(_),
                    TlvType::Compound
                        | TlvType::DateTime
                        | TlvType::Object
                        | TlvType::List
                        | TlvType::Map
                        | TlvType::Unknown(_)
                )
        );

        if !compatible {
            return Err(TlvError::TypeMismatch {
                expected: expected_type,
                actual: self.value.type_name(),
            });
        }

        match &self.value {
            TlvValue::U32(_) | TlvValue::I32(_) | TlvValue::Float(_) => Ok(()),
            TlvValue::U64(_) | TlvValue::Double(_) => Ok(()),
            TlvValue::Bool { value, raw } => {
                if raw.len() != 1 && raw.len() != 4 {
                    return Err(TlvError::InvalidBoolLength(raw.len()));
                }
                let decoded = match raw.len() {
                    1 => raw[0] != 0,
                    4 => u32::from_be_bytes(raw.as_slice().try_into().unwrap()) != 0,
                    _ => unreachable!(),
                };
                if decoded != *value {
                    return Err(TlvError::BoolValueMismatch);
                }
                Ok(())
            }
            TlvValue::Buffer(b) | TlvValue::Raw(b) => {
                if b.len() > MAX_TLV_VALUE_SIZE {
                    return Err(TlvError::ValueTooLarge(b.len()));
                }
                Ok(())
            }
            TlvValue::StringUtf8(s) => {
                if s.len() > MAX_STRING_LEN {
                    return Err(TlvError::StringTooLarge {
                        size: s.len(),
                        max: MAX_STRING_LEN,
                    });
                }
                Ok(())
            }
        }
    }

    pub fn try_to_bytes(&self) -> Result<Vec<u8>, TlvError> {
        self.validate()?;
        let encoded_len = self.encoded_len();
        let mut buf = BytesMut::with_capacity(encoded_len);
        match &self.value {
            TlvValue::U32(v) => {
                buf.put_u32(4);
                buf.put_u32(self.tag.0);
                buf.put_u32(*v);
            }
            TlvValue::U64(v) => {
                buf.put_u32(8);
                buf.put_u32(self.tag.0);
                buf.put_u64(*v);
            }
            TlvValue::I32(v) => {
                buf.put_u32(4);
                buf.put_u32(self.tag.0);
                buf.put_i32(*v);
            }
            TlvValue::Bool { raw, .. } => {
                if raw.len() != 1 && raw.len() != 4 {
                    return Err(TlvError::InvalidBoolLength(raw.len()));
                }
                buf.put_u32(raw.len() as u32);
                buf.put_u32(self.tag.0);
                buf.extend_from_slice(raw);
            }
            TlvValue::Float(f) => {
                buf.put_u32(4);
                buf.put_u32(self.tag.0);
                buf.extend_from_slice(f);
            }
            TlvValue::Double(d) => {
                buf.put_u32(8);
                buf.put_u32(self.tag.0);
                buf.extend_from_slice(d);
            }
            TlvValue::Buffer(b) | TlvValue::Raw(b) => {
                buf.put_u32(b.len() as u32);
                buf.put_u32(self.tag.0);
                buf.extend_from_slice(b);
            }
            TlvValue::StringUtf8(s) => {
                buf.put_u32(s.len() as u32);
                buf.put_u32(self.tag.0);
                buf.extend_from_slice(s.as_bytes());
            }
        }
        Ok(buf.to_vec())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.try_to_bytes()
            .expect("falha ao serializar TlvRecord: restrições de formato ou tamanho violadas")
    }

    pub fn parse(input: &[u8]) -> Result<(Self, usize), TlvError> {
        if input.len() < TLV_HEADER_SIZE {
            return Err(TlvError::IncompleteHeader(input.len()));
        }

        let length = u32::from_be_bytes(input[0..4].try_into().unwrap()) as usize;
        let tag = TlvTag(u32::from_be_bytes(input[4..8].try_into().unwrap()));

        if length > MAX_TLV_VALUE_SIZE {
            return Err(TlvError::ValueTooLarge(length));
        }

        let total_size = TLV_HEADER_SIZE
            .checked_add(length)
            .ok_or(TlvError::ValueTooLarge(length))?;

        if input.len() < total_size {
            return Err(TlvError::IncompleteValue {
                needed: total_size,
                available: input.len(),
            });
        }

        let val_bytes = &input[TLV_HEADER_SIZE..total_size];

        let value = match tag.tlv_type() {
            TlvType::U32 => {
                if length != 4 {
                    return Err(TlvError::InvalidU32Length(length));
                }
                TlvValue::U32(u32::from_be_bytes(val_bytes.try_into().unwrap()))
            }
            TlvType::U64 => {
                if length != 8 {
                    return Err(TlvError::InvalidU64Length(length));
                }
                TlvValue::U64(u64::from_be_bytes(val_bytes.try_into().unwrap()))
            }
            TlvType::I32 => {
                if length != 4 {
                    return Err(TlvError::InvalidI32Length(length));
                }
                TlvValue::I32(i32::from_be_bytes(val_bytes.try_into().unwrap()))
            }
            TlvType::Bool => {
                let (b_val, raw_bytes) = match length {
                    1 => (val_bytes[0] != 0, val_bytes.to_vec()),
                    4 => (
                        u32::from_be_bytes(val_bytes.try_into().unwrap()) != 0,
                        val_bytes.to_vec(),
                    ),
                    other => return Err(TlvError::InvalidBoolLength(other)),
                };
                TlvValue::Bool {
                    value: b_val,
                    raw: raw_bytes,
                }
            }
            TlvType::Float => {
                if length != 4 {
                    return Err(TlvError::InvalidFloatLength(length));
                }
                TlvValue::Float(val_bytes.try_into().unwrap())
            }
            TlvType::Double => {
                if length != 8 {
                    return Err(TlvError::InvalidDoubleLength(length));
                }
                TlvValue::Double(val_bytes.try_into().unwrap())
            }
            TlvType::StringUtf8 => {
                if length > MAX_STRING_LEN {
                    return Err(TlvError::StringTooLarge {
                        size: length,
                        max: MAX_STRING_LEN,
                    });
                }
                let s = std::str::from_utf8(val_bytes)?;
                TlvValue::StringUtf8(s.to_string())
            }
            TlvType::Buffer => TlvValue::Buffer(val_bytes.to_vec()),
            _ => TlvValue::Raw(val_bytes.to_vec()),
        };

        Ok((Self { tag, value }, total_size))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlvMessage {
    pub records: Vec<TlvRecord>,
}

impl TlvMessage {
    pub fn new() -> Self {
        Self {
            records: Vec::new(),
        }
    }

    pub fn encoded_len(&self) -> usize {
        self.records
            .iter()
            .fold(0usize, |acc, r| acc.saturating_add(r.encoded_len()))
    }

    pub fn try_add(&mut self, record: TlvRecord) -> Result<(), TlvError> {
        if self.records.len() >= MAX_TLV_RECORDS_PER_MESSAGE {
            return Err(TlvError::TooManyRecords(self.records.len()));
        }
        record.validate()?;

        let mut current_size: usize = 0;
        for r in &self.records {
            current_size = current_size
                .checked_add(r.encoded_len())
                .ok_or(TlvError::SizeOverflow)?;
        }

        let record_len = record.encoded_len();
        let new_total = current_size
            .checked_add(record_len)
            .ok_or(TlvError::SizeOverflow)?;

        if new_total > MAX_TLV_MESSAGE_SIZE {
            return Err(TlvError::MessageTooLarge {
                size: new_total,
                max: MAX_TLV_MESSAGE_SIZE,
            });
        }

        self.records.push(record);
        Ok(())
    }

    pub fn add(&mut self, record: TlvRecord) {
        self.try_add(record)
            .expect("falha ao adicionar registro na mensagem TLV: limites de tamanho ou quantidade excedidos");
    }

    pub fn try_add_u32(&mut self, tag: TlvTag, val: u32) -> Result<(), TlvError> {
        self.try_add(TlvRecord::new_u32(tag, val))
    }

    pub fn try_add_u64(&mut self, tag: TlvTag, val: u64) -> Result<(), TlvError> {
        self.try_add(TlvRecord::new_u64(tag, val))
    }

    pub fn try_add_i32(&mut self, tag: TlvTag, val: i32) -> Result<(), TlvError> {
        self.try_add(TlvRecord::new_i32(tag, val))
    }

    pub fn try_add_bool_1(&mut self, tag: TlvTag, val: bool) -> Result<(), TlvError> {
        self.try_add(TlvRecord::new_bool_1(tag, val))
    }

    pub fn try_add_bool_4(&mut self, tag: TlvTag, val: bool) -> Result<(), TlvError> {
        self.try_add(TlvRecord::new_bool_4(tag, val))
    }

    pub fn try_add_bool_raw(&mut self, tag: TlvTag, raw: Vec<u8>) -> Result<(), TlvError> {
        self.try_add(TlvRecord::new_bool_raw(tag, raw))
    }

    pub fn try_add_buffer(&mut self, tag: TlvTag, val: Vec<u8>) -> Result<(), TlvError> {
        self.try_add(TlvRecord::new_buffer(tag, val))
    }

    pub fn try_add_string(&mut self, tag: TlvTag, val: String) -> Result<(), TlvError> {
        self.try_add(TlvRecord::new_string(tag, val))
    }

    pub fn add_u32(&mut self, tag: TlvTag, val: u32) {
        self.add(TlvRecord::new_u32(tag, val));
    }

    pub fn add_u64(&mut self, tag: TlvTag, val: u64) {
        self.add(TlvRecord::new_u64(tag, val));
    }

    pub fn add_i32(&mut self, tag: TlvTag, val: i32) {
        self.add(TlvRecord::new_i32(tag, val));
    }

    pub fn add_bool_1(&mut self, tag: TlvTag, val: bool) {
        self.add(TlvRecord::new_bool_1(tag, val));
    }

    pub fn add_bool_4(&mut self, tag: TlvTag, val: bool) {
        self.add(TlvRecord::new_bool_4(tag, val));
    }

    pub fn add_bool_raw(&mut self, tag: TlvTag, raw: Vec<u8>) {
        self.add(TlvRecord::new_bool_raw(tag, raw))
    }

    pub fn add_buffer(&mut self, tag: TlvTag, val: Vec<u8>) {
        self.add(TlvRecord::new_buffer(tag, val))
    }

    pub fn add_string(&mut self, tag: TlvTag, val: String) {
        self.add(TlvRecord::new_string(tag, val))
    }

    pub fn get(&self, tag: TlvTag) -> Option<&TlvRecord> {
        self.records.iter().find(|r| r.tag == tag)
    }

    pub fn get_all(&self, tag: TlvTag) -> Vec<&TlvRecord> {
        self.records.iter().filter(|r| r.tag == tag).collect()
    }

    pub fn get_u32(&self, tag: TlvTag) -> Option<u32> {
        self.get(tag).and_then(|r| r.as_u32())
    }

    pub fn get_u64(&self, tag: TlvTag) -> Option<u64> {
        self.get(tag).and_then(|r| r.as_u64())
    }

    pub fn get_i32(&self, tag: TlvTag) -> Option<i32> {
        self.get(tag).and_then(|r| r.as_i32())
    }

    pub fn get_bool(&self, tag: TlvTag) -> Option<bool> {
        self.get(tag).and_then(|r| r.as_bool())
    }

    pub fn get_bool_raw(&self, tag: TlvTag) -> Option<&[u8]> {
        self.get(tag).and_then(|r| r.bool_raw())
    }

    pub fn get_string(&self, tag: TlvTag) -> Option<&str> {
        self.get(tag).and_then(|r| r.as_string())
    }

    pub fn get_buffer(&self, tag: TlvTag) -> Option<&[u8]> {
        self.get(tag).map(|r| r.as_bytes())
    }

    pub fn try_to_bytes(&self) -> Result<Vec<u8>, TlvError> {
        if self.records.len() > MAX_TLV_RECORDS_PER_MESSAGE {
            return Err(TlvError::TooManyRecords(self.records.len()));
        }

        let mut total_size: usize = 0;
        for r in &self.records {
            r.validate()?;
            total_size = total_size
                .checked_add(r.encoded_len())
                .ok_or(TlvError::SizeOverflow)?;
        }

        if total_size > MAX_TLV_MESSAGE_SIZE {
            return Err(TlvError::MessageTooLarge {
                size: total_size,
                max: MAX_TLV_MESSAGE_SIZE,
            });
        }

        let mut buf = Vec::with_capacity(total_size);
        for r in &self.records {
            buf.extend_from_slice(&r.try_to_bytes()?);
        }
        Ok(buf)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.try_to_bytes()
            .expect("falha ao serializar TlvMessage: mensagem excede limites permitidos")
    }

    pub fn parse(mut input: &[u8]) -> Result<Self, TlvError> {
        if input.len() > MAX_TLV_MESSAGE_SIZE {
            return Err(TlvError::MessageTooLarge {
                size: input.len(),
                max: MAX_TLV_MESSAGE_SIZE,
            });
        }

        let mut records = Vec::new();
        while !input.is_empty() {
            if records.len() >= MAX_TLV_RECORDS_PER_MESSAGE {
                return Err(TlvError::TooManyRecords(records.len()));
            }
            let (rec, consumed) = TlvRecord::parse(input)?;
            records.push(rec);
            input = &input[consumed..];
        }
        Ok(Self { records })
    }
}

/// Constantes do Codificador (§2.1, §2.6).
pub const MAX_PROFUNDIDADE: usize = 8;
pub const MAX_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_REGISTROS: usize = 16384;

/// Converte uma string UTF-8 para o formato "fio" (UTF-16BE com terminador 0x0001).
///
/// Retorna o número de bytes escritos no buffer.
fn texto_para_fio(utf8: &str, buf: &mut [u8]) -> Result<usize, TlvError> {
    let bytes = utf8.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(TlvError::TextoTamanho(bytes.len()));
    }
    if bytes.len() + 2 > buf.len() {
        return Err(TlvError::SemEspaco);
    }
    buf[..bytes.len()].copy_from_slice(bytes);
    buf[bytes.len()] = 0;
    buf[bytes.len() + 1] = 1;
    Ok(bytes.len() + 2)
}

/// Codificador de mensagens TLV com suporte a contêineres aninhados (§2.6).
pub struct Codificador {
    w: Vec<u8>,
    total: usize,
    abertos: [usize; MAX_PROFUNDIDADE],
    nivel: usize,
}

impl Codificador {
    pub fn new() -> Self {
        Self {
            w: Vec::new(),
            total: 0,
            abertos: [0; MAX_PROFUNDIDADE],
            nivel: 0,
        }
    }

    pub fn new_with_buffer(buf: &mut [u8]) -> Self {
        Self {
            w: Vec::new(),
            total: 0,
            abertos: [0; MAX_PROFUNDIDADE],
            nivel: 0,
        }
    }

    pub fn mensagem(&mut self, direcao: TlvTag, op: u32) -> Result<(), TlvError> {
        self.int32(direcao, op)
    }

    pub fn registro(&mut self, tag: TlvTag, valor: &[u8]) -> Result<(), TlvError> {
        if self.nivel >= MAX_PROFUNDIDADE {
            return Err(TlvError::FundoDemais);
        }
        let len = valor.len();
        if len > MAX_TLV_VALUE_SIZE {
            return Err(TlvError::ValueTooLarge(len));
        }
        let header = (tag.0 << 24) | len as u32;
        let mut header_buf = [0u8; TLV_HEADER_SIZE];
        header_buf[0..4].copy_from_slice(&(len as u32).to_be_bytes());
        header_buf[4..8].copy_from_slice(&tag.0.to_be_bytes());
        self.w.extend_from_slice(&header_buf);
        self.w.extend_from_slice(valor);
        self.total += TLV_HEADER_SIZE + len;
        Ok(())
    }

    pub fn int32(&mut self, tag: TlvTag, v: u32) -> Result<(), TlvError> {
        debug_assert_eq!(tag.tlv_type(), TlvType::U32);
        let mut b = [0u8; 4];
        b.copy_from_slice(&v.to_be_bytes());
        self.registro(tag, &b)
    }

    pub fn int64(&mut self, tag: TlvTag, v: u64) -> Result<(), TlvError> {
        debug_assert_eq!(tag.tlv_type(), TlvType::U64);
        let mut b = [0u8; 8];
        b.copy_from_slice(&v.to_be_bytes());
        self.registro(tag, &b)
    }

    pub fn flag(&mut self, tag: TlvTag, v: bool) -> Result<(), TlvError> {
        debug_assert_eq!(tag.tlv_type(), TlvType::Bool);
        let mut b = [0u8; 4];
        b[3] = if v { 1 } else { 0 };
        self.registro(tag, &b)
    }

    pub fn guid(&mut self, tag: TlvTag, v: &[u8; 16]) -> Result<(), TlvError> {
        debug_assert_eq!(tag.tlv_type(), TlvType::Guid);
        self.registro(tag, v)
    }

    pub fn binario(&mut self, tag: TlvTag, v: &[u8]) -> Result<(), TlvError> {
        debug_assert_eq!(tag.tlv_type(), TlvType::Buffer);
        self.registro(tag, v)
    }

    pub fn blob(&mut self, tag: TlvTag, v: &[u8]) -> Result<(), TlvError> {
        debug_assert_eq!(tag.tlv_type(), TlvType::Raw);
        self.registro(tag, v)
    }

    pub fn texto(&mut self, tag: TlvTag, utf8: &str) -> Result<(), TlvError> {
        debug_assert_eq!(tag.tlv_type(), TlvType::StringUtf8);
        let mut buf = [0u8; MAX_FIO_ESCRITA];
        let len = texto_para_fio(utf8, &mut buf)?;
        self.registro(tag, &buf[..len])
    }

    pub fn asciiz(&mut self, tag: TlvTag, ascii: &str) -> Result<(), TlvError> {
        debug_assert_eq!(tag.tlv_type(), TlvType::StringUtf8);
        for b in ascii.bytes() {
            if b == 0 || b >= 0x80 {
                return Err(TlvError::AsciizInvalido);
            }
        }
        let mut buf = Vec::with_capacity(ascii.len() + 1);
        buf.extend_from_slice(ascii.as_bytes());
        buf.push(0);
        self.registro(tag, &buf)
    }

    pub fn abrir(&mut self, tag: TlvTag) -> Result<(), TlvError> {
        debug_assert_eq!(tag.tlv_type(), TlvType::Compound);
        debug_assert!(self.nivel < MAX_PROFUNDIDADE);

        let inicio = self.total;
        self.w
            .write_all(&[0u8; 4])
            .map_err(|_| TlvError::SizeOverflow)?;
        self.w
            .write_all(&tag.0.to_be_bytes())
            .map_err(|_| TlvError::SizeOverflow)?;
        self.total += TLV_HEADER_SIZE;

        self.abertos[self.nivel] = inicio;
        self.nivel += 1;
        Ok(())
    }

    pub fn fechar(&mut self) -> Result<(), TlvError> {
        if self.nivel == 0 {
            return Err(TlvError::FundoDemais);
        }
        self.nivel -= 1;
        let desde = self.total - self.abertos[self.nivel];
        let len = desde
            .checked_sub(TLV_HEADER_SIZE)
            .ok_or(TlvError::SizeOverflow)?;
        let header_pos = self.abertos[self.nivel];
        self.w[header_pos..header_pos + 4].copy_from_slice(&len.to_be_bytes());
        Ok(())
    }

    pub fn into_inner(self) -> Vec<u8> {
        self.w
    }
}

/// Erro específico do Codificador.
#[derive(Debug, thiserror::Error)]
pub enum CodificadorError {
    #[error("tamanho excede o limite")]
    TamanhoExcedido,
    #[error("profundidade máxima excedida")]
    ProfundidadeExcedida,
    #[error("contêiner não aberto")]
    NaoAberto,
    #[error("erro de E/S: {0}")]
    Io(#[from] std::io::Error),
}
