//! Encoder implementations and chaining

use anyhow::Result;
use crate::core::Encoder;
use std::fmt::Debug;

/// Chain multiple encoders together
pub struct EncoderChain {
    encoders: Vec<Box<dyn Encoder>>,
}

impl EncoderChain {
    pub fn new() -> Self {
        Self {
            encoders: Vec::new(),
        }
    }
    
    pub fn add(mut self, encoder: Box<dyn Encoder>) -> Self {
        self.encoders.push(encoder);
        self
    }
    
    /// Apply all encoders in sequence
    pub fn encode(&self, data: &[u8]) -> Result<Vec<u8>> {
        let mut result = data.to_vec();
        
        for encoder in &self.encoders {
            result = encoder.encode(&result)?;
        }
        
        Ok(result)
    }
}

/// Base64 encoder
pub struct Base64Encoder;

impl Encoder for Base64Encoder {
    fn id(&self) -> &str {
        "base64"
    }
    
    fn name(&self) -> &str {
        "Base64"
    }
    
    fn encode(&self, data: &[u8]) -> Result<Vec<u8>> {
        use base64::{Engine as _, engine::general_purpose};
        Ok(general_purpose::STANDARD.encode(data).into_bytes())
    }
}

impl Debug for Base64Encoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Base64Encoder").finish()
    }
}

/// Hex encoder
pub struct HexEncoder;

impl Encoder for HexEncoder {
    fn id(&self) -> &str {
        "hex"
    }
    
    fn name(&self) -> &str {
        "Hexadecimal"
    }
    
    fn encode(&self, data: &[u8]) -> Result<Vec<u8>> {
        Ok(hex::encode(data).into_bytes())
    }
}

impl Debug for HexEncoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HexEncoder").finish()
    }
}

/// Gzip + Base64 encoder
pub struct GzipBase64Encoder;

impl Encoder for GzipBase64Encoder {
    fn id(&self) -> &str {
        "gzip_base64"
    }
    
    fn name(&self) -> &str {
        "Gzip + Base64"
    }
    
    fn encode(&self, data: &[u8]) -> Result<Vec<u8>> {
        use base64::{Engine as _, engine::general_purpose};
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;
        
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data)?;
        let compressed = encoder.finish()?;
        
        Ok(general_purpose::STANDARD.encode(compressed).into_bytes())
    }
}

impl Debug for GzipBase64Encoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GzipBase64Encoder").finish()
    }
}

/// URL encoder
pub struct UrlEncoder;

impl Encoder for UrlEncoder {
    fn id(&self) -> &str {
        "url"
    }
    
    fn name(&self) -> &str {
        "URL Encoding"
    }
    
    fn encode(&self, data: &[u8]) -> Result<Vec<u8>> {
        let s = String::from_utf8_lossy(data);
        let encoded = urlencoding::encode(&s);
        Ok(encoded.into_owned().into_bytes())
    }
}

impl Debug for UrlEncoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UrlEncoder").finish()
    }
}

// Additional encoder modules
mod raw;
pub use raw::RawEncoder;

/// UTF-16LE encoder (.NET compatibility)
pub struct UTF16LEEncoder;

impl Encoder for UTF16LEEncoder {
    fn id(&self) -> &str {
        "utf16le"
    }
    
    fn name(&self) -> &str {
        "UTF-16 Little Endian"
    }
    
    fn encode(&self, data: &[u8]) -> Result<Vec<u8>> {
        let s = String::from_utf8_lossy(data);
        let mut result = Vec::new();
        for ch in s.chars() {
            let bytes = (ch as u16).to_le_bytes();
            result.extend_from_slice(&bytes);
        }
        Ok(result)
    }
}

impl Debug for UTF16LEEncoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UTF16LEEncoder").finish()
    }
}

/// UTF-16BE encoder
pub struct UTF16BEEncoder;

impl Encoder for UTF16BEEncoder {
    fn id(&self) -> &str {
        "utf16be"
    }
    
    fn name(&self) -> &str {
        "UTF-16 Big Endian"
    }
    
    fn encode(&self, data: &[u8]) -> Result<Vec<u8>> {
        let s = String::from_utf8_lossy(data);
        let mut result = Vec::new();
        for ch in s.chars() {
            let bytes = (ch as u16).to_be_bytes();
            result.extend_from_slice(&bytes);
        }
        Ok(result)
    }
}

impl Debug for UTF16BEEncoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UTF16BEEncoder").finish()
    }
}

/// Zlib compression encoder
pub struct ZlibEncoder;

impl Encoder for ZlibEncoder {
    fn id(&self) -> &str {
        "zlib"
    }
    
    fn name(&self) -> &str {
        "Zlib Compression"
    }
    
    fn encode(&self, data: &[u8]) -> Result<Vec<u8>> {
        use flate2::Compression;
        use flate2::write::ZlibEncoder as ZlibWriter;
        use std::io::Write;
        
        let mut encoder = ZlibWriter::new(Vec::new(), Compression::default());
        encoder.write_all(data)?;
        Ok(encoder.finish()?)
    }
}

impl Debug for ZlibEncoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZlibEncoder").finish()
    }
}

/// ROT13 encoder
pub struct Rot13Encoder;

impl Encoder for Rot13Encoder {
    fn id(&self) -> &str {
        "rot13"
    }
    
    fn name(&self) -> &str {
        "ROT13 Cipher"
    }
    
    fn encode(&self, data: &[u8]) -> Result<Vec<u8>> {
        let mut result = Vec::new();
        for &byte in data {
            let encoded = match byte {
                b'a'..=b'z' => ((byte - b'a' + 13) % 26) + b'a',
                b'A'..=b'Z' => ((byte - b'A' + 13) % 26) + b'A',
                _ => byte,
            };
            result.push(encoded);
        }
        Ok(result)
    }
}

impl Debug for Rot13Encoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rot13Encoder").finish()
    }
}

/// Base64 with offsets (Python HeySerial compatibility)
pub struct Base64OffsetEncoder {
    offset: usize,
}

impl Base64OffsetEncoder {
    pub fn new(offset: usize) -> Self {
        Self { offset }
    }
}

impl Encoder for Base64OffsetEncoder {
    fn id(&self) -> &str {
        "base64_offset"
    }
    
    fn name(&self) -> &str {
        "Base64 with Offset"
    }
    
    fn encode(&self, data: &[u8]) -> Result<Vec<u8>> {
        use base64::{Engine as _, engine::general_purpose};
        
        // Add null bytes for offset
        let mut padded = vec![0u8; self.offset];
        padded.extend_from_slice(data);
        
        let encoded = general_purpose::STANDARD.encode(&padded);
        
        // Return after skipping the offset chars
        let skip_chars = if self.offset == 1 { 2 } else { 3 };
        Ok(encoded[skip_chars..].trim_end_matches('=').as_bytes().to_vec())
    }
}

impl Debug for Base64OffsetEncoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Base64OffsetEncoder")
            .field("offset", &self.offset)
            .finish()
    }
}

/// Get all built-in encoders
pub fn get_builtin_encoders() -> Vec<Box<dyn Encoder>> {
    vec![
        Box::new(RawEncoder),
        Box::new(Base64Encoder),
        Box::new(HexEncoder),
        Box::new(GzipBase64Encoder),
        Box::new(UrlEncoder),
        Box::new(UTF16LEEncoder),
        Box::new(UTF16BEEncoder),
        Box::new(ZlibEncoder),
        Box::new(Rot13Encoder),
        Box::new(Base64OffsetEncoder::new(0)),
        Box::new(Base64OffsetEncoder::new(1)),
        Box::new(Base64OffsetEncoder::new(2)),
    ]
}

// Add urlencoding to dependencies
pub use urlencoding;