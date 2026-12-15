//! Canonical binary encoding. Little-endian integers and CompactSize lengths,
//! as in Bitcoin. Every value has exactly one valid encoding.
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeError(pub &'static str);
impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "decode error: {}", self.0)
    }
}
impl std::error::Error for DecodeError {}
pub type Decoded<T> = Result<T, DecodeError>;

pub struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf }
    }
    pub fn remaining(&self) -> usize {
        self.buf.len()
    }
    pub fn take(&mut self, n: usize) -> Decoded<&'a [u8]> {
        if n > self.buf.len() {
            return Err(DecodeError("unexpected end of data"));
        }
        let (a, b) = self.buf.split_at(n);
        self.buf = b;
        Ok(a)
    }
    pub fn array<const N: usize>(&mut self) -> Decoded<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    pub fn u8(&mut self) -> Decoded<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Decoded<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }
    pub fn u32(&mut self) -> Decoded<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    pub fn u64(&mut self) -> Decoded<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    /// CompactSize. Non-minimal encodings are rejected.
    pub fn size(&mut self) -> Decoded<usize> {
        let (v, min) = match self.u8()? {
            253 => (self.u16()? as u64, 253),
            254 => (self.u32()? as u64, 0x1_0000),
            255 => (self.u64()?, 0x1_0000_0000),
            n => (n as u64, 0),
        };
        if v < min {
            return Err(DecodeError("non-canonical size"));
        }
        usize::try_from(v).map_err(|_| DecodeError("size too large"))
    }
    /// A count of items that each occupy at least `min_item` bytes. Bounding it
    /// by the remaining input prevents oversized allocations.
    pub fn count(&mut self, min_item: usize) -> Decoded<usize> {
        let n = self.size()?;
        if n > self.remaining() / min_item.max(1) {
            return Err(DecodeError("count exceeds data"));
        }
        Ok(n)
    }
    pub fn bytes(&mut self, max: usize) -> Decoded<Vec<u8>> {
        let n = self.size()?;
        if n > max {
            return Err(DecodeError("byte string too long"));
        }
        Ok(self.take(n)?.to_vec())
    }
    pub fn finish(self) -> Decoded<()> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(DecodeError("trailing data"))
        }
    }
}

pub fn put_size(out: &mut Vec<u8>, n: usize) {
    if n < 253 {
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(253);
        out.extend((n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        out.push(254);
        out.extend((n as u32).to_le_bytes());
    } else {
        out.push(255);
        out.extend((n as u64).to_le_bytes());
    }
}
pub fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_size(out, b.len());
    out.extend_from_slice(b);
}

pub trait Codec: Sized {
    fn write(&self, out: &mut Vec<u8>);
    fn read(r: &mut Reader) -> Decoded<Self>;

    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        self.write(&mut v);
        v
    }
    /// Decode the whole buffer. Trailing bytes are an error.
    fn decode(b: &[u8]) -> Decoded<Self> {
        let mut r = Reader::new(b);
        let v = Self::read(&mut r)?;
        r.finish()?;
        Ok(v)
    }
}
