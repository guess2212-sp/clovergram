// Atomic JSON store for per-account chat folder orders.
// Schema:
//   {
//     "version": 1,
//     "accounts": {
//       "123456789": [2, 0, 5, 3]
//     }
//   }

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use crate::order::dedup_preserve_order;

pub const SCHEMA_VERSION: u32 = 1;
pub const STORE_FILE_NAME: &str = "clover_filters_order.json";
const MAX_JSON_DEPTH: usize = 16;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OrderData {
    pub version: u32,
    pub accounts: BTreeMap<u64, Vec<i32>>,
}

#[derive(Default)]
struct StoreState {
    dir: Option<PathBuf>,
    data: OrderData,
}

static STORE: Mutex<StoreState> = Mutex::new(StoreState {
    dir: None,
    data: OrderData {
        version: SCHEMA_VERSION,
        accounts: BTreeMap::new(),
    },
});

fn store_path(dir: &Path) -> PathBuf {
    dir.join(STORE_FILE_NAME)
}

fn load_from_path(path: &Path) -> OrderData {
    let Ok(bytes) = fs::read(path) else {
        return OrderData {
            version: SCHEMA_VERSION,
            accounts: BTreeMap::new(),
        };
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return OrderData {
            version: SCHEMA_VERSION,
            accounts: BTreeMap::new(),
        };
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    parse_order_json(text).unwrap_or_else(|| OrderData {
        version: SCHEMA_VERSION,
        accounts: BTreeMap::new(),
    })
}

pub fn serialize_order_json(data: &OrderData) -> String {
    let mut out = String::new();
    out.push_str("{\n  \"version\": ");
    out.push_str(&SCHEMA_VERSION.to_string());
    out.push_str(",\n  \"accounts\": {");
    if !data.accounts.is_empty() {
        out.push('\n');
        let total = data.accounts.len();
        for (idx, (uid, ids)) in data.accounts.iter().enumerate() {
            out.push_str("    \"");
            out.push_str(&uid.to_string());
            out.push_str("\": [");
            for (j, id) in ids.iter().enumerate() {
                if j > 0 {
                    out.push_str(", ");
                }
                out.push_str(&id.to_string());
            }
            out.push(']');
            if idx + 1 < total {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("}\n}\n");
    out
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn consume(&mut self, expected: u8) -> bool {
        self.skip_ws();
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_string(&mut self) -> Option<String> {
        self.skip_ws();
        if self.peek()? != b'"' {
            return None;
        }
        self.pos += 1;
        let mut out = Vec::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return String::from_utf8(out).ok(),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return None;
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let ch = self.parse_unicode_escape()?;
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return None,
                    }
                }
                0x00..=0x1f => return None,
                _ => out.push(b),
            }
        }
        None
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        if self.pos + 4 > self.bytes.len() {
            return None;
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).ok()?;
        self.pos += 4;
        u16::from_str_radix(s, 16).ok()
    }

    fn parse_unicode_escape(&mut self) -> Option<char> {
        let first = self.parse_hex4()?;
        if (0xD800..=0xDBFF).contains(&first) {
            if self.pos + 2 > self.bytes.len()
                || self.bytes[self.pos] != b'\\'
                || self.bytes[self.pos + 1] != b'u'
            {
                return None;
            }
            self.pos += 2;
            let second = self.parse_hex4()?;
            if !(0xDC00..=0xDFFF).contains(&second) {
                return None;
            }
            let code = 0x10000
                + (((first as u32 - 0xD800) << 10) | (second as u32 - 0xDC00));
            char::from_u32(code)
        } else {
            char::from_u32(first as u32)
        }
    }

    fn parse_i64_token(&mut self) -> Option<i64> {
        self.skip_ws();
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digits_start {
            return None;
        }
        // Reject floats or exponents as integers.
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return None;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
        s.parse::<i64>().ok()
    }

    fn skip_value(&mut self, depth: usize) -> Option<()> {
        if depth > MAX_JSON_DEPTH {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            b'"' => {
                self.parse_string()?;
                Some(())
            }
            b'{' => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Some(());
                }
                loop {
                    self.parse_string()?;
                    if !self.consume(b':') {
                        return None;
                    }
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Some(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b't' => self.consume_literal(b"true"),
            b'f' => self.consume_literal(b"false"),
            b'n' => self.consume_literal(b"null"),
            b'-' | b'0'..=b'9' => self.skip_number(),
            _ => None,
        }
    }

    fn consume_literal(&mut self, lit: &[u8]) -> Option<()> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Some(())
        } else {
            None
        }
    }

    fn skip_number(&mut self) -> Option<()> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let d1 = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.pos == d1 {
            return None;
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let d2 = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == d2 {
                return None;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let d3 = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == d3 {
                return None;
            }
        }
        Some(())
    }

    fn parse_id_array(&mut self) -> Option<Vec<i32>> {
        if !self.consume(b'[') {
            return None;
        }
        self.skip_ws();
        let mut raw = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Some(raw);
        }
        loop {
            let saved_pos = self.pos;
            if let Some(v) = self.parse_i64_token() {
                if let Ok(id) = i32::try_from(v) {
                    raw.push(id);
                }
            } else {
                // Skip non-integer garbage entries cleanly without failing whole file.
                self.pos = saved_pos;
                self.skip_value(2)?;
            }
            self.skip_ws();
            match self.peek()? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Some(dedup_preserve_order(&raw));
                }
                _ => return None,
            }
        }
    }

    fn parse_accounts(&mut self) -> Option<BTreeMap<u64, Vec<i32>>> {
        if !self.consume(b'{') {
            return None;
        }
        self.skip_ws();
        let mut accounts = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Some(accounts);
        }
        loop {
            let key = self.parse_string()?;
            if !self.consume(b':') {
                return None;
            }
            self.skip_ws();
            if self.peek() == Some(b'[') {
                let ids = self.parse_id_array()?;
                if let Ok(uid) = key.parse::<u64>() {
                    if !ids.is_empty() {
                        accounts.insert(uid, ids);
                    }
                }
            } else {
                self.skip_value(2)?;
            }
            self.skip_ws();
            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some(accounts);
                }
                _ => return None,
            }
        }
    }
}

pub fn parse_order_json(input: &str) -> Option<OrderData> {
    let mut parser = JsonParser::new(input);
    if !parser.consume(b'{') {
        return None;
    }
    parser.skip_ws();
    let mut data = OrderData {
        version: SCHEMA_VERSION,
        accounts: BTreeMap::new(),
    };
    if parser.peek() == Some(b'}') {
        parser.pos += 1;
        parser.skip_ws();
        return if parser.pos == parser.bytes.len() {
            Some(data)
        } else {
            None
        };
    }
    loop {
        let key = parser.parse_string()?;
        if !parser.consume(b':') {
            return None;
        }
        match key.as_str() {
            "version" => {
                let saved = parser.pos;
                if let Some(v) = parser.parse_i64_token() {
                    if v >= 0 && v <= u32::MAX as i64 {
                        data.version = v as u32;
                    }
                } else {
                    parser.pos = saved;
                    parser.skip_value(1)?;
                }
            }
            "accounts" => {
                parser.skip_ws();
                if parser.peek() == Some(b'{') {
                    data.accounts = parser.parse_accounts()?;
                } else {
                    parser.skip_value(1)?;
                }
            }
            _ => {
                parser.skip_value(1)?;
            }
        }
        parser.skip_ws();
        match parser.peek()? {
            b',' => parser.pos += 1,
            b'}' => {
                parser.pos += 1;
                break;
            }
            _ => return None,
        }
    }
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return None;
    }
    Some(data)
}

fn write_atomic(path: &Path, content: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        "{}.tmp.{}.{}",
        STORE_FILE_NAME,
        std::process::id(),
        seq
    );
    let tmp_path = path.with_file_name(tmp_name);

    let write_res = (|| -> io::Result<()> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

pub fn init_store(dir: PathBuf) {
    let loaded = load_from_path(&store_path(&dir));
    let mut guard = STORE.lock().unwrap_or_else(|e| e.into_inner());
    guard.dir = Some(dir);
    guard.data = loaded;
}

pub fn get_order(user_id: u64) -> Option<Vec<i32>> {
    let guard = STORE.lock().unwrap_or_else(|e| e.into_inner());
    guard.data.accounts.get(&user_id).cloned()
}

pub fn set_order(user_id: u64, ids: &[i32]) -> Result<(), StoreError> {
    let mut guard = STORE.lock().unwrap_or_else(|e| e.into_inner());
    let dir = guard.dir.clone().ok_or(StoreError::NotInitialized)?;
    let dedup = dedup_preserve_order(ids);

    let mut next_data = guard.data.clone();
    next_data.version = SCHEMA_VERSION;
    if dedup.is_empty() {
        next_data.accounts.remove(&user_id);
    } else {
        next_data.accounts.insert(user_id, dedup);
    }

    let serialized = serialize_order_json(&next_data);
    write_atomic(&store_path(&dir), serialized.as_bytes()).map_err(StoreError::Io)?;
    guard.data = next_data;
    Ok(())
}

pub fn reset_order(user_id: u64) -> Result<(), StoreError> {
    set_order(user_id, &[])
}

#[derive(Debug)]
pub enum StoreError {
    NotInitialized,
    Io(io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "clover_filters_test_{}_{}_{}",
            label,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn json_roundtrip_and_dedup() {
        let mut data = OrderData {
            version: 1,
            accounts: BTreeMap::new(),
        };
        data.accounts.insert(101, vec![2, 0, 5, 3]);
        data.accounts.insert(202, vec![7, 8]);
        let s = serialize_order_json(&data);
        let parsed = parse_order_json(&s).unwrap();
        assert_eq!(parsed, data);
    }

    #[test]
    fn json_tolerates_unknown_keys_and_bad_items() {
        let raw = r#"{
            "version": 1,
            "extra": {"nested": [true, null, 1.5, "ok"]},
            "accounts": {
                "42": [2, "skip", 0, 2, 3.14, 9],
                "not_a_uid": [1, 2, 3],
                "99": "invalid"
            }
        }"#;
        let parsed = parse_order_json(raw).unwrap();
        assert_eq!(parsed.accounts.get(&42), Some(&vec![2, 0, 9]));
        assert_eq!(parsed.accounts.len(), 1);
    }

    #[test]
    fn atomic_persistence_survives_reload_and_corruption() {
        let dir = unique_temp_dir("persist");
        let path = store_path(&dir);

        let mut d1 = OrderData {
            version: 1,
            accounts: BTreeMap::new(),
        };
        d1.accounts.insert(1, vec![3, 0, 2]);
        write_atomic(&path, serialize_order_json(&d1).as_bytes()).unwrap();
        assert_eq!(load_from_path(&path).accounts.get(&1), Some(&vec![3, 0, 2]));

        // Overwrite with corrupt content: loader falls back gracefully.
        write_atomic(&path, b"{broken json").unwrap();
        assert!(load_from_path(&path).accounts.is_empty());

        // Overwrite cleanly again.
        d1.accounts.insert(2, vec![5, 4]);
        write_atomic(&path, serialize_order_json(&d1).as_bytes()).unwrap();
        let reloaded = load_from_path(&path);
        assert_eq!(reloaded.accounts.get(&1), Some(&vec![3, 0, 2]));
        assert_eq!(reloaded.accounts.get(&2), Some(&vec![5, 4]));

        let _ = fs::remove_dir_all(&dir);
    }
}
