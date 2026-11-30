//! Modbus TCP 协议核：MBAP 编解、FC1/2/3/4/5/6/15/16。
//! B1（fw-align/rev-t14）：补齐 Python handler.py 全 8 种功能码——FC1 读线圈、
//! FC2 读离散输入、FC4 读输入寄存器、FC5 写单线圈、FC15 写多线圈（FC3/6/16 原有不动）。
//!
//! R12（t21 归因同步）：**unit_id 无过滤，任意 unit 应答并回显**
//! （对齐 Python modbus_framing.py:136-159——解析后直接处理、unit 原样回显；
//!  v30 实网定责：网关对所有 DHCP 虚拟设备统一发 unit=0x01）；
//! **unit 0 广播语义保留**：读可答，写（FC5/6/15/16）执行不回包。
//! - 越界 = 显式错误（Modbus exception 02/03），绝不静默。
//! - 越界 = 显式错误（Modbus exception 02/03），绝不静默。
//! 纯逻辑无 I/O；I/O（TCP socket）在 devsim stack/ 侧。

pub const TCP_PORT: u16 = 502;
pub const MBAP_HEADER_LEN: usize = 7;

/// Modbus function codes used by the simulator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FunctionCode {
    ReadHoldingRegisters = 3,
    WriteSingleRegister = 6,
    WriteMultipleRegisters = 16,
}

/// Modbus exception codes (subset).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExceptionCode {
    IllegalFunction = 0x01,
    IllegalDataAddress = 0x02,
    IllegalDataValue = 0x03,
    ServerDeviceFailure = 0x04,
}

/// 解析出的 Modbus TCP 请求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub transaction_id: u16,
    pub protocol_id: u16,
    pub unit_id: u8,
    pub function: u8,
    /// PDU 中 function 之后的原始数据。
    pub data: Vec<u8>,
}

/// 请求非法类别。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// 帧长不足 / 长度字段与实际不符 —— 静默丢弃（线上的垃圾帧）
    Truncated,
    /// protocol id != 0 —— 静默丢弃
    BadProtocolId,
    /// 不支持的功能码 —— 回 IllegalFunction exception
    UnsupportedFunction(u8),
}

/// 按 MBAP 解析一帧。raw 必须恰好是这一帧（含 7B 头 + PDU）。
pub fn parse_request(raw: &[u8]) -> Result<Request, ParseError> {
    if raw.len() < MBAP_HEADER_LEN + 1 {
        return Err(ParseError::Truncated);
    }
    let tid = u16::from_be_bytes([raw[0], raw[1]]);
    let pid = u16::from_be_bytes([raw[2], raw[3]]);
    let length = u16::from_be_bytes([raw[4], raw[5]]) as usize;
    let unit = raw[6];
    let function = raw[7];
    if pid != 0 {
        return Err(ParseError::BadProtocolId);
    }
    // B3（fw-align）：length = unit(1)+PDU ≥ 2（至少含 function 字节）。
    // 此前 length 0/1 会传给调用方造成 pdu_len 下溢回绕（device_stack 里
    // `u16 - 1` 回绕成 65535）。<2 视为损坏帧 → 静默丢弃。
    if length < 2 {
        return Err(ParseError::Truncated);
    }
    // length = unit(1) + PDU；帧必须恰好这么多（多余 = 粘包/损坏 → 截断处理）
    let pdu_len = length.saturating_sub(1);
    if raw.len() < MBAP_HEADER_LEN + pdu_len {
        return Err(ParseError::Truncated);
    }
    match function {
        1 | 2 | 3 | 4 | 5 | 6 | 15 | 16 => {}
        _ => return Err(ParseError::UnsupportedFunction(function)),
    }
    Ok(Request {
        transaction_id: tid,
        protocol_id: pid,
        unit_id: unit,
        function,
        data: raw[MBAP_HEADER_LEN + 1..MBAP_HEADER_LEN + pdu_len].to_vec(),
    })
}

/// Unit ID 过滤决策。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitFilterDecision {
    /// 正常处理并应答
    Answer,
    /// 读类请求可答（unit 0 广播语义）
    AnswerBroadcastRead,
    /// 写类请求不回包（unit 0）
    ExecuteSilently,
    /// 静默丢弃（R12 后不再产生；保留枚举避免调用方破坏性变更）
    SilentDrop,
}

/// unit_id 决策（R12：无过滤——任意非 0 unit 都 Answer 并回显，对齐 Python；unit 0 广播语义：读答/写静默）。
pub fn unit_filter(unit_id: u8, device_unit_id: u8, function: u8) -> UnitFilterDecision {
    // t21 归因修复（v30 实网定责）：Python 版（modbus_framing.py:136-159）对 MBAP
    // **无 unit_id 过滤**——解析后直接按 fc 处理、unit 原样回显；网关对所有 DHCP
    // 虚拟设备统一发 unit=0x01，Rust 侧 per-device unit（1+i）过滤导致全部静默
    // 丢弃 → 网关超时 churn、建连列表头 50 台死循环（v30 抓包铁证：.51 收 338 请求
    // 0 应答）。对齐 Python：任意 unit 都 Answer（广播写语义保留）。
    let _ = device_unit_id;
    if unit_id == 0 {
        // B1：写类含 FC5/FC15（单/多线圈写）——广播语义写不回包
        let write = function == 5 || function == 6 || function == 15 || function == 16;
        if write { UnitFilterDecision::ExecuteSilently } else { UnitFilterDecision::AnswerBroadcastRead }
    } else {
        UnitFilterDecision::Answer
    }
}


/// 组 MBAP 应答帧。
pub fn build_response(tid: u16, unit_id: u8, function: u8, pdu_tail: &[u8]) -> Vec<u8> {
    let length = (1 + 1 + pdu_tail.len()) as u16; // unit + fc + tail
    let mut f = Vec::with_capacity(MBAP_HEADER_LEN + pdu_tail.len());
    f.extend_from_slice(&tid.to_be_bytes());
    f.extend_from_slice(&0u16.to_be_bytes()); // protocol id
    f.extend_from_slice(&length.to_be_bytes());
    f.push(unit_id);
    f.push(function);
    f.extend_from_slice(pdu_tail);
    f
}

/// 组 exception 应答（fc | 0x80, code）。
pub fn build_exception(tid: u16, unit_id: u8, function: u8, code: ExceptionCode) -> Vec<u8> {
    build_response(tid, unit_id, function | 0x80, &[code as u8])
}

/// 寄存器访问的最小内存接口（sim/memory.rs 实现它）。
pub trait RegisterBank {
    /// 读保持寄存器 [addr, addr+qty) —— 越界返回 None（调用方回 IllegalDataAddress）。
    fn read_range(&self, addr: u16, qty: u16) -> Option<Vec<u16>>;
    fn write_single(&mut self, addr: u16, value: u16) -> Result<(), ExceptionCode>;
    fn write_multi(&mut self, addr: u16, values: &[u16]) -> Result<(), ExceptionCode>;

    /// B1：读线圈/离散输入位域 [addr, addr+qty)。默认实现映射到 u16 字空间：
    /// 第 n 个位 = word(n/16) 的第 n%16 位（LSB first，与线序一致）。
    /// 已有实现无需改动（默认方法保证零回归）；需要独立线圈空间的实现可覆盖。
    fn read_bits(&self, addr: u16, qty: u16) -> Option<Vec<bool>> {
        let mut out = Vec::with_capacity(qty as usize);
        for i in 0..qty {
            let n = addr as u32 + i as u32;
            let word_addr = (n / 16) as u16;
            let bit = n % 16;
            let word = self.read_range(word_addr, 1)?.first().copied().unwrap_or(0);
            out.push((word >> bit) & 1 == 1);
        }
        Some(out)
    }

    /// B1：写单个线圈位。默认实现 = 读改写字空间对应 word。
    fn write_bit(&mut self, addr: u16, value: bool) -> Result<(), ExceptionCode> {
        let n = addr as u32;
        let word_addr = (n / 16) as u16;
        let bit = n % 16;
        let word = self
            .read_range(word_addr, 1)
            .ok_or(ExceptionCode::IllegalDataAddress)?
            .first()
            .copied()
            .unwrap_or(0);
        let new = if value { word | (1 << bit) } else { word & !(1 << bit) };
        self.write_single(word_addr, new)
    }

    /// B1：读输入寄存器 [addr, addr+qty)。默认与保持寄存器同空间（与 Python 版一致）；
    /// 需要独立输入空间的实现可覆盖。
    fn read_input_range(&self, addr: u16, qty: u16) -> Option<Vec<u16>> {
        self.read_range(addr, qty)
    }
}

/// 完整从站处理：MBAP 帧 →（过滤/解析/执行/组帧）→ Option<应答帧>。None = 静默。
pub fn handle_frame(
    raw: &[u8],
    device_unit_id: u8,
    bank: &mut dyn RegisterBank,
) -> Option<Vec<u8>> {
    let req = match parse_request(raw) {
        Ok(r) => r,
        Err(ParseError::UnsupportedFunction(f)) => {
            if raw.len() >= MBAP_HEADER_LEN {
                let tid = u16::from_be_bytes([raw[0], raw[1]]);
                let unit = raw[6];
                if unit == device_unit_id {
                    return Some(build_exception(tid, unit, f, ExceptionCode::IllegalFunction));
                }
            }
            return None;
        }
        Err(_) => return None,
    };
    match unit_filter(req.unit_id, device_unit_id, req.function) {
        UnitFilterDecision::SilentDrop => return None,
        UnitFilterDecision::ExecuteSilently => {
            execute(&req, bank).ok();
            return None;
        }
        UnitFilterDecision::Answer | UnitFilterDecision::AnswerBroadcastRead => {}
    }
    match execute(&req, bank) {
        Ok(tail) => Some(build_response(req.transaction_id, req.unit_id, req.function, &tail)),
        Err(code) => Some(build_exception(req.transaction_id, req.unit_id, req.function, code)),
    }
}

fn addr_qty(data: &[u8]) -> Result<(u16, u16), ExceptionCode> {
    if data.len() < 4 {
        return Err(ExceptionCode::IllegalDataValue);
    }
    Ok((
        u16::from_be_bytes([data[0], data[1]]),
        u16::from_be_bytes([data[2], data[3]]),
    ))
}

/// B1：位域读（FC1/FC2）公共同义：数量上限 2000（0x07D0）。
fn exec_read_bits(req: &Request, bank: &mut dyn RegisterBank) -> Result<Vec<u8>, ExceptionCode> {
    let (addr, qty) = addr_qty(&req.data)?;
    if qty == 0 || qty > 2000 {
        return Err(ExceptionCode::IllegalDataValue);
    }
    let bits = bank.read_bits(addr, qty).ok_or(ExceptionCode::IllegalDataAddress)?;
    let byte_count = (qty as usize + 7) / 8;
    let mut tail = Vec::with_capacity(1 + byte_count);
    tail.push(byte_count as u8);
    let mut cur = 0u8;
    let mut n = 0u8;
    for b in bits {
        if b {
            cur |= 1 << n;
        }
        n += 1;
        if n == 8 {
            tail.push(cur);
            cur = 0;
            n = 0;
        }
    }
    if n > 0 {
        tail.push(cur);
    }
    Ok(tail)
}

/// B1：FC5 写单线圈（on=0xFF00，off=0x0000；其余值 = IllegalDataValue）。
fn exec_write_single_coil(req: &Request, bank: &mut dyn RegisterBank) -> Result<Vec<u8>, ExceptionCode> {
    let (addr, value) = addr_qty(&req.data)?;
    match value {
        0x0000 | 0xFF00 => {}
        _ => return Err(ExceptionCode::IllegalDataValue),
    }
    bank.write_bit(addr, value == 0xFF00)?;
    Ok(req.data[..4].to_vec()) // echo request data（与 FC6 同）
}

/// B1：FC15 写多线圈（1..=1968 个；byte_count 必须与 (qty+7)/8 一致）。
fn exec_write_multi_coils(req: &Request, bank: &mut dyn RegisterBank) -> Result<Vec<u8>, ExceptionCode> {
    let (addr, qty) = addr_qty(&req.data)?;
    if qty == 0 || qty > 1968 {
        return Err(ExceptionCode::IllegalDataValue);
    }
    if req.data.len() < 5 {
        return Err(ExceptionCode::IllegalDataValue);
    }
    let byte_count = req.data[4] as usize;
    let expect = (qty as usize + 7) / 8;
    if byte_count != expect || req.data.len() < 5 + byte_count {
        return Err(ExceptionCode::IllegalDataValue);
    }
    for i in 0..qty {
        let bit = (req.data[5 + (i as usize) / 8] >> (i % 8)) & 1 == 1;
        bank.write_bit(addr + i, bit)?;
    }
    let mut tail = Vec::with_capacity(4);
    tail.extend_from_slice(&addr.to_be_bytes());
    tail.extend_from_slice(&qty.to_be_bytes());
    Ok(tail)
}

fn execute(req: &Request, bank: &mut dyn RegisterBank) -> Result<Vec<u8>, ExceptionCode> {
    match req.function {
        1 | 2 => exec_read_bits(req, bank),
        4 => {
            // B1：FC4 读输入寄存器（同 FC3 数量上限，走独立输入空间入口）
            let (addr, qty) = addr_qty(&req.data)?;
            if qty == 0 || qty > 125 {
                return Err(ExceptionCode::IllegalDataValue);
            }
            let regs = bank.read_input_range(addr, qty).ok_or(ExceptionCode::IllegalDataAddress)?;
            let mut tail = Vec::with_capacity(1 + regs.len() * 2);
            tail.push((regs.len() * 2) as u8);
            for r in regs {
                tail.extend_from_slice(&r.to_be_bytes());
            }
            Ok(tail)
        }
        5 => exec_write_single_coil(req, bank),
        15 => exec_write_multi_coils(req, bank),
        3 => {
            let (addr, qty) = addr_qty(&req.data)?;
            if qty == 0 || qty > 125 {
                return Err(ExceptionCode::IllegalDataValue);
            }
            let regs = bank.read_range(addr, qty).ok_or(ExceptionCode::IllegalDataAddress)?;
            let mut tail = Vec::with_capacity(1 + regs.len() * 2);
            tail.push((regs.len() * 2) as u8);
            for r in regs {
                tail.extend_from_slice(&r.to_be_bytes());
            }
            Ok(tail)
        }
        6 => {
            let (addr, value) = addr_qty(&req.data)?;
            bank.write_single(addr, value)?;
            Ok(req.data[..4].to_vec()) // echo request data
        }
        16 => {
            let (addr, qty) = addr_qty(&req.data)?;
            if req.data.len() < 5 {
                return Err(ExceptionCode::IllegalDataValue);
            }
            let byte_count = req.data[4] as usize;
            if byte_count != qty as usize * 2 || req.data.len() < 5 + byte_count {
                return Err(ExceptionCode::IllegalDataValue);
            }
            let values: Vec<u16> = req.data[5..5 + byte_count]
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            bank.write_multi(addr, &values)?;
            let mut tail = Vec::with_capacity(4);
            tail.extend_from_slice(&addr.to_be_bytes());
            tail.extend_from_slice(&qty.to_be_bytes());
            Ok(tail)
        }
        _ => Err(ExceptionCode::IllegalFunction), // parse 已挡，防御分支
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct MapBank(HashMap<u16, u16>);

    impl RegisterBank for MapBank {
        fn read_range(&self, addr: u16, qty: u16) -> Option<Vec<u16>> {
            (addr..addr.saturating_add(qty)).map(|a| self.0.get(&a).copied()).collect()
        }
        fn write_single(&mut self, addr: u16, value: u16) -> Result<(), ExceptionCode> {
            if addr >= 100 { return Err(ExceptionCode::IllegalDataAddress); }
            self.0.insert(addr, value);
            Ok(())
        }
        fn write_multi(&mut self, addr: u16, values: &[u16]) -> Result<(), ExceptionCode> {
            let end = addr as u32 + values.len() as u32;
            if end > 100 { return Err(ExceptionCode::IllegalDataAddress); }
            for (i, v) in values.iter().enumerate() {
                self.0.insert(addr + i as u16, *v);
            }
            Ok(())
        }
    }

    fn bank() -> MapBank {
        let mut m = HashMap::new();
        m.insert(0, 0x1234);
        m.insert(1, 0x5678);
        MapBank(m)
    }

    fn fc3(tid: u16, unit: u8, addr: u16, qty: u16) -> Vec<u8> {
        let mut f = vec![0, 0, 0, 0, 0, 6, unit, 3];
        f[0..2].copy_from_slice(&tid.to_be_bytes());
        f.extend_from_slice(&addr.to_be_bytes());
        f.extend_from_slice(&qty.to_be_bytes());
        f
    }

    #[test]
    fn fc3_reads_registers_with_tid_echo() {
        let resp = handle_frame(&fc3(0xBEEF, 1, 0, 2), 1, &mut bank()).unwrap();
        assert_eq!(&resp[0..2], &0xBEEFu16.to_be_bytes());
        assert_eq!(resp[7], 3);
        assert_eq!(resp[8], 4);
        assert_eq!(&resp[9..11], &0x1234u16.to_be_bytes());
        assert_eq!(&resp[11..13], &0x5678u16.to_be_bytes());
    }

    #[test]
    fn fc3_out_of_range_is_explicit_exception() {
        let resp = handle_frame(&fc3(1, 1, 90, 20), 1, &mut bank()).unwrap();
        assert_eq!(resp[7], 0x83);
        assert_eq!(resp[8], 0x02);
    }

    #[test]
    fn fc6_writes_and_echoes() {
        let mut b = bank();
        let mut f = vec![0, 1, 0, 0, 0, 6, 1, 6];
        f.extend_from_slice(&10u16.to_be_bytes());
        f.extend_from_slice(&0xABCDu16.to_be_bytes());
        let resp = handle_frame(&f, 1, &mut b).unwrap();
        assert_eq!(resp[7], 6);
        assert_eq!(b.0[&10], 0xABCD);
    }

    #[test]
    fn fc16_writes_multiple_and_echoes_addr_qty() {
        let mut b = bank();
        let mut f = vec![0, 2, 0, 0, 0, 6, 1, 16];
        f.extend_from_slice(&20u16.to_be_bytes());
        f.extend_from_slice(&2u16.to_be_bytes());
        f.push(4);
        f.extend_from_slice(&0x0001u16.to_be_bytes());
        f.extend_from_slice(&0x0002u16.to_be_bytes());
        f[4..6].copy_from_slice(&((6 + 5) as u16).to_be_bytes());
        let resp = handle_frame(&f, 1, &mut b).unwrap();
        assert_eq!(resp[7], 16);
        assert_eq!(&resp[8..10], &20u16.to_be_bytes());
        assert_eq!(&resp[10..12], &2u16.to_be_bytes());
        assert_eq!(b.0[&21], 2);
    }

    #[test]
    fn unit_mismatch_now_answered_per_python_semantics() {
        // t21：Python 无 unit 过滤——任意 unit 应答且回显请求 unit（v30 实网定责修复）
        let resp = handle_frame(&fc3(1, 7, 0, 1), 1, &mut bank()).expect("unit 7 must answer");
        assert_eq!(resp[6], 7, "unit echoed");
        assert_eq!(resp[7], 3);
    }

    #[test]
    fn unit_zero_read_answers_write_stays_silent() {
        let r = handle_frame(&fc3(1, 0, 0, 1), 1, &mut bank()).unwrap();
        assert_eq!(r[7], 3);
        let mut f = vec![0, 1, 0, 0, 0, 6, 0, 6];
        f.extend_from_slice(&5u16.to_be_bytes());
        f.extend_from_slice(&42u16.to_be_bytes());
        assert_eq!(handle_frame(&f, 1, &mut bank()), None);
    }

    #[test]
    fn unsupported_function_gets_illegal_function_exception_when_unit_matches() {
        let mut f = vec![0, 9, 0, 0, 0, 2, 1, 8];
        let resp = handle_frame(&f, 1, &mut bank()).unwrap();
        assert_eq!(resp[7], 0x88);
        assert_eq!(resp[8], 0x01);
    }

    #[test]
    fn truncated_frames_are_silently_dropped() {
        assert_eq!(handle_frame(&[0, 0, 0, 0], 1, &mut bank()), None);
        assert_eq!(handle_frame(&fc3(1, 1, 0, 1)[..6], 1, &mut bank()), None);
    }

    // ---- B1：FC1/2/4/5/15 ----
    fn fcb_read(tid: u16, unit: u8, fc: u8, addr: u16, qty: u16) -> Vec<u8> {
        let mut f = vec![0, 0, 0, 0, 0, 6, unit, fc];
        f[0..2].copy_from_slice(&tid.to_be_bytes());
        f.extend_from_slice(&addr.to_be_bytes());
        f.extend_from_slice(&qty.to_be_bytes());
        f
    }

    #[test]
    fn fc5_then_fc1_reads_coil_bits_packed_lsb_first() {
        let mut b = bank();
        // FC5 on coil addr 3
        let mut on = vec![0, 1, 0, 0, 0, 6, 1, 5];
        on.extend_from_slice(&3u16.to_be_bytes());
        on.extend_from_slice(&0xFF00u16.to_be_bytes());
        let resp = handle_frame(&on, 1, &mut b).unwrap();
        assert_eq!(resp[7], 5);
        assert_eq!(&resp[8..10], &3u16.to_be_bytes());
        assert_eq!(&resp[10..12], &0xFF00u16.to_be_bytes());
        // FC1 read bits 0..16 → word0 = 0x1234|0x8 = 0x123C（bank() 预置 0x1234）
        let resp = handle_frame(&fcb_read(7, 1, 1, 0, 16), 1, &mut b).unwrap();
        assert_eq!(resp[7], 1);
        assert_eq!(resp[8], 2); // byte count
        assert_eq!(resp[9], 0x3C); // 0x123C 低 8 位 = 0b0011_1100
        assert_eq!(resp[10], 0x12); // 高 8 位
    }

    #[test]
    fn fc5_off_clears_and_bad_value_is_illegal_data_value() {
        let mut b = bank();
        b.write_bit(2, true).unwrap();
        let mut off = vec![0, 1, 0, 0, 0, 6, 1, 5];
        off.extend_from_slice(&2u16.to_be_bytes());
        off.extend_from_slice(&0x0000u16.to_be_bytes());
        handle_frame(&off, 1, &mut b).unwrap();
        assert!(!b.read_bits(0, 16).unwrap()[2]);
        // 非法开关值 → exception 03
        let mut bad = vec![0, 1, 0, 0, 0, 6, 1, 5];
        bad.extend_from_slice(&2u16.to_be_bytes());
        bad.extend_from_slice(&0x1234u16.to_be_bytes());
        let resp = handle_frame(&bad, 1, &mut b).unwrap();
        assert_eq!(resp[7], 0x85);
        assert_eq!(resp[8], 0x03);
    }

    #[test]
    fn fc1_out_of_range_is_illegal_address_exception() {
        // bank() 只有 addr 0/1 两个字（word 0），读 bit 40+ → 越界
        let resp = handle_frame(&fcb_read(1, 1, 1, 40, 4), 1, &mut bank()).unwrap();
        assert_eq!(resp[7], 0x81);
        assert_eq!(resp[8], 0x02);
    }

    #[test]
    fn fc2_reads_discrete_inputs_default_same_space() {
        let mut b = bank();
        b.write_bit(1, true).unwrap();
        // bank() 预置 0x1234 → 写 bit1 后 word0 = 0x1236，低 3 位 = 0b110
        let resp = handle_frame(&fcb_read(2, 1, 2, 0, 3), 1, &mut b).unwrap();
        assert_eq!(resp[7], 2);
        assert_eq!(resp[8], 1);
        assert_eq!(resp[9], 0b0000_0110);
    }

    #[test]
    fn fc4_reads_input_registers_with_default_space() {
        let resp = handle_frame(&fcb_read(3, 1, 4, 0, 2), 1, &mut bank()).unwrap();
        assert_eq!(resp[7], 4);
        assert_eq!(resp[8], 4);
        assert_eq!(&resp[9..11], &0x1234u16.to_be_bytes());
        // 越界 → 02
        let resp = handle_frame(&fcb_read(3, 1, 4, 90, 40), 1, &mut bank()).unwrap();
        assert_eq!(resp[7], 0x84);
        assert_eq!(resp[8], 0x02);
    }

    #[test]
    fn fc15_writes_coil_run_and_echoes_addr_qty() {
        let mut b = bank();
        // FC15 写 addr 9 起 10 个线圈：10101010101010101010 → bytes 0xAA 0xAA 后半 0b10101010=0xAA
        let mut f = vec![0, 4, 0, 0, 0, 9, 1, 15]; // length = unit1+fc1+addr2+qty2+bc1+data2 = 9
        f.extend_from_slice(&9u16.to_be_bytes());
        f.extend_from_slice(&10u16.to_be_bytes());
        f.push(2);
        f.push(0xAA);
        f.push(0xAA);
        let resp = handle_frame(&f, 1, &mut b).unwrap();
        assert_eq!(resp[7], 15);
        assert_eq!(&resp[8..10], &9u16.to_be_bytes());
        assert_eq!(&resp[10..12], &10u16.to_be_bytes());
        let bits = b.read_bits(9, 10).unwrap();
        // 0xAA LSB-first：首线圈 = bit0 = false
        assert_eq!(bits, vec![false, true, false, true, false, true, false, true, false, true]);
    }

    #[test]
    fn fc15_byte_count_mismatch_is_illegal_data_value() {
        let mut f = vec![0, 4, 0, 0, 0, 8, 1, 15]; // length 与 bc=1 一致：1+1+2+2+1+1=8
        f.extend_from_slice(&9u16.to_be_bytes());
        f.extend_from_slice(&10u16.to_be_bytes());
        f.push(1); // 应为 2
        f.push(0xAA);
        let resp = handle_frame(&f, 1, &mut bank()).unwrap();
        assert_eq!(resp[7], 0x8F);
        assert_eq!(resp[8], 0x03);
    }

    #[test]
    fn nonzero_protocol_id_is_silently_dropped() {
        let mut f = fc3(1, 1, 0, 1);
        f[2..4].copy_from_slice(&5u16.to_be_bytes()); // proto id != 0
        assert_eq!(handle_frame(&f, 1, &mut bank()), None);
    }

    #[test]
    fn mbap_length_zero_or_one_is_silently_dropped() {
        // length=0：pdu_len 下溢防护（不得 panic/巨型读取）
        let f = [0u8, 0, 0, 0, 0, 0, 1, 3];
        assert_eq!(handle_frame(&f, 1, &mut bank()), None);
        // length=1：无 PDU
        let f = [0u8, 0, 0, 0, 0, 1, 1, 3];
        assert_eq!(handle_frame(&f, 1, &mut bank()), None);
    }

    #[test]
    fn function_code_wire_values() {
        assert_eq!(FunctionCode::ReadHoldingRegisters as u8, 3);
        assert_eq!(FunctionCode::WriteSingleRegister as u8, 6);
        assert_eq!(FunctionCode::WriteMultipleRegisters as u8, 16);
        assert_eq!(MBAP_HEADER_LEN, 7);
    }
}