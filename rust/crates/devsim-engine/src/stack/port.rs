//! 底层收发口抽象：生产 = pcap（同线程，硬约束 C1），测试 = 内存管道。
//!
//! t5 spike 定案：pcap rx（nonblock）与 tx（sendpacket）必须与 smoltcp poll
//! 同线程 —— 辅助线程阻塞读 pcap 会稳定 Access Violation（本机 Npcap 1.88）。
//! 因此 Port 实现不做任何内部线程；线程模型由上层 loop 统一保证。

// t10: pcap 实现按 feature 门控（wpcap.dll × 多线程 runtime 本机 100% AV，见
// rust/SPIKE_t10_av_rootcause.md）；lib 测试不加载 wpcap.dll 即可全绿。
#[cfg(feature = "native")]
#[cfg(feature = "native")]
use pcap::{Active, Capture};

pub trait Port {
    /// 取一帧（无帧返回 None；实现必须非阻塞或快速返回）。
    fn receive(&mut self) -> Option<Vec<u8>>;
    /// 发一帧。
    fn transmit(&mut self, frame: &[u8]);
}

/// 生产口：pcap。rx nonblock + 过滤，tx 独立句柄。**只能在拥有它的线程上使用**。
#[cfg(feature = "native")]
pub struct PcapPort {
    rx: Capture<Active>,
    tx: Capture<Active>,
}

#[cfg(feature = "native")]
impl PcapPort {
    pub fn open(nic_name: &str, self_mac: [u8; 6]) -> Result<Self, String> {
        let all = pcap::Device::list().map_err(|e| e.to_string())?;
        let dev = all
            .into_iter()
            .find(|d| d.name == nic_name || d.name.contains(nic_name))
            .ok_or_else(|| format!("nic not found: {nic_name}"))?;
        let mut rx = dev.clone().open().map_err(|e| e.to_string())?;
        let mut rx = rx.setnonblock().map_err(|e| e.to_string())?;
        rx.filter(
            &format!("not ether src {}", smoltcp::wire::EthernetAddress(self_mac)),
            false,
        )
        .map_err(|e| e.to_string())?;
        let tx = dev.open().map_err(|e| e.to_string())?;
        Ok(Self { rx, tx })
    }
}

#[cfg(feature = "native")]
#[cfg(feature = "native")]
impl Port for PcapPort {
    fn receive(&mut self) -> Option<Vec<u8>> {
        match self.rx.next_packet() {
            Ok(p) => Some(p.data.to_vec()),
            Err(pcap::Error::NoMorePackets) | Err(pcap::Error::TimeoutExpired) => None,
            Err(_) => None,
        }
    }
    fn transmit(&mut self, frame: &[u8]) {
        let _ = self.tx.sendpacket(frame);
    }
}

/// 测试口：两条 mpsc 交叉互连（A 的 tx 进 B 的 rx，反之亦然）。
pub struct PipePort {
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
    tx: std::sync::mpsc::Sender<Vec<u8>>,
}

impl PipePort {
    /// 交叉成一对（A↔B）。
    pub fn pair() -> (Self, Self) {
        let (a_tx, b_rx) = std::sync::mpsc::channel();
        let (b_tx, a_rx) = std::sync::mpsc::channel();
        (
            Self { rx: a_rx, tx: a_tx },
            Self { rx: b_rx, tx: b_tx },
        )
    }
}

impl Port for PipePort {
    fn receive(&mut self) -> Option<Vec<u8>> {
        self.rx.try_recv().ok()
    }
    fn transmit(&mut self, frame: &[u8]) {
        let _ = self.tx.send(frame.to_vec());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_pair_roundtrip() {
        let (mut a, mut b) = PipePort::pair();
        a.transmit(b"hello");
        assert_eq!(b.receive().as_deref(), Some(&b"hello"[..]));
        assert_eq!(a.receive(), None); // nonblocking: empty is None
    }
}