//! Each VM owns a bounded command queue. A slow monitor never blocks egui.
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::PathBuf,
    sync::{
        mpsc::{self, Receiver, SyncSender},
        Mutex,
    },
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    Link(usize, bool),
    PowerDown,
    Reset,
    Pause,
    Resume,
    Status,
}
impl Action {
    fn request(self) -> Value {
        match self {
            Self::Link(i, up) => {
                json!({"execute":"set_link","arguments":{"name":format!("nic_p{i}"),"up":up}})
            }
            Self::PowerDown => json!({"execute":"system_powerdown"}),
            Self::Reset => json!({"execute":"system_reset"}),
            Self::Pause => json!({"execute":"stop"}),
            Self::Resume => json!({"execute":"cont"}),
            Self::Status => json!({"execute":"query-status"}),
        }
    }
}
fn message(reader: &mut BufReader<UnixStream>, end: Instant) -> Result<Value, String> {
    let remaining = end
        .checked_duration_since(Instant::now())
        .ok_or("QMP timeout")?;
    reader
        .get_ref()
        .set_read_timeout(Some(remaining))
        .map_err(|e| e.to_string())?;
    let mut line = String::new();
    if reader
        .read_line(&mut line)
        .map_err(|e| format!("QMP read: {e}"))?
        == 0
    {
        return Err("QMP disconnected".into());
    }
    serde_json::from_str(&line).map_err(|e| format!("Invalid QMP reply: {e}"))
}
fn exchange(stream: UnixStream, action: Action) -> Result<Value, String> {
    let end = Instant::now() + Duration::from_secs(2);
    stream
        .set_write_timeout(Some(Duration::from_secs(1)))
        .map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    if !message(&mut reader, end)?["QMP"].is_object() {
        return Err("Missing QMP greeting".into());
    }
    let mut result = Value::Null;
    for (id, mut cmd) in [json!({"execute":"qmp_capabilities"}), action.request()]
        .into_iter()
        .enumerate()
    {
        cmd["id"] = json!(id);
        writeln!(reader.get_mut(), "{cmd}").map_err(|e| e.to_string())?;
        loop {
            let reply = message(&mut reader, end)?;
            if reply.get("event").is_some() {
                continue;
            }
            if reply["id"] != json!(id) {
                return Err("Unexpected QMP response ID".into());
            }
            if let Some(error) = reply.get("error") {
                return Err(format!("QMP: {error}"));
            }
            result = reply
                .get("return")
                .filter(|v| v.is_object())
                .cloned()
                .ok_or("Missing QMP result")?;
            break;
        }
    }
    Ok(result)
}

type Reply = (Action, Result<Value, String>);
#[derive(Default)]
struct Links {
    confirmed: HashMap<usize, bool>,
    pending: HashMap<usize, bool>,
}
pub(super) struct Monitor {
    tx: SyncSender<Action>,
    rx: Receiver<Reply>,
    links: Mutex<Links>,
}
impl Monitor {
    pub fn new(path: PathBuf) -> Self {
        let (tx, jobs) = mpsc::sync_channel(24);
        let (results, rx) = mpsc::channel();
        std::thread::spawn(move || {
            while let Ok(action) = jobs.recv() {
                let reply = UnixStream::connect(&path)
                    .map_err(|e| e.to_string())
                    .and_then(|s| exchange(s, action));
                if results.send((action, reply)).is_err() {
                    break;
                }
            }
        });
        Self {
            tx,
            rx,
            links: Mutex::default(),
        }
    }
    pub fn send(&self, a: Action) -> Result<(), String> {
        self.tx.try_send(a).map_err(|e| format!("QMP queue: {e}"))
    }
    pub fn link(&self, i: usize, up: bool) {
        let mut l = self.links.lock().unwrap_or_else(|e| e.into_inner());
        if !l.pending.contains_key(&i)
            && l.confirmed.get(&i) != Some(&up)
            && self.send(Action::Link(i, up)).is_ok()
        {
            l.pending.insert(i, up);
        }
    }
    pub fn poll(&self) -> Option<Reply> {
        let (a, res) = self.rx.try_recv().ok()?;
        let mut l = self.links.lock().unwrap_or_else(|e| e.into_inner());
        if let Action::Link(i, up) = a {
            l.pending.remove(&i);
            if res.is_ok() {
                l.confirmed.insert(i, up);
            } else {
                l.confirmed.remove(&i);
            }
        } else if a == Action::Reset {
            l.confirmed.clear();
        }
        Some((a, res))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn run(reply: &'static str) -> Result<Value, String> {
        let (a, b) = UnixStream::pair().unwrap();
        std::thread::spawn(move || {
            let mut b = BufReader::new(b);
            writeln!(b.get_mut(), "{}", json!({"QMP":{}})).unwrap();
            for id in 0..2 {
                let mut line = String::new();
                b.read_line(&mut line).unwrap();
                assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["id"], id);
                if id == 0 {
                    writeln!(b.get_mut(), "{}", json!({"id":0,"return":{}})).unwrap();
                } else {
                    b.get_mut().write_all(reply.as_bytes()).unwrap();
                }
            }
        });
        exchange(a, Action::Reset)
    }
    #[test]
    fn event_before_ack() {
        assert!(run("{\"event\":\"RESET\"}\n{\"return\":{},\"id\":1}\n").is_ok())
    }
    #[test]
    fn reject_unconfirmed() {
        for r in [
            "",
            "not json\n",
            "{\"id\":1}\n",
            "{\"id\":0,\"return\":{}}\n",
            "{\"id\":1,\"error\":{}}\n",
        ] {
            assert!(run(r).is_err())
        }
    }
}
