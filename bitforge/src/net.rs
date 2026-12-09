use crate::{
    ledger::{Block, Chain, Cost, Stats},
    protocol::*,
};
use bincode::Options;
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

#[derive(Serialize, Deserialize)]
pub enum Request {
    Stats,
    Submit(Arc<Tx>),
    Mine,
    Block(Arc<Block>),
    Stop,
}

#[derive(Serialize, Deserialize, Debug)]
pub enum Response {
    Stats(Stats),
    Cost(Cost),
    Block(Arc<Block>),
    Ok,
    Error(String),
}

fn codec() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(32_000_000)
        .reject_trailing_bytes()
}

fn read<T: serde::de::DeserializeOwned>(s: &mut TcpStream) -> Result<T> {
    let mut size = [0; 4];
    s.read_exact(&mut size).map_err(|e| e.to_string())?;
    let n = u32::from_le_bytes(size) as usize;
    if n > 32_000_000 {
        return Err("frame size".into());
    }
    let mut buf = vec![0; n];
    s.read_exact(&mut buf).map_err(|e| e.to_string())?;
    codec().deserialize(&buf).map_err(|e| e.to_string())
}

fn write<T: Serialize>(s: &mut TcpStream, value: &T) -> Result<()> {
    let buf = codec().serialize(value).map_err(|e| e.to_string())?;
    s.write_all(&(buf.len() as u32).to_le_bytes())
        .and_then(|_| s.write_all(&buf))
        .map_err(|e| e.to_string())
}

pub fn call(addr: SocketAddr, request: Request) -> Result<Response> {
    let mut s =
        TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|e| e.to_string())?;
    s.set_nodelay(true).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(60)))
        .map_err(|e| e.to_string())?;
    write(&mut s, &request)?;
    read(&mut s)
}

pub fn start(chain: Chain) -> Result<(SocketAddr, thread::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let chain = Arc::new(Mutex::new(chain));
    let handle = thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { break };
            let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
            let request = match read(&mut s) {
                Ok(r) => r,
                Err(e) => {
                    let _ = write(&mut s, &Response::Error(e));
                    continue;
                }
            };
            let mut chain = chain.lock().unwrap();
            let response = match request {
                Request::Stop => {
                    let _ = write(&mut s, &Response::Ok);
                    break;
                }
                Request::Stats => Response::Stats(chain.stats()),
                Request::Submit(tx) => match chain.submit(tx) {
                    Ok(c) => Response::Cost(c),
                    Err(e) => Response::Error(e),
                },
                Request::Mine => match chain.mine() {
                    Ok(b) => Response::Block(b),
                    Err(e) => Response::Error(e),
                },
                Request::Block(b) => match chain.accept(b) {
                    Ok(c) => Response::Cost(c),
                    Err(e) => Response::Error(e),
                },
            };
            let _ = write(&mut s, &response);
        }
    });
    Ok((addr, handle))
}
