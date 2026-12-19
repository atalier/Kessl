//! Typed control channel over a kyproto (Kyber) reliable data endpoint.

use anyhow::{Result, anyhow};
use kymux_types::{DataPacket, ProtocolRecv, ProtocolSend};
use serde::{Serialize, de::DeserializeOwned};
use std::marker::PhantomData;
use tokio::sync::mpsc;

/// Cloneable sender: messages are serialized and written by a dedicated task, so any task or
/// thread can send without awaiting the network.
pub struct ControlSender<T> {
    tx: mpsc::UnboundedSender<T>,
}

impl<T> Clone for ControlSender<T> {
    fn clone(&self) -> Self {
        Self { tx: self.tx.clone() }
    }
}

impl<T> ControlSender<T> {
    pub fn send(&self, msg: T) -> Result<()> {
        self.tx.send(msg).map_err(|_| anyhow!("control channel closed"))
    }
}

pub struct ControlReceiver<T> {
    recv: ProtocolRecv<DataPacket>,
    _marker: PhantomData<fn() -> T>,
}

impl<T: DeserializeOwned> ControlReceiver<T> {
    /// `Ok(None)` when the peer closed the channel.
    pub async fn recv(&mut self) -> Result<Option<T>> {
        match self.recv.recv().await? {
            Some(packet) => Ok(Some(kessl_proto::msg::decode(&packet.payload)?)),
            None => Ok(None),
        }
    }
}

pub fn channel<Tx, Rx>(
    mut send: ProtocolSend<DataPacket>,
    recv: ProtocolRecv<DataPacket>,
) -> (ControlSender<Tx>, ControlReceiver<Rx>)
where
    Tx: Serialize + Send + 'static,
{
    let (tx, mut rx) = mpsc::unbounded_channel::<Tx>();
    tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let payload = match kessl_proto::msg::encode(&msg) {
                Ok(p) => p,
                Err(e) => {
                    tracing::error!("cannot encode control message: {e}");
                    continue;
                }
            };
            if let Err(e) = send.send(DataPacket { payload: payload.into() }).await {
                tracing::debug!("control channel send ended: {e}");
                break;
            }
        }
    });
    (ControlSender { tx }, ControlReceiver { recv, _marker: PhantomData })
}
