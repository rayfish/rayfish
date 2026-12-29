//! A control message has its own stream, so a slow reader never holds up
//! another message.

use super::*;

/// Open a fresh bi stream and send one control message on it. Every
/// daemon-initiated control message rides its own `open_bi` (the control readers
/// drop the request stream's send half, so a reply can't ride it back). Returns
/// the result so callers can log per-peer failures.
pub(super) async fn open_and_send(
    conn: &Connection,
    net: Option<EndpointId>,
    msg: &ControlMsg,
) -> Result<()> {
    let (mut send, _recv) = conn.open_bi().await.context("open control stream")?;
    control::send_msg(&mut send, net, msg).await
}

/// Send one control message on a fresh stream and wait until the peer has
/// acknowledged all of it. For a sender about to close the link: `ray leave`
/// tears the network down right after, which closes every link sharing no other
/// network, and a close discards whatever is still unsent (the same wait as
/// `send_welcome`).
pub(super) async fn send_confirmed(
    conn: &Connection,
    net: Option<EndpointId>,
    msg: &ControlMsg,
) -> Result<()> {
    let (mut send, _recv) = conn.open_bi().await.context("open control stream")?;
    control::send_msg(&mut send, net, msg).await?;
    // A reader that took the frame but not the FIN stops the stream with code 0.
    if let Some(code) = send.stopped().await.context("await delivery")?
        && code != VarInt::from_u32(0)
    {
        anyhow::bail!("peer stopped the stream: {code}");
    }
    Ok(())
}

/// Reply to a `ray ping` probe by echoing `Pong{nonce}` over a fresh stream
/// (see [`open_and_send`] for why the reply can't ride the request stream back).
/// Connection-level (`net = None`): the ping/pong path isn't tied to a network.
pub(super) async fn respond_pong(conn: &Connection, nonce: u64) {
    let _ = open_and_send(conn, None, &ControlMsg::Pong { nonce }).await;
}
