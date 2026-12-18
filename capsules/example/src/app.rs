//! The capsule's behavior: this is the file to edit.
//!
//! The example makes the devices of a challenge greet each other: every [`PING_INTERVAL`] ticks,
//! each device POSTs "ping <n> from <its address>" to `/inbox` on every other device and keeps the
//! replies. Its resources:
//!
//! * `/hello`: GET a greeting ([`SimpleRendered`], the simplest kind of resource).
//! * `/inbox`: POST a text message (other devices do, but players can too); GET the last one
//!   received. A hand-written [`Handler`], for resources that read the request payload.
//! * `/status`: GET how many pings were sent and the replies of the other devices.
//!
//! Resources are served to anyone in the tunnel: the other devices, the challenge container and
//! the players.
//!
//! The device has little memory for the capsule's program, so this avoids what makes programs
//! large: `format!`/`write!` with arguments, `{:?}` (`Debug`) and collections like `BTreeMap`.
//! Text is put together with [`Text`] instead.

use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::fmt::Write;

use coap_handler::{Handler, Reporting};
use coap_handler_implementations::{
    Error, HandlerBuilder, SimpleRenderable, SimpleRendered, new_dispatcher,
};
use coap_message::{Code as _, MinimalWritableMessage, MutableWritableMessage, ReadableMessage};
use coap_message_utils::OptionsExt as _;
use coap_numbers::code;

use crate::host::{self, RequestError};
use crate::{ResponseError, SendCell};

/// Ticks (seconds) between two rounds of pings.
const PING_INTERVAL: u32 = 10;
/// Longest message `/inbox` accepts, and longest reply kept.
const MAX_MESSAGE_LEN: usize = 128;

/// What a device answered to the last ping.
enum Reply {
    Response { code: u8, payload: Vec<u8> },
    Error(ResponseError),
}

/// State shared by the resources, [`tick`] and [`on_response`].
#[derive(Default)]
struct State {
    ticks: u32,
    pings_sent: u32,
    /// Requests in flight: their id and the device they went to.
    pending: Vec<(u32, String)>,
    /// The last reply of each device that answered.
    replies: Vec<(String, Reply)>,
    /// The last message POSTed to `/inbox`.
    inbox: String,
}

static STATE: SendCell<Option<State>> = SendCell(RefCell::new(None));

/// Runs `f` on the state, creating it on first use.
fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    f(STATE.0.borrow_mut().get_or_insert_with(State::default))
}

/// Builds the request router; called once when the device starts the capsule.
pub fn build_handler() -> impl Handler + Reporting {
    new_dispatcher()
        .at(&["hello"], SimpleRendered(Hello))
        .at(&["status"], SimpleRendered(Status))
        .at_with_attributes(&["inbox"], &[], Inbox)
}

/// Called every second.
pub fn tick() {
    let round = with_state(|state| {
        state.ticks += 1;
        state.ticks % PING_INTERVAL == 0
    });
    if !round {
        return;
    }

    let own = host::own_address();
    for peer in host::devices().into_iter().filter(|peer| *peer != own) {
        let number = with_state(|state| {
            state.pings_sent += 1;
            state.pings_sent
        });
        let message = Text::new().str("ping ").u32(number).str(" from ").str(&own).0;
        match host::send_request(&peer, code::POST, "inbox", message.as_bytes()) {
            Ok(id) => with_state(|state| state.pending.push((id, peer))),
            Err(err) => host::log(
                &Text::new()
                    .str("Can't send to ")
                    .str(&peer)
                    .str(": ")
                    .str(request_error(err))
                    .0,
            ),
        }
    }
}

/// Called with the response to the request `host::send_request` returned `id` for.
pub fn on_response(id: u32, response: Result<(u8, Vec<u8>), ResponseError>) {
    with_state(|state| {
        let Some(index) = state.pending.iter().position(|(pending, _)| *pending == id) else {
            return;
        };
        let (_, peer) = state.pending.swap_remove(index);
        let reply = match response {
            Ok((code, mut payload)) => {
                payload.truncate(MAX_MESSAGE_LEN);
                Reply::Response { code, payload }
            }
            Err(err) => Reply::Error(err),
        };
        host::log(&reply.describe(Text::new().str(&peer).str(" replied ")).0);
        match state.replies.iter_mut().find(|(known, _)| *known == peer) {
            Some((_, known)) => *known = reply,
            None => state.replies.push((peer, reply)),
        }
    });
}

/// `/hello`
struct Hello;

impl SimpleRenderable for Hello {
    fn render<W: Write>(&mut self, writer: &mut W) {
        writer.write_str("Hello from ").unwrap();
        writer.write_str(&host::own_address()).unwrap();
    }
}

/// `/status`
struct Status;

impl SimpleRenderable for Status {
    fn render<W: Write>(&mut self, writer: &mut W) {
        with_state(|state| {
            let mut text = Text::new().u32(state.pings_sent).str(" pings sent\n");
            for (peer, reply) in &state.replies {
                text = reply.describe(text.str(peer).str(": ")).str("\n");
            }
            writer.write_str(&text.0).unwrap();
        });
    }
}

/// `/inbox`
struct Inbox;

impl Handler for Inbox {
    /// Response code to send.
    type RequestData = u8;
    type ExtractRequestError = Error;
    type BuildResponseError<M: MinimalWritableMessage> = Error;

    // Runs when the request arrives: validate it and apply changes here.
    fn extract_request_data<M: ReadableMessage>(&mut self, request: &M) -> Result<u8, Error> {
        request.options().ignore_elective_others()?;
        match request.code().into() {
            code::GET => Ok(code::CONTENT),
            code::POST => {
                let text =
                    core::str::from_utf8(request.payload()).map_err(|_| Error::bad_request())?;
                if text.len() > MAX_MESSAGE_LEN {
                    return Err(Error::bad_request());
                }
                host::log(&Text::new().str("Inbox: ").str(text).0);
                with_state(|state| {
                    state.inbox.clear();
                    state.inbox.push_str(text);
                });
                Ok(code::CHANGED)
            }
            _ => Err(Error::method_not_allowed()),
        }
    }

    fn estimate_length(&mut self, _code: &u8) -> usize {
        MAX_MESSAGE_LEN + 8
    }

    // Runs when the response is sent: write the payload here.
    fn build_response<M: MutableWritableMessage>(
        &mut self,
        response: &mut M,
        code: u8,
    ) -> Result<(), Error> {
        response.set_code(M::Code::new(code).map_err(Error::from_unionerror)?);
        let payload = match code {
            code::CONTENT => with_state(|state| state.inbox.clone()),
            _ => Text::new().str("pong from ").str(&host::own_address()).0,
        };
        response
            .set_payload(payload.as_bytes())
            .map_err(Error::from_unionerror)?;
        Ok(())
    }
}

impl Reply {
    /// Appends a description like "2.04 pong from 10.42.0.3" to `text`.
    fn describe(&self, text: Text) -> Text {
        match self {
            Reply::Response { code, payload } => text
                .u32(u32::from(code >> 5))
                .str(".")
                .str(if code & 0x1f < 10 { "0" } else { "" })
                .u32(u32::from(code & 0x1f))
                .str(" ")
                .str(core::str::from_utf8(payload).unwrap_or("(binary)")),
            Reply::Error(ResponseError::Timeout) => text.str("no response (timeout)"),
            Reply::Error(ResponseError::Transport) => text.str("request failed"),
        }
    }
}

fn request_error(err: RequestError) -> &'static str {
    match err {
        RequestError::UnknownPeer => "unknown peer",
        RequestError::QueueFull => "too many requests waiting",
        RequestError::TooLarge => "request too large",
        RequestError::InvalidCode => "invalid request code",
    }
}

/// Builds text without `format!`, which takes a lot of program space.
struct Text(String);

impl Text {
    fn new() -> Self {
        Text(String::new())
    }

    fn str(mut self, s: &str) -> Self {
        self.0.push_str(s);
        self
    }

    fn u32(mut self, mut n: u32) -> Self {
        let mut digits = [0u8; 10];
        let mut start = digits.len();
        loop {
            start -= 1;
            digits[start] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        // Only ASCII digits were written.
        self.0
            .push_str(core::str::from_utf8(&digits[start..]).unwrap_or_default());
        self
    }
}
