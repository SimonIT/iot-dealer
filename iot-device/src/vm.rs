//! The WebAssembly capsule: its bindings, its lifecycle, the requests it sends to the other
//! devices and the `/vm` resource through which the dealer uploads it.
//!
//! The capsule implements the `capsule` world of `wit/capsule.wit`: it serves CoAP inside the
//! tunnel through trevm's [`WasmHandler`], and can also send CoAP requests to the capsules of the
//! other devices of its challenge. Those requests are only queued by the capsule;
//! [`run_client`] sends them and hands the responses back.

use alloc::collections::VecDeque;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use core::sync::atomic::{AtomicPtr, Ordering};

use ariel_os::log::{Debug2Format, Display2Format, error, info, warn};
use ariel_os::time::{Duration, Timer, with_timeout};
use coap_message::{MinimalWritableMessage, ReadableMessage};
use coap_message_utils::Error;
use embassy_futures::join::join;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embedded_nal_coap::CoAPRuntimeClient;
use trevm::{CanInstantiate, PersistentCapsule, WasmHandler, WasmHandlerWrapped};
use types::{COAP_PORT, VmStatus};
use wasmtime::component::{Component, HasSelf, Linker, bindgen};
use wasmtime::{Config, Engine, Store};

bindgen!({
    world: "capsule",
    path: "wit/",
});

use exports::iot_dealer::capsule::coap_server::CoapErr;
use exports::iot_dealer::capsule::events::ResponseError;
use iot_dealer::capsule::host::RequestError;

/// How often the capsule's `tick` is called.
const TICK_INTERVAL: Duration = Duration::from_secs(1);
/// How long to wait for the response to a capsule's request. embedded-nal-coap doesn't
/// retransmit, so a lost datagram means a timeout.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Requests a capsule may have waiting to be sent.
const MAX_QUEUED_REQUESTS: usize = 4;
/// Upper bound of path and payload of a capsule's request, below embedded-nal-coap's 1152 byte
/// message buffer.
const MAX_REQUEST_LEN: usize = 1024;

/// Wakes [`run_client`] when the capsule queues a request.
static REQUEST_QUEUED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// A request queued by the capsule.
struct OutgoingRequest {
    /// The capsule run the request belongs to, see [`HostState::generation`].
    generation: u32,
    id: u32,
    peer: IpAddr,
    code: u8,
    path: String,
    payload: Vec<u8>,
}

/// Data of the capsule's store, used by the functions it imports and kept while it's stopped.
#[derive(Default)]
pub struct HostState {
    /// This device's tunnel address.
    address: Option<IpAddr>,
    /// The tunnel addresses of all devices of the challenge, this one included.
    devices: Vec<IpAddr>,
    outgoing: VecDeque<OutgoingRequest>,
    /// Counts the capsule's runs, so responses aren't delivered to a later run.
    generation: u32,
    next_id: u32,
    /// Set when the capsule trapped while serving CoAP, where it can't be stopped right away.
    trapped: bool,
    /// Whether the last block of the program was received, so a partial upload isn't started.
    program_complete: bool,
    /// Why the program last stopped, [`VmStatus::StartFailed`] or [`VmStatus::Crashed`], until
    /// it's started again or replaced.
    failure: Option<VmStatus>,
}

impl iot_dealer::capsule::host::Host for HostState {
    fn log(&mut self, message: String) {
        info!("Capsule: {}", message.as_str());
    }

    fn own_address(&mut self) -> String {
        self.address.map(|a| a.to_string()).unwrap_or_default()
    }

    fn devices(&mut self) -> Vec<String> {
        self.devices.iter().map(ToString::to_string).collect()
    }

    fn send_request(
        &mut self,
        peer: String,
        code: u8,
        path: String,
        payload: Vec<u8>,
    ) -> Result<u32, RequestError> {
        // Request codes are class 0, except 0.00, which marks an empty message.
        if code == 0 || code >> 5 != 0 {
            return Err(RequestError::InvalidCode);
        }
        let peer: IpAddr = peer.parse().map_err(|_| RequestError::UnknownPeer)?;
        if Some(peer) == self.address || !self.devices.contains(&peer) {
            return Err(RequestError::UnknownPeer);
        }
        if path.len() + payload.len() > MAX_REQUEST_LEN {
            return Err(RequestError::TooLarge);
        }
        if self.outgoing.len() >= MAX_QUEUED_REQUESTS {
            return Err(RequestError::QueueFull);
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.outgoing.push_back(OutgoingRequest {
            generation: self.generation,
            id,
            peer,
            code,
            path,
            payload,
        });
        REQUEST_QUEUED.signal(());
        Ok(id)
    }
}

impl From<CoapErr> for Error {
    fn from(err: CoapErr) -> Self {
        match err {
            CoapErr::NotFound => Error::not_found(),
            CoapErr::InternalServerError | CoapErr::HandlerNotBuilt => {
                Error::internal_server_error()
            }
        }
    }
}

impl CanInstantiate<HostState> for Capsule {
    fn instantiate(
        linker: &mut Linker<HostState>,
        store: &mut Store<HostState>,
        component: Component,
    ) -> wasmtime::Result<Self> {
        Capsule::add_to_linker::<_, HasSelf<_>>(linker, |state| state)?;
        Capsule::instantiate(store, &component, linker)
    }
}

impl PersistentCapsule<HostState> for Capsule {
    type E = CoapErr;

    fn coap_run(
        &mut self,
        store: &mut Store<HostState>,
        code: u8,
        observed_len: u32,
        message: Vec<u8>,
    ) -> Result<(u8, Vec<u8>), Self::E> {
        self.iot_dealer_capsule_coap_server()
            .call_coap_run(&mut *store, code, observed_len, &message)
            .unwrap_or_else(|err| {
                error!("The capsule crashed serving CoAP: {}", Display2Format(&err));
                // The handler is borrowed by trevm here; `tick` stops the capsule.
                store.data_mut().trapped = true;
                Err(CoapErr::InternalServerError)
            })
    }

    fn initialize_handler(&mut self, store: &mut Store<HostState>) -> wasmtime::Result<()> {
        self.iot_dealer_capsule_coap_server()
            .call_initialize_handler(store)?
            .map_err(|()| wasmtime::Error::msg("Handler initialization failed in the capsule"))
    }

    fn report_resources(&mut self, store: &mut Store<HostState>) -> Result<Vec<String>, Self::E> {
        self.iot_dealer_capsule_coap_server()
            .call_report(store)
            .unwrap_or_else(|err| {
                error!(
                    "The capsule crashed reporting its resources: {}",
                    Display2Format(&err)
                );
                Err(CoapErr::HandlerNotBuilt)
            })
    }
}

/// trevm's handler running the capsule.
pub type VmHandler = WasmHandler<HostState, Capsule>;

/// Shared handle to the VM, used by the dealer's handlers, the CoAP server inside the tunnel and
/// [`run_client`]. They all run in one task and borrow it only synchronously.
pub type Vm<'a> = WasmHandlerWrapped<'a, HostState, Capsule>;

/// Creates the VM's handler, without a program.
pub fn new_handler() -> VmHandler {
    WasmHandler::new(HostState::default())
}

/// Sets this device's tunnel address and those of all devices of the challenge.
pub fn set_addresses(vm: &Vm<'_>, address: IpAddr, devices: Vec<IpAddr>) {
    let mut handler = vm.0.borrow_mut();
    let host = handler.data_mut();
    host.address = Some(address);
    host.devices = devices;
}

/// What the VM is doing, for the dealer.
pub fn status(vm: &Vm<'_>) -> VmStatus {
    let mut handler = vm.0.borrow_mut();
    if handler.is_running() {
        // Until the next tick stops it.
        return if handler.data().trapped {
            VmStatus::Crashed
        } else {
            VmStatus::Running
        };
    }
    if let Some(failure) = handler.data().failure {
        return failure;
    }
    let complete = handler.data().program_complete;
    match handler.mutate_program().map_or(0, |program| program.len()) {
        0 => VmStatus::NoProgram,
        len if !complete => VmStatus::Incomplete(len as u32),
        _ => VmStatus::Stopped,
    }
}

/// Starts the uploaded program, unless it is running already or there is none.
pub fn start(vm: &Vm<'_>, engine: &Engine) {
    let mut handler = vm.0.borrow_mut();
    if handler.is_running() {
        info!("VM is already running");
        return;
    }
    let len = handler.mutate_program().map_or(0, |program| program.len());
    if len == 0 {
        warn!("No VM program uploaded, only the tunnel is established");
        return;
    }
    if !handler.data().program_complete {
        error!(
            "The upload of the VM program stopped after {} bytes, not starting it",
            len
        );
        return;
    }
    info!("Starting VM with a program of {} bytes", len);
    // SAFETY: The program is uploaded by the dealer, which is trusted to send `.cwasm` files
    // produced by `precompile_wasm.rs` for this engine configuration.
    match unsafe { handler.start_from_dynamic(engine) } {
        Ok(()) => {
            info!("VM started successfully");
            handler.data_mut().failure = None;
        }
        Err(err) => {
            error!("Starting the VM failed: {}", Display2Format(&err));
            // Drops requests the capsule queued while it was being started.
            stop(&mut handler);
            handler.data_mut().failure = Some(VmStatus::StartFailed);
        }
    }
}

/// Stops the capsule, if it runs. Requests it queued are dropped, and responses to requests in
/// flight are not delivered to a later run.
///
/// Also cleans up after a capsule that trevm stopped because it trapped.
fn stop(handler: &mut VmHandler) {
    handler.stop();
    let host = handler.data_mut();
    host.outgoing.clear();
    host.generation = host.generation.wrapping_add(1);
    host.trapped = false;
}

/// Stops the VM and frees its program.
pub fn stop_and_free(vm: &Vm<'_>) {
    let mut handler = vm.0.borrow_mut();
    stop(&mut handler);
    let host = handler.data_mut();
    host.program_complete = false;
    host.failure = None;
    *handler.mutate_program().unwrap() = Vec::new();
}

/// Cleans up after the capsule trapped in `what`; trevm has stopped it already.
fn crashed(handler: &mut VmHandler, what: &str, err: wasmtime::Error) {
    error!(
        "The capsule crashed in {}, stopped it: {}",
        what,
        Display2Format(&err)
    );
    stop(handler);
    handler.data_mut().failure = Some(VmStatus::Crashed);
}

/// Calls the capsule's `tick`, or stops it if it trapped while serving CoAP.
fn tick(handler: &mut VmHandler) {
    if handler.data().trapped {
        warn!("Stopping the capsule, which crashed serving CoAP");
        stop(handler);
        handler.data_mut().failure = Some(VmStatus::Crashed);
        return;
    }
    let result =
        handler.with_running(|capsule, store| capsule.iot_dealer_capsule_events().call_tick(store));
    if let Some(Err(err)) = result {
        crashed(handler, "tick", err);
    }
}

/// Takes the next request the capsule queued.
fn next_request(handler: &mut VmHandler) -> Option<OutgoingRequest> {
    handler.data_mut().outgoing.pop_front()
}

/// Hands the response to a request to the capsule that sent it.
fn deliver(
    handler: &mut VmHandler,
    request: &OutgoingRequest,
    response: Result<(u8, Vec<u8>), ResponseError>,
) {
    if handler.data().generation != request.generation {
        return;
    }
    let response = match &response {
        Ok((code, payload)) => Ok((*code, payload.as_slice())),
        Err(err) => Err(*err),
    };
    let result = handler.with_running(|capsule, store| {
        capsule
            .iot_dealer_capsule_events()
            .call_on_response(store, request.id, response)
    });
    if let Some(Err(err)) = result {
        crashed(handler, "on-response", err);
    }
}

// Thread-local storage required by wasmtime on `no_std`; with a single executor, statics do.
// Wasmtime 48 uses two slots.
static WASMTIME_TLS: [AtomicPtr<u8>; 2] = [const { AtomicPtr::new(core::ptr::null_mut()) }; 2];

#[unsafe(no_mangle)]
extern "C" fn wasmtime_tls_get(slot: usize) -> *mut u8 {
    WASMTIME_TLS[slot].load(Ordering::Relaxed)
}

#[unsafe(no_mangle)]
extern "C" fn wasmtime_tls_set(slot: usize, ptr: *mut u8) {
    WASMTIME_TLS[slot].store(ptr, Ordering::Relaxed);
}

/// Creates the engine running the capsules.
///
/// The first group of options has to match the ones used by trevm's `precompile_wasm.rs`, otherwise
/// uploaded `.cwasm` files can't be loaded.
pub fn engine() -> Engine {
    let mut config = Config::default();

    config.wasm_custom_page_sizes(true);
    config.target("pulley32").unwrap();
    config.table_lazy_init(false);
    config.memory_reservation(0);
    config.memory_init_cow(false);
    config.memory_may_move(false);

    // Options that can be changed without changing the payload
    config.max_wasm_stack(2048);
    config.memory_reservation_for_growth(0);

    Engine::new(&config).unwrap()
}

/// Sends the requests the capsule queues and calls its `tick` every [`TICK_INTERVAL`], forever.
///
/// Requests are sent one after the other through `client`, whose CoAP runner has to run
/// alongside. Ticks continue while a request waits for its response.
pub async fn run_client<const N: usize>(vm: Vm<'_>, client: CoAPRuntimeClient<'_, N>) -> ! {
    let ticks = async {
        loop {
            Timer::after(TICK_INTERVAL).await;
            tick(&mut vm.0.borrow_mut());
        }
    };
    let requests = async {
        loop {
            // Bind first: the `RefCell` borrow must end before the request is awaited.
            let request = next_request(&mut vm.0.borrow_mut());
            match request {
                Some(request) => {
                    let response = send(&client, &request).await;
                    deliver(&mut vm.0.borrow_mut(), &request, response);
                }
                None => REQUEST_QUEUED.wait().await,
            }
        }
    };
    join(ticks, requests).await.0
}

async fn send<const N: usize>(
    client: &CoAPRuntimeClient<'_, N>,
    request: &OutgoingRequest,
) -> Result<(u8, Vec<u8>), ResponseError> {
    use coap_request::Stack as _;

    let mut stack = client.to(SocketAddr::new(request.peer, COAP_PORT));
    match with_timeout(REQUEST_TIMEOUT, stack.request(CapsuleRequest(request))).await {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(err)) => {
            warn!(
                "Capsule request to {} failed: {:?}",
                Display2Format(&request.peer),
                Debug2Format(&err)
            );
            Err(ResponseError::Transport)
        }
        Err(_) => Err(ResponseError::Timeout),
    }
}

/// A capsule's request as a [`coap_request::Request`].
struct CapsuleRequest<'a>(&'a OutgoingRequest);

impl<S: coap_request::Stack> coap_request::Request<S> for CapsuleRequest<'_> {
    /// Code and payload of the response.
    type Output = (u8, Vec<u8>);
    type Carry = ();

    async fn build_request(
        &mut self,
        message: &mut S::RequestMessage<'_>,
    ) -> Result<(), S::RequestUnionError> {
        write_request(message, self.0)
    }

    async fn process_response(
        &mut self,
        response: &S::ResponseMessage<'_>,
        _carry: (),
    ) -> Self::Output {
        (response.code().into(), response.payload().to_vec())
    }
}

/// Writes code, path and payload of `request` into `message`.
fn write_request<M: MinimalWritableMessage>(
    message: &mut M,
    request: &OutgoingRequest,
) -> Result<(), M::UnionError> {
    use coap_message::{Code as _, OptionNumber as _};

    message.set_code(M::Code::new(request.code)?);
    for segment in request.path.split('/').filter(|s| !s.is_empty()) {
        message.add_option(
            M::OptionNumber::new(coap_numbers::option::URI_PATH)?,
            segment.as_bytes(),
        )?;
    }
    message.set_payload(&request.payload)?;
    Ok(())
}

/// Handles `PUT /vm` (block-wise upload of the program, without starting it) and `DELETE /vm`.
///
/// Adapted from the `Control` handler of trevm's `persistent-no-bindings` example (MIT OR
/// Apache-2.0).
pub struct Control<'a> {
    pub vm: Vm<'a>,
}

impl coap_handler::Handler for Control<'_> {
    /// Block1 option to respond with, and the response code
    type RequestData = (Option<u32>, u8);

    type ExtractRequestError = Error;

    type BuildResponseError<M: coap_message::MinimalWritableMessage> = Error;

    fn extract_request_data<M: coap_message::ReadableMessage>(
        &mut self,
        request: &M,
    ) -> Result<Self::RequestData, Self::ExtractRequestError> {
        use coap_message::MessageOption;
        use coap_message_utils::OptionsExt;

        match request.code().into() {
            coap_numbers::code::DELETE => {
                request.options().ignore_elective_others()?;
                info!("Deleting VM program");
                stop_and_free(&self.vm);
                Ok((None, coap_numbers::code::DELETED))
            }
            coap_numbers::code::PUT => {
                let mut block1: Option<u32> = None;
                let mut size1: Option<u32> = None;
                request
                    .options()
                    .filter(|o| {
                        let option = match o.number() {
                            coap_numbers::option::BLOCK1 => &mut block1,
                            coap_numbers::option::SIZE1 => &mut size1,
                            _ => return true,
                        };
                        if option.is_none()
                            && let Some(n) = o.value_uint()
                        {
                            *option = Some(n);
                            false
                        } else {
                            true
                        }
                    })
                    .ignore_elective_others()?;

                // Without a Block1 option, the payload is the whole program.
                let respond_block1 = block1;
                let block1 = block1.unwrap_or(0);
                let szx = block1 & 0x7;
                let blocksize = 1 << (4 + szx);
                let offset = ((block1 >> 4) * blocksize) as usize;
                let more = block1 & 0x8 == 0x8;

                let mut handler = self.vm.0.borrow_mut();
                if offset == 0 {
                    stop(&mut handler);
                    let host = handler.data_mut();
                    host.program_complete = false;
                    host.failure = None;
                    let program = handler.mutate_program().unwrap();
                    // Freed first, so the old and the new program never take memory together.
                    *program = Vec::new();
                    // With the total size in Size1, the program is allocated once, without
                    // growing (and for a moment taking twice the memory) block by block.
                    if let Some(size) = size1
                        && program.try_reserve_exact(size as usize).is_err()
                    {
                        error!("Out of memory for a VM program of {} bytes", size);
                        return Ok((respond_block1, coap_numbers::code::REQUEST_ENTITY_TOO_LARGE));
                    }
                }
                // Started in between blocks, by a `/connect`.
                let Ok(program) = handler.mutate_program() else {
                    return Ok((
                        respond_block1,
                        coap_numbers::code::REQUEST_ENTITY_INCOMPLETE,
                    ));
                };

                let payload = request.payload();
                // The server doesn't deduplicate, so a block the dealer sent again (e.g. as its
                // acknowledgement got lost) arrives again; it's acknowledged without appending.
                let received = offset + payload.len() <= program.len();
                if !received {
                    // Blocks have to arrive in order; the dealer is trusted, so there's no need
                    // to guard against overflowing offsets.
                    if program.len() != offset {
                        warn!(
                            "VM program block at {} doesn't follow the {} bytes received",
                            offset,
                            program.len()
                        );
                        return Ok((
                            respond_block1,
                            coap_numbers::code::REQUEST_ENTITY_INCOMPLETE,
                        ));
                    }
                    if program.try_reserve_exact(payload.len()).is_err() {
                        error!(
                            "Out of memory for a VM program of {} bytes",
                            offset + payload.len()
                        );
                        return Ok((respond_block1, coap_numbers::code::REQUEST_ENTITY_TOO_LARGE));
                    }
                    program.extend_from_slice(payload);
                }

                if more {
                    Ok((respond_block1, coap_numbers::code::CONTINUE))
                } else {
                    let len = program.len();
                    handler.data_mut().program_complete = true;
                    info!("Received VM program of {} bytes", len);
                    Ok((respond_block1, coap_numbers::code::CHANGED))
                }
            }
            _ => Err(Error::method_not_allowed()),
        }
    }

    fn estimate_length(&mut self, _request: &Self::RequestData) -> usize {
        1
    }

    fn build_response<M: coap_message::MutableWritableMessage>(
        &mut self,
        response: &mut M,
        request: Self::RequestData,
    ) -> Result<(), Self::BuildResponseError<M>> {
        use coap_message::{Code, OptionNumber};

        let (block1, code) = request;
        response.set_code(M::Code::new(code).map_err(Error::from_unionerror)?);
        if let Some(block1) = block1 {
            response
                .add_option_uint(
                    M::OptionNumber::new(coap_numbers::option::BLOCK1)
                        .map_err(Error::from_unionerror)?,
                    block1,
                )
                .map_err(Error::from_unionerror)?;
        }
        Ok(())
    }
}
