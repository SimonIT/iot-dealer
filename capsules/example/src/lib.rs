//! Glue between the device's VM (`iot-device/src/vm.rs`) and the code in [`app`].
//!
//! The device runs this capsule with the `capsule` world of `iot-device/wit/capsule.wit`: every
//! CoAP request arriving through the WireGuard tunnel is handed to the handler built by
//! [`app::build_handler`], [`app::tick`] is called every second, and responses to the requests
//! sent with [`host::send_request`] arrive in [`app::on_response`]. The capsule stays loaded
//! between those calls, so state persists until the device disconnects. Nothing in here should
//! need changing; edit `app.rs` instead.
//!
//! Adapted from trevm's `persistent-no-bindings` payload (MIT OR Apache-2.0).

#![no_std]
#![feature(type_alias_impl_trait)]

extern crate alloc;

mod app;

use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use coap_handler::Record as _;
use coap_handler::{Handler, Reporting};
use coap_message_implementations::inmemory::Message;
use coap_message_implementations::inmemory_write::GenericMessage;

/// Heap of the capsule. The device gives it little memory, so keep state small.
const HEAP_SIZE: usize = 0x4000;

#[global_allocator]
static ALLOCATOR: talc::Talck<talc::locking::AssumeUnlockable, talc::ClaimOnOom> = {
    static mut MEMORY: [u8; HEAP_SIZE] = [0; HEAP_SIZE];
    let span = talc::Span::from_array((&raw const MEMORY).cast_mut());
    talc::Talc::new(unsafe { talc::ClaimOnOom::new(span) }).lock()
};

wit_bindgen::generate!({
    world: "capsule",
    path: "../../iot-device/wit",
    generate_all,
});

/// What the device offers: `log`, `own_address`, `devices` and `send_request`.
pub use iot_dealer::capsule::host;
pub use exports::iot_dealer::capsule::events::ResponseError;

use exports::iot_dealer::capsule::coap_server::{self, CoapErr};
use exports::iot_dealer::capsule::events;

/// A `RefCell` usable in statics.
pub struct SendCell<T>(pub RefCell<T>);

// SAFETY: Wasm is single threaded.
unsafe impl<T> Send for SendCell<T> {}
unsafe impl<T> Sync for SendCell<T> {}

type HandlerType = impl Handler + Reporting;
static HANDLER: SendCell<Option<HandlerType>> = SendCell(RefCell::new(None));

struct Capsule;

impl coap_server::Guest for Capsule {
    fn coap_run(
        mut code: u8,
        observed_len: u32,
        mut message: Vec<u8>,
    ) -> Result<(u8, Vec<u8>), CoapErr> {
        let mut handler = HANDLER.0.borrow_mut();
        let handler = handler.as_mut().ok_or(CoapErr::HandlerNotBuilt)?;

        let request = Message::new(code, &message[..observed_len as usize]);
        // The VM maps this to 4.04, so the device answers unknown paths properly.
        let extracted = handler
            .extract_request_data(&request)
            .map_err(|_| CoapErr::NotFound)?;
        drop(request);

        // The response is written into the request's buffer, which holds the maximum size.
        message.fill(0);
        let mut response = GenericMessage::new(&mut code, message.as_mut_slice());
        handler
            .build_response(&mut response, extracted)
            .map_err(|_| CoapErr::InternalServerError)?;
        let len = response.finish();
        message.truncate(len);
        Ok((code, message))
    }

    fn initialize_handler() -> Result<(), ()> {
        init();
        Ok(())
    }

    fn report() -> Result<Vec<String>, CoapErr> {
        let mut handler = HANDLER.0.borrow_mut();
        let handler = handler.as_mut().ok_or(CoapErr::HandlerNotBuilt)?;
        Ok(handler
            .report()
            .map(|record| {
                let segments: Vec<String> =
                    record.path().map(|s| String::from(s.as_ref())).collect();
                segments.join("/")
            })
            .collect())
    }
}

impl events::Guest for Capsule {
    fn on_response(id: u32, response: Result<(u8, Vec<u8>), ResponseError>) {
        app::on_response(id, response);
    }

    fn tick() {
        app::tick();
    }
}

#[define_opaque(HandlerType)]
fn init() {
    let mut handler = HANDLER.0.borrow_mut();
    if handler.is_none() {
        *handler = Some(app::build_handler());
    }
}

export!(Capsule);

#[panic_handler]
fn panic_handler(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable();
}
