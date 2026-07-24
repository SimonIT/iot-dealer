#![no_main]
#![no_std]

use ariel_os::log::info;
use coap_handler_implementations::{DeleteRenderable, PostRenderable, with_delete, with_post};
use coap_message_utils::Error;
use types::IoTDeviceConnection;
use core::cell::Cell;
use coap_handler_implementations::{TypeHandler, TypeRenderable};

/// Handles the CBOR-encoded [`IoTDeviceConnection`] payload sent by the dealer to `/connect`
/// and reacts to its contents (WireGuard key, tunnel/endpoint addresses and port).
struct Connect;

impl PostRenderable for Connect {
    type PostIn = IoTDeviceConnection;
    type PostOut = u8;

    fn post(&mut self, representation: &Self::PostIn) -> Result<Self::PostOut, Error> {
        // TODO
        info!("Connect to {}:{}", representation.endpoint_ip, representation.endpoint_port);
        Ok(coap_numbers::code::CHANGED)
    }
}

struct Disconnect;

impl DeleteRenderable for Disconnect {
    fn delete(&mut self) -> Result<(), Error> {
        info!("Disconnect");
        Ok(())
    }
}

#[ariel_os::task(autostart)]
async fn coap_run() {
    use coap_handler_implementations::{HandlerBuilder, TypeHandler, new_dispatcher};

    let handler = new_dispatcher().at_with_attributes(
        &["connect"],
               &[coap_handler::Attribute::ResourceType("tag:example.com,2026,connect")],
        TypeHandler::new_minicbor_2(with_post(Connect)),
    ).at_with_attributes(
        &["disconnect"],
               &[coap_handler::Attribute::ResourceType("tag:example.com,2026,disconnect")],
        TypeHandler::new_minicbor_2(with_delete(Disconnect)),
    );

    ariel_os::coap::coap_run(handler).await;
}
