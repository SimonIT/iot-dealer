#![no_main]
#![no_std]

use ariel_os::cell::StaticCell;
use ariel_os::log::{error, info};
use ariel_os::reexports::embassy_net::{
    self, ConfigV4, ConfigV6, Ipv4Cidr, Ipv6Cidr, Stack, StackResources, StaticConfigV4,
    StaticConfigV6,
};
use ariel_os::{asynch, config, net};
use coap_handler_implementations::{DeleteRenderable, PostRenderable, with_delete, with_post};
use coap_message_utils::Error;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use embassy_futures::select::{Either, select};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embassy_wireguard::config::{PublicKey, StaticSecret};
use embassy_wireguard::{ClockDuration, WallClock, set_wall_clock};
use types::IoTDeviceConnection;

/// The private key of this device. Its public key is logged on boot and has to be registered in
/// the dealer.
const WG_PRIVATE_KEY: [u8; 32] = *const_base::decode!(
    config::str_from_env!(
        "CONFIG_WG_PRIVATE_KEY",
        "base64-encoded WireGuard private key of this device",
    ),
    const_base::Config::B64,
);

/// Persistent keep-alive, so the tunnel is established right away and stays up behind NATs.
const WG_KEEPALIVE_SECONDS: u16 = 25;

enum Command {
    Connect(embassy_wireguard::Config),
    Disconnect,
}

/// Commands from the CoAP handlers to [`wireguard_task`]. A newer command replaces a pending one.
static WG_COMMAND: Signal<CriticalSectionRawMutex, Command> = Signal::new();

/// Time source for boringtun, which panics on its first `Instant::now()` without one.
struct ArielClock;

impl WallClock for ArielClock {
    fn now(&mut self) -> ClockDuration {
        ClockDuration::from_micros(ariel_os::time::Instant::now().as_micros())
    }
}

fn private_key() -> StaticSecret {
    StaticSecret::from(WG_PRIVATE_KEY)
}

/// Handles the CBOR-encoded [`IoTDeviceConnection`] payload sent by the dealer to `/connect`
/// and (re-)establishes the WireGuard tunnel to the given endpoint.
struct Connect {
    private_key: StaticSecret,
}

impl PostRenderable for Connect {
    type PostIn = IoTDeviceConnection;
    type PostOut = u8;

    fn post(&mut self, representation: &Self::PostIn) -> Result<Self::PostOut, Error> {
        info!(
            "Connect to {} as {}",
            representation.endpoint, representation.wg_ip
        );
        WG_COMMAND.signal(Command::Connect(embassy_wireguard::Config {
            private_key: self.private_key.clone(),
            endpoint_public_key: PublicKey::from(representation.wg_public_key),
            preshared_key: None,
            endpoint_addr: representation.endpoint,
            source_peer_ip: representation.wg_ip,
            keepalive_seconds: Some(WG_KEEPALIVE_SECONDS),
            port: representation.wg_port,
        }));
        Ok(coap_numbers::code::CHANGED)
    }
}

/// Tears down the WireGuard tunnel on `DELETE /disconnect`.
struct Disconnect;

impl DeleteRenderable for Disconnect {
    fn delete(&mut self) -> Result<(), Error> {
        info!("Disconnect");
        WG_COMMAND.signal(Command::Disconnect);
        Ok(())
    }
}

#[ariel_os::task(autostart)]
async fn coap_run() {
    use coap_handler_implementations::{HandlerBuilder, TypeHandler, new_dispatcher};

    let handler = new_dispatcher()
        .at_with_attributes(
            &["connect"],
            &[coap_handler::Attribute::ResourceType(
                "tag:example.com,2026,connect",
            )],
            TypeHandler::new_minicbor_2(with_post(Connect {
                private_key: private_key(),
            })),
        )
        .at_with_attributes(
            &["disconnect"],
            &[coap_handler::Attribute::ResourceType(
                "tag:example.com,2026,disconnect",
            )],
            TypeHandler::new_minicbor_2(with_delete(Disconnect)),
        );

    ariel_os::coap::coap_run(handler).await;
}

#[ariel_os::task]
async fn wireguard_net_task(
    mut runner: embassy_net::Runner<'static, embassy_wireguard::Device<'static>>,
) -> ! {
    runner.run().await
}

/// Sets (or with `None` removes) the address of this device inside the tunnel.
fn set_tunnel_address(wg_stack: Stack<'static>, address: Option<IpAddr>) {
    wg_stack.set_config_v4(ConfigV4::None);
    wg_stack.set_config_v6(ConfigV6::None);
    match address {
        Some(IpAddr::V4(address)) => wg_stack.set_config_v4(ConfigV4::Static(StaticConfigV4 {
            address: Ipv4Cidr::new(address, 32),
            gateway: Some(Ipv4Addr::UNSPECIFIED),
            dns_servers: Default::default(),
        })),
        Some(IpAddr::V6(address)) => wg_stack.set_config_v6(ConfigV6::Static(StaticConfigV6 {
            address: Ipv6Cidr::new(address, 128),
            gateway: Some(Ipv6Addr::UNSPECIFIED),
            dns_servers: Default::default(),
        })),
        None => {}
    }
}

/// Sets up the network stack inside the tunnel and runs the WireGuard connection as commanded by
/// the CoAP handlers.
#[ariel_os::task(autostart)]
async fn wireguard_task() {
    let mut public_key = [0u8; 44];
    data_encoding::BASE64.encode_mut(PublicKey::from(&private_key()).as_bytes(), &mut public_key);
    info!(
        "WireGuard public key: {}",
        core::str::from_utf8(&public_key).unwrap()
    );

    static CLOCK: StaticCell<ArielClock> = StaticCell::new();
    set_wall_clock(CLOCK.init(ArielClock));

    let spawner = unsafe { asynch::Spawner::for_current_executor().await };
    let stack = net::network_stack().await.unwrap();

    static STATE: StaticCell<embassy_wireguard::State<4, 4>> = StaticCell::new();
    let (device, mut runner) = embassy_wireguard::new(STATE.init(embassy_wireguard::State::new()));

    let seed = rand_core::RngCore::next_u64(&mut ariel_os::random::crypto_rng());
    static RESOURCES: StaticCell<StackResources<3>> = StaticCell::new();
    let (wg_stack, net_runner) = embassy_net::new(
        device,
        embassy_net::Config::default(), // configured on connect
        RESOURCES.init(StackResources::new()),
        seed,
    );
    spawner.spawn(wireguard_net_task(net_runner)).unwrap();

    let mut command = WG_COMMAND.wait().await;
    loop {
        command = match command {
            Command::Disconnect => {
                info!("WireGuard tunnel is down");
                WG_COMMAND.wait().await
            }
            Command::Connect(config) => {
                set_tunnel_address(wg_stack, Some(config.source_peer_ip));
                // Dropping the runner's future terminates the connection.
                let result = select(runner.run(stack, &config), WG_COMMAND.wait()).await;
                set_tunnel_address(wg_stack, None);
                match result {
                    Either::First(Ok(never)) => match never {},
                    Either::First(Err(err)) => {
                        error!("WireGuard tunnel failed: {:?}", err);
                        WG_COMMAND.wait().await
                    }
                    Either::Second(next) => next,
                }
            }
        };
    }
}
