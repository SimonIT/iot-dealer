#![no_main]
#![no_std]

extern crate alloc;

mod tunnel_coap;
mod vm;

use core::cell::RefCell;

use ariel_os::cell::StaticCell;
use ariel_os::log::{error, info};
use ariel_os::reexports::embassy_net::{
    self, ConfigV4, ConfigV6, Ipv4Cidr, Ipv6Cidr, Stack, StackResources, StaticConfigV4,
    StaticConfigV6,
};
use ariel_os::{config, net};
use coap_handler_implementations::{
    DeleteRenderable, GetRenderable, PostRenderable, with_delete, with_get, with_post,
};
use coap_message_utils::Error;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use embassy_futures::join::{join, join5};
use embassy_futures::select::{Either, select};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embassy_wireguard::config::{PublicKey, StaticSecret};
use embassy_wireguard::{ClockDuration, WallClock, set_wall_clock};
use trevm::WasmHandlerWrapped;
use types::{IoTDeviceConnection, VmStatus};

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

/// Signals that a VM program should be started. The start is deferred from `Connect::post()` to
/// reduce the call stack depth during WASM instantiation: the CoAP handler → CBOR → handler chain
/// is deep, and the VM's `start_from_dynamic` chain (deserialization, linker, instantiation,
/// `initialize_handler`) adds to it.
static VM_START: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Time source for boringtun. Uses SNTP wall-clock time when synchronized,
/// falls back to monotonic uptime otherwise.
struct ArielClock;

impl WallClock for ArielClock {
    fn now(&mut self) -> ClockDuration {
        let micros = ariel_os_sntp::now()
            .unwrap_or_else(ariel_os::time::Instant::now)
            .as_micros();
        ClockDuration::from_micros(micros)
    }
}

fn private_key() -> StaticSecret {
    StaticSecret::from(WG_PRIVATE_KEY)
}

/// Handles the CBOR-encoded [`IoTDeviceConnection`] payload sent by the dealer to `/connect`,
/// (re-)establishes the WireGuard tunnel to the given endpoint and defers starting the VM program.
struct Connect<'a> {
    private_key: StaticSecret,
    vm: vm::Vm<'a>,
}

impl PostRenderable for Connect<'_> {
    type PostIn = IoTDeviceConnection;
    /// The VM's state before starting it. The start is deferred to run outside the deep CoAP
    /// handler call stack; the dealer sees the actual status through `GET /vm/status`.
    type PostOut = VmStatus;

    fn post(&mut self, representation: &Self::PostIn) -> Result<Self::PostOut, Error> {
        info!(
            "Connect to {} as {}",
            representation.endpoint, representation.wg_ip
        );
        vm::set_addresses(
            &self.vm,
            representation.wg_ip,
            representation.devices.clone(),
        );
        WG_COMMAND.signal(Command::Connect(embassy_wireguard::Config {
            private_key: self.private_key.clone(),
            endpoint_public_key: PublicKey::from(representation.wg_public_key),
            preshared_key: None,
            endpoint_addr: representation.endpoint,
            source_peer_ip: representation.wg_ip,
            keepalive_seconds: Some(WG_KEEPALIVE_SECONDS),
            port: representation.wg_port,
            index: rand_core::RngCore::next_u32(&mut ariel_os::random::crypto_rng()),
        }));
        VM_START.signal(());
        Ok(vm::status(&self.vm))
    }
}

/// Answers `GET /vm/status` with the VM's [`VmStatus`], so the dealer notices e.g. crashes.
struct VmStatusResource<'a> {
    vm: vm::Vm<'a>,
}

impl GetRenderable for VmStatusResource<'_> {
    type Get = VmStatus;

    fn get(&mut self) -> Result<Self::Get, Error> {
        Ok(vm::status(&self.vm))
    }
}

/// Stops the VM, frees its program and tears down the WireGuard tunnel on `DELETE /disconnect`.
struct Disconnect<'a> {
    vm: vm::Vm<'a>,
}

impl DeleteRenderable for Disconnect<'_> {
    fn delete(&mut self) -> Result<(), Error> {
        info!("Disconnect");
        vm::stop_and_free(&self.vm);
        WG_COMMAND.signal(Command::Disconnect);
        Ok(())
    }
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

/// Runs the CoAP server for the dealer, the WireGuard tunnel, the tunnel's network stack and CoAP
/// inside the tunnel.
///
/// They share the VM, so they run in one task: handlers borrow it only synchronously, so the
/// `RefCell` is never borrowed twice.
#[ariel_os::task(autostart)]
async fn main() {
    use coap_handler_implementations::{HandlerBuilder, TypeHandler, new_dispatcher};

    let mut public_key = [0u8; 44];
    data_encoding::BASE64.encode_mut(PublicKey::from(&private_key()).as_bytes(), &mut public_key);
    info!(
        "WireGuard public key: {}",
        core::str::from_utf8(&public_key).unwrap()
    );

    static CLOCK: StaticCell<ArielClock> = StaticCell::new();
    set_wall_clock(CLOCK.init(ArielClock));

    let stack = net::network_stack().await.unwrap();

    // Engine creation is synchronous and blocks the executor thread (priority 8) long
    // enough to starve the WiFi blob's timer thread (priority 2), preventing connection.
    stack.wait_config_up().await;
    info!("WiFi connected, creating wasmtime engine...");

    // Queues of tunnel packets (1420 bytes each): only CoAP runs inside the tunnel, with one
    // request of the capsule in flight at a time.
    static STATE: StaticCell<embassy_wireguard::State<2, 2>> = StaticCell::new();
    let (device, runner) = embassy_wireguard::new(STATE.init(embassy_wireguard::State::new()));

    let seed = rand_core::RngCore::next_u64(&mut ariel_os::random::crypto_rng());
    static RESOURCES: StaticCell<StackResources<2>> = StaticCell::new();
    let (wg_stack, mut net_runner) = embassy_net::new(
        device,
        embassy_net::Config::default(), // configured on connect
        RESOURCES.init(StackResources::new()),
        seed,
    );

    let engine = vm::engine();
    let vm_handler = RefCell::new(vm::new_handler());
    let vm: vm::Vm<'_> = WasmHandlerWrapped(&vm_handler);

    let handler = new_dispatcher()
        .at_with_attributes(
            &["connect"],
            &[coap_handler::Attribute::ResourceType(
                "tag:example.com,2026,connect",
            )],
            TypeHandler::new_minicbor_2(with_post(Connect {
                private_key: private_key(),
                vm: vm.clone(),
            })),
        )
        .at_with_attributes(
            &["disconnect"],
            &[coap_handler::Attribute::ResourceType(
                "tag:example.com,2026,disconnect",
            )],
            TypeHandler::new_minicbor_2(with_delete(Disconnect { vm: vm.clone() })),
        )
        .at_with_attributes(
            &["vm"],
            &[coap_handler::Attribute::ResourceType(
                "tag:example.com,2026,vm",
            )],
            vm::Control { vm: vm.clone() },
        )
        .at_with_attributes(
            &["vm", "status"],
            &[coap_handler::Attribute::ResourceType(
                "tag:example.com,2026,vm-status",
            )],
            TypeHandler::new_minicbor_2(with_get(VmStatusResource { vm: vm.clone() })),
        );

    let vm_for_start = vm.clone();
    let vm_starter = async {
        loop {
            VM_START.wait().await;
            vm::start(&vm_for_start, &engine);
        }
    };

    join5(
        ariel_os::coap::coap_run(handler),
        net_runner.run(),
        tunnel_coap::run(wg_stack, vm.clone()),
        run_wireguard(stack, wg_stack, runner),
        vm_starter,
    )
    .await;
}

/// Runs the WireGuard connection as commanded by the CoAP handlers.
async fn run_wireguard(
    stack: Stack<'static>,
    wg_stack: Stack<'static>,
    mut runner: embassy_wireguard::Runner<'static>,
) -> ! {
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
