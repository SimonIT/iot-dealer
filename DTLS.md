# DTLS Encryption for CoAP

The CoAP connection between the dealer and the challenge containers is encrypted with DTLS and
Pre-Shared Keys (PSK) when the environment variable `COAP_MASTER_SECRET` is set.
Without it, CoAP continues to run unencrypted over UDP.

Each container receives an individual key derived from the shared master secret and the
container ID via HKDF.

## Generating a Key

Generate a master secret (once, hex-encoded, at least 16 bytes / 32 hex characters):

```bash
openssl rand -hex 32
```

Store this value securely. Both images (dealer and challenge) must use the same value.

## Building the Docker Images

Build both images with the same `COAP_MASTER_SECRET` (both from the project root):

```bash
SECRET=$(openssl rand -hex 32)

# Dealer
docker build --build-arg COAP_MASTER_SECRET=$SECRET -t iot-dealer .

# Challenge (Dockerfile is under challenge/, build context is the project root)
docker build --build-arg COAP_MASTER_SECRET=$SECRET -f challenge/Dockerfile -t challenge .
```

Alternatively, from a file (so the secret does not end up in the shell history):

```bash
# Save secret to file (once)
openssl rand -hex 32 > .coap_secret
chmod 600 .coap_secret

# Build images
docker build --build-arg COAP_MASTER_SECRET=$(cat .coap_secret) -t iot-dealer .
docker build --build-arg COAP_MASTER_SECRET=$(cat .coap_secret) -f challenge/Dockerfile -t challenge .
```

## How It Works

### Key Derivation (`types::derive_psk`)

The per-container PSK is derived identically on both sides:

```
PSK = HKDF-SHA256(
    ikm  = hex_decode(COAP_MASTER_SECRET),   # raw bytes, not the hex string
    salt = (empty),
    info = container_id,                      # Docker hostname of the container (UTF-8)
    len  = 32 bytes
)
```

### DTLS Handshake

- **Cipher Suite:** `TLS_PSK_WITH_AES_128_CCM_8`
- **Client (challenge container):** Sends its `container_id` as the PSK identity to the dealer.
  Derives the PSK from its own master secret and its own container ID.
- **Server (dealer):** Receives the PSK identity (= container ID), derives the same PSK,
  and verifies the handshake. The container ID is then looked up in GZ::CTF.

### Fallback

If `COAP_MASTER_SECRET` is not set or empty, CoAP runs without DTLS over plain UDP.
The dealer logs a warning in this case:

```
WARN: COAP_MASTER_SECRET not set, CoAP runs without DTLS
```

### Protection Against Player Access

The challenge process removes `COAP_MASTER_SECRET` from the environment at startup
(`env::remove_var`) after the PSK has been derived. Players with shell access inside the
container can no longer read the secret via `env` or `/proc/self/environ`.

## Security Notes

- **Do not commit the secret to Git.** `.coap_secret` is listed in `.gitignore`.
- **Build logs:** `--build-arg` is visible in `docker history`. For production environments,
  use Docker BuildKit secrets instead:
  ```bash
  DOCKER_BUILDKIT=1 docker build --secret id=coap_secret,src=.coap_secret ...
  ```
- **Minimum length:** The dealer rejects a secret shorter than 16 bytes (32 hex characters).
- **Rotation:** When changing the secret, both images must be rebuilt.
- **Dealer ↔ challenge only:** The connection from the dealer to the IoT devices remains
  unencrypted UDP CoAP. The IoT devices are embedded devices on the local network and do not
  support DTLS.
