# ViceOnline Server

Experimental self-hosted server for LeonidaLoader v0.6 PS5 multiplayer.

**⚠️ Disclaimer:** This is an experimental reconstruction, not an official server. Use at your own risk. Not affiliated with RS G or the LeonidaLoader project.

## Features

- ✅ X25519 ECDH key exchange
- ✅ ChaCha20-Poly1305 encrypted UDP communication
- ✅ Session-based multiplayer (create/join)
- ✅ Peer relay for game data
- ✅ Docker deployment
- ✅ PS5 tested (2-player sessions verified)

## Quick Start

### Deploy on VPS

```bash
# Clone repository
git clone https://github.com/InterestingMods/viceonline-server
cd viceonline-server

# Start server
docker compose up -d

# Check logs
docker logs viceonline-server
```

The server will:
- Generate a unique X25519 key pair on first boot
- Listen on `0.0.0.0:30227/udp` for game traffic
- Save configuration to `./data/server-public.json`

### Firewall Setup

**Required:**
- Port `30227/UDP` - Game traffic (PS5 ↔ Server)

Example (UFW):
```bash
ufw allow 30227/udp
```

## Configuring LeonidaLoader

### For Server Owners

1. **Deploy your server** (see above)

2. **Get your server's public key:**
   ```bash
   docker exec viceonline-server cat /data/server-public.json | jq -r .publicKey
   ```

3. **Configure the ELF:**
   - Visit the [ELF Configurator](https://github.com/InterestingMods/viceonline-elf-configurator) (or run locally)
   - Copy the SSH command from the configurator
   - Run it on your VPS and copy the output
   - Paste the 64-character hex key into the configurator
   - Enter your server's address (IP or hostname)
   - Upload the original `LeonidaLoader_v0.6.elf`
   - Download the configured ELF

4. **Share the configured ELF** with your community

### For Users

1. **Get a configured ELF** from your server owner
2. **Load it on your PS5** using your preferred method
3. **Create or join a session** in-game

## Architecture

### Protocol

- **Transport:** UDP (encrypted)
- **Key Exchange:** X25519 ECDH
- **Encryption:** ChaCha20-Poly1305 AEAD
- **Port:** 30227 (fixed in LeonidaLoader v0.6)

### Packet Flow

1. **HELLO** - Client sends public key + nonce
2. **CHALLENGE** - Server responds with cookie challenge
3. **HELLO** - Client sends authenticated hello
4. **ACK** - Server acknowledges connection
5. **CREATE/JOIN** - Client creates or joins session
6. **ROSTER** - Server broadcasts session members
7. **RELAY** - Peers exchange encrypted game data

### Security

- Each server generates its own unique key pair
- Client-server communication is end-to-end encrypted
- Session passwords protect private lobbies
- Replay protection with sliding window
- Rate limiting per IP address

## Configuration

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `VICE_PORT` | `30227` | UDP port for game traffic |
| `VICE_BIND` | `0.0.0.0` | Bind address |
| `VICE_DATA_DIR` | `./data` | Directory for keys and config |
| `VICE_MAX_CLIENTS` | `128` | Maximum concurrent clients |
| `VICE_PUBLIC_HOST` | `` | Public hostname (optional) |

### Docker Compose

```yaml
services:
  viceonline:
    build: .
    ports:
      - "30227:30227/udp"
    volumes:
      - vice-data:/data
    environment:
      - VICE_PORT=30227
      - VICE_MAX_CLIENTS=128
```

## Development

### Running Tests

```bash
# Protocol integration tests
node test/protocol_test.mjs

# ELF configuration tool tests
node test/configure_elf_test.mjs
```

### Project Structure

```
viceonline-server/
├── src/
│   ├── server.mjs       # Main server logic
│   └── protocol.mjs     # Crypto and packet handling
├── test/
│   ├── protocol_test.mjs
│   └── configure_elf_test.mjs
├── tools/
│   └── configure_elf.mjs  # ELF patching tool
├── Dockerfile
├── docker-compose.yml
└── README.md
```

### Building Docker Image

```bash
docker build -t viceonline-server .
docker run -p 30227:30227/udp -v $(pwd)/data:/data viceonline-server
```

## Troubleshooting

### Server won't start

```bash
# Check logs
docker logs viceonline-server

# Check port is not in use
sudo lsof -i :30227
```

### Can't connect from PS5

1. **Check firewall** - Ensure port 30227/UDP is open
2. **Verify ELF** - Ensure public key matches server
3. **Check server address** - Must be reachable from PS5's network
4. **Test connectivity** - `nc -u -z your-server.com 30227`

### Session creation fails

- Check server logs for errors
- Verify both players have configured ELFs
- Ensure server has capacity (`VICE_MAX_CLIENTS`)

## Known Limitations

- ⚠️ Not officially supported by RS G or LeonidaLoader
- ⚠️ Single session per room (max 2 players)
- ⚠️ No public session browser
- ✅ PS5 multiplayer tested (2 players connected and played)
- ⚠️ Experimental protocol reconstruction

## Contributing

This is an experimental research project. Contributions welcome, but:
- No official support guaranteed
- Test on your own risk
- Keep it legal and respectful

## License

MIT License - See LICENSE file

## Credits

- **Original LeonidaLoader:** Community project for GTA VI modding
- **Server reconstruction:** InterestingMods
- **Protocol research:** Reverse-engineered from LeonidaLoader v0.6

## Support

For issues and discussions:
- GitHub Issues: [github.com/InterestingMods/viceonline-server](https://github.com/InterestingMods/viceonline-server)
- Discord: [https://discord.gg/CgPrUcWCz](https://discord.gg/CgPrUcWCz)

---

**Remember:** This is experimental software. Always test in controlled environments. Don't abuse or misuse this software.