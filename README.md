# meshtocsv

Logs the **RX log** of a [MeshCore](https://github.com/meshcore-dev/MeshCore) USB
companion radio to CSV files, and includes a desktop GUI for searching them.
It builds for Windows and Linux.

* Connects over USB serial using the companion protocol.
* Reads the channels configured on the companion, plus any extra channels you
  add, and decrypts group messages heard on them.
* Writes one CSV file per day (`<prefix>-YYYY-MM-DD.csv`) and flushes every row
  as it arrives.
* Reconnects automatically if the radio is unplugged or reboots.
* Optionally logs every packet type: adverts (with name, type and location),
  DMs, ACKs, paths, traces, and so on.

Two programs are built:

| Binary          | Purpose                                                        |
|-----------------|----------------------------------------------------------------|
| `meshtocsv-gui` | GUI with a **Capture** tab and a **Browse / Search** tab        |
| `meshtocsv`     | Command-line logger for headless use (Raspberry Pi, servers)   |

## Screenshots

**Capture:** live RX log from the companion, with the device info and the
channels being decoded.

![Capture tab](docs/screenshots/capture.png)

**Browse / Search:** keyword search across all columns.

![Searching the logs](docs/screenshots/search.png)

**Filtering by packet type:** adverts only, with one row's details shown below.

![Advert filter with row details](docs/screenshots/adverts.png)

_These screenshots were taken with the included simulated companion
(`tools/fake_companion.py`), so the node names and messages are test data._

## Building

You need Rust 1.88 or newer (install it from <https://rustup.rs>).

```sh
cargo build --release
# binaries are in target/release/
```

**Windows:** build natively with the MSVC toolchain (the default on Windows).
To cross-compile from Linux instead:

```sh
rustup target add x86_64-pc-windows-gnu
sudo apt install gcc-mingw-w64-x86-64
cargo build --release --target x86_64-pc-windows-gnu
```

**Linux:** no extra build dependencies. To run the GUI you need a normal X11 or
Wayland desktop (libxkbcommon, libGL). To open the serial port, your user must
be in the `dialout` group (`sudo usermod -aG dialout $USER`, then log out and
back in).

GitHub Actions (`.github/workflows/build.yml`) builds and tests both platforms
on every push and uploads the binaries as artifacts. Pushing a `v*` tag also
attaches zip/tar.gz archives to a GitHub release.

## GUI

### Capture tab
1. Select the serial port (**Refresh** rescans), or type one into
   *Port (manual)*, e.g. `COM5` or `/dev/ttyACM0`.
2. Choose an output folder and file prefix.
3. Optionally:
   * tick **Log all packet types** to record more than channel messages;
   * add **extra channels**, one per line: `#hashtag` or `Name=KEY`, where KEY
     is 32 hex characters or base64;
   * restrict logging to some channels with **Only log channels**, e.g.
     `Public, #test`.
4. Click **Start capture**. The device info and the channels being decoded
   appear on the left, and a live table on the right.

### Browse / Search tab
* Open one or more CSV files, a whole folder, or type a path and press **Load**.
* Filters:
  * **Search:** words (all must match) in any column or in one column; tick
    `Aa` for case-sensitive matching.
  * **Type:** packet type, e.g. `GRP_TXT`, `ADVERT`, `ACK`, `TXT_MSG`, `PATH`.
  * **Channel**, and **Sender/node** (matches the sender or advert name).
  * **From / To:** a date or date-time prefix, e.g. `2026-12-01` or
    `2026-12-01 18:30`.
  * **Min SNR**, and **Only rows with a message**.
* Click a row to see every field. **Columns** chooses which columns are shown.
  **Export results...** saves the filtered rows to a new CSV file.
* Tick **Auto-reload** to follow a file while a capture is writing to it.

## Command line

```sh
meshtocsv ports                         # list serial ports
meshtocsv capture --port COM5           # channel messages -> ./meshtocsv-logs/rxlog-YYYY-MM-DD.csv
meshtocsv capture -p /dev/ttyACM0 -o /var/log/mesh --all
meshtocsv capture -p COM5 -c '#test' -c 'Club=0123456789abcdef0123456789abcdef' --only Club
```

If you leave out `--port` and there is exactly one USB serial port, it is used.

## CSV columns

| Column        | Description                                                       |
|---------------|-------------------------------------------------------------------|
| received_at   | Local time the packet was received (`YYYY-MM-DD HH:MM:SS`)        |
| packet_type   | `GRP_TXT`, `GRP_DATA`, `ADVERT`, `TXT_MSG`, `ACK`, `PATH`, `REQ`, `RESPONSE`, `ANON_REQ`, `TRACE`, `CONTROL`, ... |
| route         | `FLOOD`, `DIRECT`, `TRANSPORT_FLOOD`, `TRANSPORT_DIRECT`          |
| snr / rssi    | Signal quality as reported by the companion                       |
| hops / path   | Number of repeater hops and their hashes, e.g. `A1>B2`            |
| channel       | Channel name; `?XX` = group packet for an unknown channel (hash XX) |
| sender        | Sender name (channel messages) or node name (adverts)             |
| message       | Decrypted channel text; `ack=...` for ACKs                        |
| sender_time   | Timestamp inside the message or advert (the sender's clock)       |
| node_name, node_type, public_key, lat, lon | Advert details                       |
| src_hash / dest_hash | 1-byte node hashes for DMs, requests and paths             |
| packet_hash   | MeshCore packet hash; the same packet heard via several repeaters has the same hash |
| raw_hex       | The full raw packet                                               |

## Testing without a radio

`tools/fake_companion.py` emulates a companion on a pseudo-terminal (Linux and
macOS only; needs `pip install cryptography`):

```sh
python3 tools/fake_companion.py      # prints e.g. /dev/pts/3
cargo run --bin meshtocsv -- capture --port /dev/pts/3 --all
```

`cargo test` runs the unit tests for framing, packet parsing, channel
decryption and CSV round-trips.
