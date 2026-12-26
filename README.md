# ufifo

[![CI](https://github.com/ShenChen1/ufifo/actions/workflows/ci.yml/badge.svg)](https://github.com/ShenChen1/ufifo/actions/workflows/ci.yml)
[![Release](https://github.com/ShenChen1/ufifo/actions/workflows/release.yml/badge.svg)](https://github.com/ShenChen1/ufifo/actions/workflows/release.yml)

**ufifo** is a lightweight shared-memory FIFO library for C and C++ on Linux. Pass byte streams or structured records between processes, distribute work among consumers, or broadcast data to multiple readers. Choose the locking and waiting modes that fit your worker pool or data pipeline, with no broker process to run.

## Choosing a local IPC mechanism

Use the [documentation index](docs/README.md) for the [API contract](docs/ufifo-api.md), [implementation guide](docs/ufifo-architecture.md) and validation records.

| Feature | **ufifo** | [POSIX Message Queues](https://man7.org/linux/man-pages/man7/mq_overview.7.html) | [Named Pipes (FIFOs)](https://man7.org/linux/man-pages/man7/pipe.7.html) | [ZeroMQ (IPC)](https://libzmq.readthedocs.io/en/latest/zmq_ipc.html) |
| :--- | :--- | :--- | :--- | :--- |
| **Transport** | **Shared memory** | Kernel message queue | Kernel pipe buffer | UNIX domain sockets |
| **Data Modes** | **Byte streams & custom records** | Messages | Byte streams | Messages |
| **Distribution** | **Competing** (`SOLE`) & **broadcast** (`SHARED`) | Competing receivers | Competing readers | [Pub/Sub, Push/Pull, Req/Rep](https://libzmq.readthedocs.io/en/latest/zmq_socket.html) |
| **Blocking Waits** | **Shared futex wait words** | Kernel managed | Blocking I/O | Managed by libzmq |
| **Data Synchronization** | **Configurable** (None, Thread, Process) | Kernel managed | Kernel managed | Managed by libzmq |

<!-- TODO(performance): After the README revisions, benchmark throughput and latency against POSIX message queues, named pipes, and ZeroMQ IPC under matched hardware, payload sizes, topologies, waiting modes, and operation counts before adding performance ratings. -->

**Choose ufifo** for local data pipelines that need a shared-memory ring, application-defined record formats, and a choice between competing consumers and broadcast readers.

## Key Features

- **Shared-Memory IPC** — Exchange data between local processes through a shared ring, with broadcast readers using the same payload storage.
- **One Named Shared-Memory Object** — Keep control metadata and data together in a single FIFO that processes can open by name.
- **Producer and Consumer Roles** — Choose producer, consumer, or combined handles to match your application's data flow.
- **Two delivery models**
  - `SOLE` — Readers compete for data through one shared read position.
  - `SHARED` — Each reader receives data published after it registers.
- **Built-In Backpressure** — Choose non-blocking, blocking, or timed operations. Blocking calls wait for data or space without an application polling loop.
- **Crash Recovery** — Supports abandoned-reader cleanup and lock-owner recovery in process-lock mode, allowing later operations to resume.
- **Tagged Records** — Tag your records and locate the oldest or newest match to select relevant data or skip stale entries.
- **Custom Serialization Hooks** — Encode and decode your own record format directly in the ring without an intermediate serialization buffer.
- **Customizable Diagnostics** — Connect library diagnostics to your application's logging system through a custom callback.
- **Shared-Memory Compatibility Checks** — Reject incompatible shared-memory layouts when attaching to an existing FIFO.
- **No Third-Party Runtime Dependencies** — Integrate a C library with a C++ compatible API, without deploying a broker or an additional messaging runtime.

## Common Topologies & Use Cases

Choose a topology based on whether readers should share the work or each receive the stream, and whether producers and consumers need data locking.

### 1. SPMC Broadcast without a Data Mutex
`UFIFO_LOCK_NONE` + `UFIFO_DATA_SHARED` (Single-Producer, Multi-Consumer)

- **Scenario** — Share market data, video frames, or sensor telemetry with multiple local processing stages.
- **Setup** — Use one producer-role handle and a separate consumer handle for each reader, with one execution context advancing each reader's position. Register readers before publishing the data they need.
- **The Advantage** — One write makes data available to all registered readers through the same ring. Each reader advances independently, without a data mutex. Slow readers apply backpressure to the producer.
- **Recovery** — When capacity is insufficient, the producer can reclaim abandoned reader slots using OFD lock probes. Reclaiming a slot requires the control mutex.

### 2. Robust MPMC Worker Pool
`UFIFO_LOCK_PROCESS` + `UFIFO_DATA_SOLE` (Multi-Producer, Multi-Consumer)

- **Scenario** — Feed background workers, parallel decoders, or local processing services from multiple producers.
- **Operation** — A process-shared data mutex serializes writes and reads. Consumers share one read position. Configure record hooks when each read should consume a complete job.
- **The Advantage** — Workers draw from the same queue, so available consumers can take the next item without a separate dispatcher process.
- **Recovery** — If the data-mutex owner dies, the next locker discards uncertain contents and reports `-EOWNERDEAD`. Later operations can continue. Applications decide how to retry or recover lost jobs.

### 3. Bounded Blocking Pipeline
`UFIFO_LOCK_PROCESS` + `ufifo_put_block()` / `ufifo_get_block()`

- **Scenario** — Connect processing stages that should wait for data or capacity instead of polling.
- **Operation** — Writers wait when there is insufficient room for a write. Readers wait when the FIFO is empty. Shared futex waits release the data mutex while sleeping and reacquire it before continuing.
- **The Advantage** — Fixed ring capacity provides backpressure, and blocked workers sleep without an application polling loop. Notifications avoid the wake syscall when no wait is armed.
- **Shutdown** — Use `_timeout` variants to handle prolonged data or space waits, and coordinate termination explicitly. Peer exit does not signal EOF or automatically wake blocked operations.

## Quick Start

After [building the project](#build-instructions), run `./build/bin/bytestream` from the repository root to try basic byte-stream operations. Then explore the examples in [`example/`](example/) to find the mode that fits your application.

- **Byte Streams** ([`bytestream.c`](example/bytestream.c)) — Start with writing, reading, peeking, and skipping data in the ring.
- **Records** ([`record.c`](example/record.c)) — Read variable-length records with application-defined boundaries.
- **Tagged Records & Seeking** ([`record-tag.c`](example/record-tag.c)) — Locate the oldest or newest record with a matching tag and skip stale entries.
- **Custom Serialization** ([`record-tag-cb.c`](example/record-tag-cb.c)) — A same-process example of encoding and decoding records directly in the ring.
- **SPMC Broadcast** ([`nolock.c`](example/nolock.c)) — See one producer deliver the same record stream to four independent consumers.
- **Threaded Pressure Test** ([`pressure.c`](example/pressure.c)) — Exercise five producers and five consumers with verbose logging. Use the [benchmark suite](#performance--benchmarks) for performance measurement.

## Operating limits

- **Fixed capacity** — The library rounds the requested byte count up to a power of two, with a minimum capacity of two bytes. A FIFO cannot grow after creation.
- **Producer and reader ownership** — With `UFIFO_LOCK_NONE`, serialize writers externally and allow only one execution context per read position. Coordinate resets and closes with all affected operations.
- **Lifecycle** — After `fork()`, open fresh handles in the child. An inherited handle returns `-ECHILD`. Close releases a handle. Destroy also removes the object and requires exclusive access.
- **Platform** — The implementation uses Linux futexes, OFD locks, POSIX shared memory and process-shared mutexes. `UFIFO_LOCK_THREAD` lacks the owner-death recovery of `UFIFO_LOCK_PROCESS`.
- **Shared-memory compatibility** — Both SOLE and SHARED use layout ABI 25. Stop all participants and recreate existing FIFOs when upgrading from ABI 4 or 24. Attach returns `-EPROTO` for an incompatible layout. The shared library retains SONAME `libufifo.so.2`.

## Performance & Benchmarks

The library publishes cursors with GCC `__atomic` operations. When data and space are ready, `UFIFO_LOCK_NONE` skips the data mutex. A writer under pressure may scan reader slots, probe OFD locks or take the control mutex. RX and TX wait words occupy separate cache lines. A notification calls `FUTEX_WAKE` only when the corresponding word was armed.

For cross-process broadcast, measure messages delivered to **every** reader. The default run needs four available physical cores. See the [benchmark guide](test/benchmark/README.md) for the 18-case matrix, integrity checks and saved results.

```bash
cmake -S . -B build/perf -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build build/perf --target ufifo_spmc
python3 -B test/benchmark/spmc/current.py build/perf
```

For API operations per second within one process, run the thread benchmarks after a regular build.

```bash
./build/bin/ufifo_bench 1 --repetitions=5
```

The harness pins measured threads before opening a synchronized start gate, alternates suite order, and reports the
median plus the sample spread. Compare results only on the same machine and flag high-spread concurrent cases for
additional runs. Use `--json` for machine-readable output and `--no-pin` only when CPU affinity is unavailable.

## Build Instructions

### Building the Project

```bash
# Configure the build directory
cmake -B build

# Build the project
cmake --build build -j"$(nproc)"
```

To enable Code Coverage or Sanitizers, you can pass the respective options in separate build directories.

```bash
# Enable Code Coverage
cmake -B build/coverage -DCOVERAGE=ON

# Enable Address and Undefined Behavior Sanitizers
cmake -B build/asan -DSANITIZER="asan,ubsan"

# Enable ThreadSanitizer (TSan)
cmake -B build/tsan -DSANITIZER="tsan"
```

## Running Tests and Examples

After building the default targets, use CTest for the full suite. Add `-L quick` for routine checks or `-L stress` for sustained concurrency. The [test guide](test/README.md) lists the labels for each area.

```bash
cd build
ctest --output-on-failure --no-tests=error
```

The compiled examples can be found in the `build/bin` directory.

## License

This project is licensed under the [MIT License](LICENSE).
