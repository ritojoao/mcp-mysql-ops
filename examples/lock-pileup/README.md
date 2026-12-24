# Lock pile-up demo

One session updates a row and leaves its transaction open. Six other sessions update the same row and block.
The demo then asks the server, over stdio, for `health_check`, `lock_waits` and `long_transactions`.

You need Docker, [uv](https://docs.astral.sh/uv/) and bash. From the repository root:

```bash
docker pull mysql:8.4
examples/lock-pileup/demo.sh
```

The script never pulls an image itself. It starts one container with a memory limit of 1 GB, a tmpfs data
directory and a random loopback port, and removes it on exit, also on failure. `DOCKER`, `DEMO_IMAGE` and
`DEMO_NAME` override the docker command, the image and the container name.

[demo.py](demo.py) creates `mcp_monitor` with the [minimum privileges](../../README.md#minimum-privileges) and
opens the blocker and writer sessions with the root account of the throwaway server. Those sessions belong to
the demo. The MCP server connects as `mcp_monitor` and only reads.

`long_transactions` is called with `min_seconds=10` (the default is 60) so that the demo does not wait a minute.

See [sample-output.md](sample-output.md) for the output of a real run.
