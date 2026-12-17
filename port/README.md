# Port to Hinoki: parity material

- `openapi.json`: the OpenAPI document of 2.14.1, the reference for the port.
- `parity-get.toml`, `parity-write.toml`: `hinoki parity` catalogues that send
  the same requests to a 2.14 server and to this one and list every known
  difference (`[[divergence]]`, with the reason).

Both servers start from the same 2.14 database (the 3.0 one after
`python -m cvewatcher.migrate`) with the same `JWT_SECRET_KEY`. `PARITY_TOKEN` is an
access token for a user of that database, `PARITY_BAD_TOKEN` any other string:

```sh
hinoki parity run port/parity-get.toml --ref http://127.0.0.1:8000 --cand http://127.0.0.1:8100
hinoki parity run port/parity-write.toml --allow-mutations --ref ... --cand ...
```

The write catalogue changes both databases: restore them before running it again.
