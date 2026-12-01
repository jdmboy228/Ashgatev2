# rubypass

Offline Russian IP, domain, publisher, and application matching for Ashgate.

## Data Source & License

The binary IP range tables (`ru_v4.bin` and `ru_v6.bin`) are compiled from
[RIPE NCC Extended Delegated Statistics](https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest)
(`ripencc|RU|ipv4|...` and `ripencc|RU|ipv6|...` records with status `allocated` or `assigned`).

These tables contain public factual Regional Internet Registry (RIR) allocation records
(no MaxMind GeoLite2 or third-party proprietary databases are used), keeping the
repository compatible with the MIT license.

## Binary Format

Both files store sorted, non-overlapping, merged inclusive IP ranges in big-endian
(network byte order) with no header:

- `ru_v4.bin`: 8 bytes per entry — `[start uint32 BE][end uint32 BE]`
- `ru_v6.bin`: 32 bytes per entry — `[start 16B BE][end 16B BE]`

Inclusive range representation stores non-power-of-two RIPE IPv4 allocations
losslessly while supporting zero-allocation binary search (`ContainsAddr`, `ContainsBytes`,
`ContainsIP`) and exact CIDR decomposition (`V4CIDRs`, `V6CIDRs`, `AllCIDRs`).

## Regenerating Tables

```sh
cd ashgate-src
go generate ./internal/rubypass
```

For offline testing against a local delegated stats file:

```sh
cd ashgate-src
go run ./internal/rubypass/gen -input /path/to/delegated-ripencc-extended-latest -out ./internal/rubypass
```
