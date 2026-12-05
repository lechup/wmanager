# Trial 19: an ID server and relay in Go

The trial of [docs/trials.md](../../../docs/trials.md#trial-19-an-id-server-and-relay-in-go-v2-trial-3), kept as
the start for 42b: the smallest ID (rendezvous) server and relay that carried sessions between two unmodified
RustDesk 1.5.3 clients, every connection through the relay. A feasibility trial only, not wmanager's server: no
signed registration, no limits, no tests beyond the wire's.

- `main.go`: the key (ed25519, made when absent), the ports (21116 UDP and TCP, 21115, 21117, and 21114's API
  answered 404 and logged).
- `rendezvous.go`: the signed key exchange of rendezvous TCP (versions 0 and 1), NAT test, `RegisterPeer`,
  `RegisterPk`, the punch request answered with `RequestRelay` (`secure` set) and `RelayResponse` (the computer's
  key signed, `IdPk`).
- `relay.go`: the two sides paired by uuid, then their bytes copied unread (end-to-end encrypted).
- `wire.go`: RustDesk's frames, the secretbox cipher of a secured connection, the protocol's address encoding.
- `logmsg.go`: one line per message, for the trial's logs.
- `docker/`: a client container (Xvfb, RustDesk's official .deb, its config pointing only at this server), the
  controlled side or the controller.

```sh
go build -o relay-trial-server .
./relay-trial-server -relay-host <host the clients reach> [-kx 0|1|-1] [-check-key=false]
```

The clients' `key` option is the public key it prints. `docker/Dockerfile` needs RustDesk's
`rustdesk-1.5.3-x86_64.deb` next to it.

## License

`proto/rendezvous.proto` is RustDesk's, from `rustdesk/hbb_common` at `fae47e024dd83cef6aaecde0aa7d11731df11649`
(the commit RustDesk 1.5.3 names), unchanged; `pb/rendezvous.pb.go` is generated from it (`protoc-gen-go` v1.36.5,
`protoc` v5.29.3, with `--go_opt=Mrendezvous.proto=relaytrial/pb`). `hbb_common`'s repository names no license;
RustDesk and `rustdesk-server` carry it under AGPL-3.0, and it is taken as AGPL-3.0 here (decided 2026-12-05,
[docs/v2.md](../../../docs/v2.md)). This directory as a whole is under AGPL-3.0 (its text in `LICENSE`), which GPL-3.0's
section 13 allows to be combined with the rest of wmanager.
