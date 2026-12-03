# netgw

`cua-netgw`: the user-mode network of one virtual machine, as Kiko Space
runs it. A VM's network interface is a socket to this process; it answers
DHCP, forwards the host ports the VM is given, keeps the VM off the host's
own addresses (the safety floor), and hands everything else to the shared
kiko-core.

It began as the network gateway of [Cua](https://github.com/trycua/cua)
(`libs/cua/netgw`, MIT) and was changed for Kiko Space in its fork,
getkiko/cua. This repository carries on from there, with that history.
Its own design notes are in Kiko Space's `docs/network-gateway.md`.

    ./build.sh [out-dir]    # macOS: a universal binary, ad hoc signed
    go test ./...

See NOTICE for the code it includes from gvisor-tap-vsock and others.
