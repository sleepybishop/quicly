quicly [![CI](https://github.com/h2o/quicly/actions/workflows/ci.yml/badge.svg)](https://github.com/h2o/quicly/actions/workflows/ci.yml)
===

Quicly is an IETF [QUIC](https://quicwg.github.io/) protocol implementation, written from the ground up to be used primarily within the H2O HTTP server.

The software is licensed under the MIT License.

How to build
---

```
% git submodule update --init --recursive
% cmake .
% make
```

Building the software requires OpenSSL 1.0.2 or above.
If you have OpenSSL installed in a non-standard directory, you can pass the location using the `PKG_CONFIG_PATH` environment variable.

```
% PKG_CONFIG_PATH=/path/to/openssl/lib/pkgconfig cmake .
```

How to test
---

Install dependencies first:

```
# If you use system perl, use --sudo
% curl -sL https://cpanmin.us | perl - --sudo --self-upgrade
% cpanm --installdeps --notest --sudo .

# Otherwise, you'd better omit --sudo
% curl -sL https://cpanmin.us | perl - --self-upgrade
% cpanm --installdeps --notest .
```

Then, run the tests:
```
% make check
```

Running quicly
---

A command-line program (named `cli`) that runs either as a server or a client `cli` is provided.

To run the command as a client, specify the peer hostname and port number as the arguments.

```
% ./cli host port
```

To run the command as a server, specify the files that contain the certificate and private key, as well as the hostname and the port number to which the server should bind.

```
% ./cli -c server.crt -k server.key 0.0.0.0 4433
```

For more options, please refer to `./cli --help`.

Handshake migration
---

Applications that bootstrap a connection through multiple addresses can opt into handshake address selection:

```c
quicly_context_t ctx = quicly_spec_context;
/* Configure ctx.tls and ctx.cid_encryptor as usual. */
ctx.allow_server_handshake_migration = 1; /* clients accept responses from a different server address */
ctx.allow_client_handshake_migration = 1; /* servers accept a changed client address */
```

Both options default to zero and independently relax RFC 9000 Section 9's requirement for stable addresses during the handshake.
They are local policy settings, not negotiated transport parameters. Enable only the directions needed by the application.
Only Initial and Handshake packets with a matching, non-empty destination connection ID can select a new tuple.
Applications must route candidate packets by CID using `quicly_is_destination` and deliver them to `quicly_receive`;
these settings do not duplicate Initials or move UDP sockets.

Address selection occurs after successful packet decryption and duplicate rejection. Initial protection does not authenticate
peer identity. The first authenticated Handshake packet selects the final tuple and permanently closes the selection window,
even if TLS has not finished. Retry, Version Negotiation, 0-RTT, and 1-RTT packets cannot select a handshake address.
Changing the server's selected tuple clears token-based address validation and resets amplification credit to bytes received
on the new tuple. Later address changes follow the existing migration rules.
