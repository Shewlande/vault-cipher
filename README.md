# vault-cipher

Zero-dependency C11 implementation of **RFC 8439 ChaCha20-Poly1305 AEAD** stream cipher with 130-bit Poly1305 authentication, `/dev/urandom` 96-bit nonces, and constant-time MAC verification (`VLT2` format).

## Build & Verify

    make
    ./vault-cipher --self-test
    ./vault-cipher enc secret.txt secret.vault "my-passphrase"
    ./vault-cipher dec secret.vault restored.txt "my-passphrase"
