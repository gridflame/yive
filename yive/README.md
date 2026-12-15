# Yive

Peer-to-peer electronic cash with post-quantum signatures. One program is the
wallet, the node and the miner.

**Status: experimental. No independent audit has been done.**

| | |
|---|---|
| Supply | 10,000,000 YIVE, 8 decimal places, no premine |
| Blocks | about every 10 minutes, up to 4 MB |
| Reward | 25 YIVE, halving every 200,000 blocks (about 3.8 years) |
| Signatures | ML-DSA-87 (FIPS 204, standardised CRYSTALS-Dilithium) |
| Proof of work | Argon2id, 16 MiB, 1 pass. Block ids are double SHA-256 |
| Difficulty | ASERT, every block, 1 day half-life, anchored at block 1 |
| Reversals | Replacing 3 to 6 blocks needs 1.25 to 2 times their work; 100 blocks are final for nodes that saw them arrive |
| Addresses | Bech32m, `yive1…`, 56 characters: a version and 220 bits of the key hash |
| Ports | 9483 network, 9482 local commands |

## Build and test

    cargo build --release                         # yive.exe and yived.exe
    cargo build --release --no-default-features   # yived only
    cargo test --release
    python tools/release.py                       # test, build, update ../site

## Chain switches

`Chain::refuses` in `src/chain.rs` decides when a longer chain is followed. It
trades safety from reversed payments against healing after a split: if the network
is cut into two similar halves for more than 100 blocks (about 17 hours), they will
not rejoin by themselves. Agree on one side, publish a checkpoint for it, and have
the other side delete `chain.db` (never `wallet.dat`) and download again.

## Launching the network

Nodes find each other through `seed.yive.org` and `seed2.yive.org`, so at least
one server has to be running before anyone else can join.

1. Rent a small Linux server and open TCP port 9483.
2. Copy `yived-<version>-linux-x64` to it, check its SHA-256, and install it:

       sudo useradd --system --no-create-home --shell /usr/sbin/nologin yive
       sudo install -m 755 yived-*-linux-x64 /usr/local/bin/yived

   Save this as `/etc/systemd/system/yived.service`:

       [Unit]
       Description=Yive node
       Wants=network-online.target
       After=network-online.target
       [Service]
       User=yive
       ExecStart=/usr/local/bin/yived -datadir=/var/lib/yive
       StateDirectory=yive
       Restart=always
       [Install]
       WantedBy=multi-user.target

   Start it, then check that it answers:

       sudo systemctl daemon-reload
       sudo systemctl enable --now yived
       sudo -u yive yived -datadir=/var/lib/yive getinfo

3. Add a DNS `A` record for `seed.yive.org` pointing at the server. Do the same
   for a second server as `seed2.yive.org`.
4. Start yive.exe on your own computer and turn on mining. Mining waits until it
   is connected to at least one other node.

Announce the launch before mining starts, so that everyone has the same chance.
The first block mined is block 1, and the 10-minute schedule starts from it.

## Releasing an update

**Ordinary changes** (interface, speed, wallet): raise `version` in `Cargo.toml`,
run `tools/release.py`, deploy the site. People replace the program. Their data is
in `%APPDATA%\Yive` (Linux: `~/.yive`) and is not touched.

**Tightening the rules (soft fork):** add a `Deployment` in `src/params.rs` with an
unused bit, a start time and a timeout. Guard the new rule in `src/chain.rs` with
`deployment_active("name", prev)`. It activates after 90% of a 2,016-block window
signals, plus one more window. Old nodes keep working and show a warning. New
signature schemes fit here: give them an unused output version, which old nodes
already accept.

**Loosening the rules (hard fork):** everyone must upgrade before an agreed height,
or the network splits in two. Avoid this where possible.

**Never change** the genesis block, the encodings in `src/ser.rs` and
`src/types.rs`, or the pinned `fips204` and `argon2` versions without running the
whole test suite. Two nodes that disagree about one signature split the network.

After the network has run for a while, add entries to `checkpoints` in
`src/params.rs` with each release.

## Layout

    src/chain.rs    validation, coin set, reorganisations, memory pool rules
    src/crypto.rs   signatures, hashing, addresses
    src/pow.rs      proof of work and difficulty
    src/deploy.rs   network upgrades
    src/net.rs      peers, block download, relay
    src/wallet.rs   keys, encryption, payments
    src/miner.rs    mining threads
    src/gui.rs      the window
    src/rpc.rs      commands for yived
