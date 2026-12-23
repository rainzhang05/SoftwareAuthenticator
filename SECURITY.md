# Security

## Reporting a vulnerability

Please report vulnerabilities privately, not in a public issue: contact the
maintainer through their GitHub profile,
[@rainzhang05](https://github.com/rainzhang05). Include the commit you tested,
the client involved, the steps to reproduce, and what an attacker gains.

pqkey has no releases: fixes go to `main`, and reach the `stable` branch users
install once they pass CI, E2E and Security. There is no bug bounty.

## Threat model

pqkey is a software security key: its private keys live on the same computer,
under the same user account, as the browser that uses them. It cannot give the
guarantees of a hardware key, whose keys cannot be read out and whose touch
sensor software cannot press.

### What it protects against

- **Silent use.** Every registration, reset and sign-in that needs your
  presence waits for your approval in a desktop notification, and is denied if
  the notification cannot be shown. The test-only `--presence auto-approve`
  approves every request itself.
- **Other users on the computer.** The state directory is `0700` and its files
  `0600`. The udev rules give the key's device to you, within the limits under
  [Device access](#device-access), and the key removes it while another user's
  session or a login screen is active.
- **Copies of the files without the keys.** The credential, PIN, counter and
  large-blob files in `~/.local/share/pqkey`, large-blob keys included, are
  encrypted and authenticated under keys derived from the two root keys in
  `keys/` ([format](docs/architecture.md#credential-store)). A modified,
  truncated or swapped file is reported as corrupt and never used. File names
  are HMACs, so they reveal neither credentials nor sites.
- **Old data after a reset.** A reset replaces the credential root key, so
  leftover copies of files, and the credential IDs that sites hold, can no
  longer be decrypted, unless a copy of the old key outlives the reset, such as
  a backup of `keys/` or a temporary file the reset could not remove. It also
  erases large-blob keys and empties the large-blob array.
- **PIN guessing through the key.** The retry count is saved before each
  comparison. After 8 wrong PINs the PIN is blocked until a reset, and after 3
  in a row the key must be restarted.

### What it does not protect against

- **Anything running as you, or as root.** It can read the root keys and so
  every private key and large-blob key, use the key while a prompt is up, or
  interfere with the notification. A copy of `keys/credential.key` alone opens
  every sealed non-discoverable credential until the next reset; stored ones,
  such as RSA, Brainpool and payment-enabled credentials, need their encrypted
  records as well.
- **Offline PIN guessing by such an attacker.** The stored PIN hash is an
  unsalted, truncated SHA-256.
- **The code that builds pqkey.** The build scripts and procedural macros of
  pqkey's dependencies run as you when `install.sh` builds pqkey, and shape the
  binary it then runs as `pqkey setup` with your sudo password cached.
  `install.sh` only keeps a password that sudo cached before the build away
  from that code.
- **Members of `plugdev`, a hardware security key plugged in, and devices the
  udev rules do not cover.** Other users can then get hold of the key's device;
  [Device access](#device-access) says when, what that gives them and what to
  do.
- **Rolling files back.** Integrity is per file: an older copy of `pin-state`
  restores PIN retries, and deleting it removes the PIN.
- **Clones.** A copy of the state directory works as well as the original.
  Signature counters may show a site that two copies are in use, but not a copy
  used after the original stops.
- **Reading the daemon's memory.** Secrets, and every heap block the binary
  frees, a reallocation's old block included, are wiped as far as Rust
  allows. Before opening the store, the daemon sets a zero core size limit, as
  its service's `LimitCORE=0` does, and makes itself non-dumpable, which keeps
  crash handlers, ptrace and other unprivileged processes from its memory; if
  either fails, it warns and continues. Memory in use can still hold secrets
  and reach swap, and root can read it.

### Limits of the prompt

- **U2F verifies no user and names no site.** U2F registration and
  authentication ask only for your presence, and the prompt cannot name the
  site, which the request only hashes. The don't-enforce control (`0x08`)
  gets a signature without a prompt, with the presence bit clear. Always-UV
  disables U2F entirely.
- **It shows what the client claims.** Site and user names come from the
  request, cleaned of control and invisible characters, so a lying local
  program can claim any site. Browsers check the site; other programs need
  not.
- **Some requests need no prompt.** As CTAP allows, an assertion may ask for no
  user presence, even with always-UV; the signed data says so, and sites that
  check it, as WebAuthn requires, do not accept it as a sign-in.
- **Some registrations need no PIN.** Unless always-UV is on, a site may
  register a non-discoverable credential with your approval but without the
  PIN, even when one is set, as getInfo's `makeCredUvNotRqd` announces.
- **A key without a PIN is open to configuration.** With a PIN set, PIN
  changes, passkey management, configuration and large-blob writes need it, as
  large-blob writes also do under always-UV. Without one, any program that can
  open the device can set a PIN, change the configuration, always-UV included,
  and write large blobs. A required PIN change blocks new PIN tokens until it
  is made. Any client can read the large-blob array; platforms encrypt each
  blob under its credential's large-blob key, which only a permitted assertion
  or credential management returns.
- **Reset works only within 10 seconds of the key starting** (CTAP 2.3 §6.6),
  as with a hardware key that has just been plugged in.

### Device access

The udev rules give `/dev/uhid`, which the daemon opens, to the `plugdev`
group. Its members can create any HID device, including a keyboard that types
into your session, so add only users you trust with that.

The rules give the key's own device, mode `0600`, to the user who runs the key,
on any systemd version. Your own programs can open it, in remote sessions too,
while the key has a device; other users cannot, except as follows:

- Members of `plugdev`, and so anyone else who runs a key on this computer,
  can still get hold of the device when the key replaces it. So can another
  user while a hardware security key is plugged in, theirs or yours; anyone at
  the USB ports can also plug in a keyboard that types into your session.
- Without the rules, or with other USB IDs than the default, the device goes to
  whoever is active on the seat, and a program of theirs can keep it after you
  are back. There, run `pqkey stop` before you switch users or log out, and
  `pqkey start` when you are back, but not while `/run` is full: a key that
  starts without logind's record of the seat takes no one to be active there.
- Other udev rules, such as an administrator's, can give the device to others.

A program that has the device can ask for your approval naming any site, so
deny any prompt you did not start. Without your approval, it can:

- make silent assertions, which sign in nowhere that checks presence but
  reveal the user IDs, credBlobs and large-blob keys of any site's passkeys at
  the default credProtect level, and of any credential below level 3 whose ID
  it gives;
- read getInfo, the PIN retries left and the large-blob array;
- keep the key busy, make your correct PIN count as wrong, and guess PINs,
  which can block yours until the key restarts, and then until a reset, which
  erases every passkey;
- on a key without a PIN, change its configuration, write large blobs, or set
  a PIN and with it manage your passkeys, so keep a PIN set.

### Other users' sessions

While another user's session or a login screen is active on the seat, the key
closes its device for every program and withdraws its prompts, and `pqkey
status` says why. It makes a new device once you, or no one, is active, and
whenever logind saves the seat's record in `/run/systemd/seats`. It keeps none
while it cannot read the record, or one it has seen is missing. It can miss a
switch without inotify, which only its log says, or if udev takes over 10
seconds to record the device's seat. With lingering, the key also runs from
boot and after you log out: where the udev rules do not cover it, turn that off
with `loginctl disable-linger`, or run `systemctl --user disable pqkey`, which
lasts until `pqkey setup` or `install.sh` runs again.

### Privacy

- Registrations use self attestation, whose AAGUID is the same for every
  installation: it identifies pqkey, not you.
- Sealed non-discoverable credentials share one signature counter, as on most
  hardware keys; stored ones (RSA, Brainpool and payment-enabled) keep their
  own.
- A counter that `pqkey repair` writes again, or raises, restarts above the
  computer's clock in seconds, or a newer file time or higher count, so a site
  that sees it can tell roughly when the repair ran.
- Logs name sites and users only at debug level.
- The USB IDs `1209:0001` are a [pid.codes](https://pid.codes/1209/0001/) test
  ID that is not unique to pqkey.

### Cryptography and assurance

- Private keys, ML-DSA seeds and signing randomness come from getrandom(2).
  pqkey makes no FIPS 140 claim, and RustCrypto's `ml-dsa` is not a validated
  module.
- ML-DSA is tested against NIST ACVP vectors, and the store's format is pinned
  to values from independent implementations.
- Unit, end-to-end and fuzz tests run in CI, with a coverage floor of 85%;
  `cargo audit` and `cargo deny` check every dependency.
- No independent security audit has been published.
