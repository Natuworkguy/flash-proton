# Proton Mail for Flash

A [Flash](https://github.com/Natuworkguy/Flash) extension that connects a
Proton Mail address as an email account, on any Proton plan, the free
one included. Once it is connected, Flash reads and sends Proton Mail
everywhere it reads and sends email: the email tools, the Inbox spark,
the briefing, and new-mail events.

It talks to Proton's API directly, the way Proton's own apps do, and
does the encryption itself, in Python, on the Python Flash runs on. It
does not need Proton Mail Bridge, which only paid plans have.

## Install

```text
/extension install github@Natuworkguy/flash-proton
```

Or from a clone:

```bash
git clone https://github.com/Natuworkguy/flash-proton
flash install path@flash-proton
```

It needs a Flash with mail providers (`docs/EXTENSIONS.md`, Mail
providers); an older one says so when it is used.

## Connect

In the web UI, Settings > Email, type the Proton address and its
password. In the terminal, `/email connect`. Addresses at proton.me,
protonmail.com, protonmail.ch and pm.me are signed in this way. Flash
then asks for whatever else Proton wants:

- a code from your authenticator app, if the account has one;
- the mailbox password, if the account has a second password;
- a check that a person is signing in, which you do in your own browser
  from the link Flash shows, then carry on.

Your password is used to sign in and then dropped: it is not written
anywhere. What stays is Proton's session (its tokens) and the
passphrase that opens your keys (worked out from the password, not the
password), in Flash's vault, encrypted with the key in your system's
keychain. They are kept apart from the secrets the model can see or
use, and taken out of anything a tool prints. Disconnecting the account
signs the session out with Proton and forgets it.

Addresses at a domain of your own (on a paid plan) are not picked up
yet: only the four above are.

## What it does

| | |
| --- | --- |
| List | The newest messages in the inbox, or another folder or label, with who, subject, a snippet and a link to open each in Proton's web app. |
| Unread | Only unread messages. Reading never marks anything read. |
| Search | Proton's own search of the subject and people, and the text of recent messages. |
| Read | One message whole, text or HTML as text, with its attachments' names. |
| Send | New messages and replies, threaded, supporting To, Cc and private Bcc recipients. To Proton addresses: end-to-end encrypted to their keys and signed. To anyone else: ordinary email, as Proton's web app sends it without a password. |
| Trash | Moves a message to the trash, where it can be got back. |
| New mail | Tells Flash when mail comes in, for email events. |

## What it does not do

- Attachments can not be opened or sent; their names are shown.
- Sending to people outside Proton does not use their own PGP keys, or
  Proton's password-protected messages.
- An account whose only second step is a security key (FIDO2) can not
  sign in; add an authenticator app as a second step in Proton's
  settings.
- Signing in takes about 15 seconds the first time, while the password
  is worked through (bcrypt, in plain Python). With the `bcrypt` package
  installed in Flash's Python it takes about a second.
- Keys of the newest OpenPGP version (v6) and post-quantum keys are not
  read. Proton accounts made so far do not have them.
- An account Proton still signs in an old way (made years ago and not
  signed in to since) is turned away, with a message to sign in once on
  Proton's site or app, which updates it.

## Risks

- **Not official.** Proton has no public API for other programs; this
  uses the one its own apps use, the same way other open-source Proton
  clients do. Proton can change it, which could break the extension
  until it is updated, and Proton's terms are for Proton's own apps.
  Using it is your call.
- **How it names itself.** It tells Proton it is "Other", as other
  open-source clients do. If Proton turns that away, change the **App
  version** setting on the Extensions page.
- **Checks and limits.** Proton may ask for the browser check more
  often for a client it does not know, or slow down or block one that
  asks too much. The extension asks only for what Flash needs.
- **Tested against a copy, not a real account.** It was built and
  tested against Proton's own open-source test server and test numbers,
  not against a live Proton account. The first real sign-in is the real
  test; if something fails, the message says what Proton answered.

## Settings

| Setting | |
| --- | --- |
| App version | How it names itself to Proton. `Other` unless Proton turns that away. |

## Tests

```bash
python -m pytest tests
```

The cryptography is checked against Proton's own test numbers (from
go-srp) and messages made by another OpenPGP program (openpgp.js). The
end-to-end tests run Flash against a fake Proton server built from
Proton's go-proton-api; `tests/flashfake/README.md` says how to build
it, and they are skipped without it.

## How it works

`provider.py` is the program Flash runs, with JSON on stdin, for each
thing it does. `flash_proton/` holds the parts:

- `srp.py` and `bcrypt.py`: Proton's sign-in proof (SRP), which never
  sends the password;
- `pgp.py`: the OpenPGP Proton's mail and keys use;
- `account.py`: signing in, the session and the keys;
- `mailbox.py`: listing, reading, sending and the trash;
- `api.py` and `store.py`: Proton's API, and the vault.

## License

MIT
