# The fake Proton server

`main.go` runs the test server from Proton's own
[go-proton-api](https://github.com/ProtonMail/go-proton-api) (MIT
licensed), with four users and three messages, so the extension can be
tested end to end without a real account.

Build it inside a checkout of go-proton-api (tested at commit
`79fbe0626d9b737a5a2b447e1f66e4bee4717763`):

```bash
git clone https://github.com/ProtonMail/go-proton-api
cd go-proton-api
mkdir -p cmd/flashfake && cp /path/to/flash-proton/tests/flashfake/main.go cmd/flashfake/
go build -o flashfake ./cmd/flashfake
```

Then, from this repository:

```bash
FLASH_PROTON_FAKE=/path/to/flashfake FLASH_SOURCE=/path/to/Flash python -m pytest tests
```

The fake server signs in by user name, has no second steps, and does not
fill in a message's time; `tests/proxy.py` stands in front of it for
the address, the code from an authenticator app, the mailbox password
and the check that a person is signing in.
