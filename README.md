# Secure Localhost Chat

This is a small educational chat application with user accounts, verified TLS,
session protection, input validation, and audit logging.

It is designed for several clients running on **one computer**. It is not
configured for people on different computers to join the same server.

## Features

- Several simultaneous command-line clients
- Registration, login, logout, profiles, and an online-user list
- Broadcast chat for authenticated users
- Verified TLS 1.2 or newer with no plaintext fallback
- Salted PBKDF2 password storage and temporary account lockout
- Expiring, connection-bound sessions with replay protection
- Strict message validation, bounded resource use, and security-event logging

## Get the project

From the GitHub repository, select **Code**, then **Download ZIP**, and extract
the complete ZIP into a writable folder.

Git users can instead run:

```text
git clone https://github.com/nick189631/secure-localhost-chat.git
cd secure-localhost-chat
```

In either case, the correct working directory is the one containing
`server.py`. Do not run the application from inside a ZIP.

## Before you start

You need:

- Python 3.11 or newer
- Internet access during the one-time dependency installation
- Three terminal windows for a two-user demonstration: one server and two
  clients

In every terminal, change into the directory containing `server.py` before
running a command.

## Windows setup

Open PowerShell in this folder and run:

```powershell
py -3 --version
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe scripts\generate_dev_certs.py
```

The version shown by the first command must be 3.11 or newer. If Windows does
not recognize `py`, install a current Python release from
<https://www.python.org/downloads/> and use `python` instead of `py -3` in the
first two commands.

Certificate generation is a one-time step. If it later reports that the files
already exist, leave them in place and continue.

## macOS or Linux setup

Open a terminal in this folder and run:

```bash
python3 --version
python3 -m venv .venv
./.venv/bin/python -m pip install -r requirements.txt
./.venv/bin/python scripts/generate_dev_certs.py
```

The version shown by the first command must be 3.11 or newer. On Debian or
Ubuntu, a virtual-environment error may mean that the `python3-venv` operating
system package needs to be installed.

Certificate generation is a one-time step. If it later reports that the files
already exist, leave them in place and continue.

## Start the chat

Keep the server terminal open while using the clients.

On Windows:

```powershell
.\.venv\Scripts\python.exe server.py
```

On macOS or Linux:

```bash
./.venv/bin/python server.py
```

Open a second terminal, change into this same folder, and start the first
client.

Windows:

```powershell
.\.venv\Scripts\python.exe client.py
```

macOS or Linux:

```bash
./.venv/bin/python client.py
```

Open a third terminal and run the same client command for the second user.

## Create users and chat

Registration does not log you in automatically.

1. At the `guest>` prompt, enter `/register`.
2. Create a username using 3-32 ASCII letters (A-Z or a-z), numbers, or
   underscores.
3. Enter a display name of 1-50 characters.
4. Enter a password of 15-128 characters. Nothing appears while a password is
   being typed; this is normal.
5. Enter `/login` and use the account you just created.
6. Register and log in with a different account in the second client.
7. Type a normal line and press Enter to broadcast it to the online users.

Available commands:

| Command | Purpose |
|---|---|
| `/register` | Create an account before login |
| `/login` | Log in |
| `/profile` | Show your profile |
| `/users` | List authenticated users currently online |
| `/ping` | Show the server's UTC time |
| `/logout` | Revoke the current login session |
| `/help` | Show available commands |
| `/quit` | Close the client |

Press `Ctrl+C` in the server terminal when everyone is finished.

## Troubleshooting

### The client says the connection was refused

Start the server first. Confirm that both terminals are in the extracted
folder and that the server terminal remains open.

### Port 8443 is already in use

Choose another port, but use the same port everywhere.

Server:

```powershell
.\.venv\Scripts\python.exe server.py --port 9443
```

Each client:

```powershell
.\.venv\Scripts\python.exe client.py --port 9443
```

On macOS or Linux, use:

```bash
./.venv/bin/python server.py --port 9443
./.venv/bin/python client.py --port 9443
```

### The CA certificate cannot be found

Return to the folder containing `server.py` and run the certificate-generation
command from the setup section.

### Certificate files already exist

That means setup has already been completed. Do not regenerate them. The
`--force` option intentionally replaces the local trust keys and should only
be used when starting over.

### Login is temporarily blocked

Five incorrect password attempts trigger an approximately 30-second account
lockout. Wait before trying again.

## Privacy and safety

- The application listens on localhost by default. Do not expose it to a
  classroom network or the public Internet.
- TLS protects traffic in transit, but the trusted server can read messages
  while routing them. This is not end-to-end encryption.
- Messages are not saved. Account information and security-event metadata are
  stored locally under `data/`.
- Setup creates private TLS keys under `certs/`.
- Do not install the generated development CA into an operating system,
  browser, or organization-wide trust store.
- Audit logs can contain usernames, user identifiers, loopback addresses,
  event reasons, and session fingerprints. They exclude passwords, session
  tokens, password hashes, salts, and message bodies.
- Never commit, upload, or redistribute a working copy after running it.
  Share the clean repository or a clean release ZIP so every person generates
  unique local keys and an empty database.
- This is an educational demonstration, not a production messaging service.
