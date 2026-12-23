# File Lock

A command-line tool that locks a file with a password, using AES-256-GCM and a key made with PBKDF2, and refuses to unlock it if a single bit was changed.

**Built for:** Workora Cyber Security, Task 4 (File Protection Utility)
## Screenshort

![The tool running in a terminal](Screenshot 2026-12-23 173142.png)

## What it does

- Makes a 256-bit key from the password with PBKDF2-HMAC-SHA256, 600,000 rounds and a new random salt for every file
- Locks with AES-256-GCM, with a new random nonce for every file and a 16-byte tag that covers the data and the header
- Refuses to unlock when the password is wrong or one bit of the file was changed, and then saves nothing
- Checks the header first, and at once refuses other files, cut-short files, other formats and odd rounds
- Saves through a .part file and one rename, so nobody ever sees half a file
- Shows the SHA-256 of the data after locking and after unlocking, so you can see the two match

## Run it

1. Install Python 3.10 or newer.
2. Make a virtual environment and turn it on: `python -m venv .venv`, then `.venv\Scripts\activate` on Windows or `source .venv/bin/activate` on macOS and Linux.
3. Install the package: `pip install -r requirements.txt`.
4. Lock the practice payroll: `python protect.py lock data/payroll.csv -p data/passphrase.txt`.
5. Unlock it into a copy: `python protect.py unlock data/payroll.csv.enc -o unlocked.csv -p data/passphrase.txt`.
6. Run the checks: `python check.py`.

## How I checked it

- Ran `python check.py` and passed all 16 automated checks.
- Manually locked and unlocked the practice payroll file and verified that both SHA-256 hashes matched.
- Tested a wrong password and a modified encrypted file. Both were rejected without creating an output file.

## Passwords

The practice passphrase is in data/passphrase.txt only so that the commands run without typing, and the practice files are made up. Without -p, File Lock asks for the password and shows nothing as you type. A real password never goes on the command line, in a file next to the data, or on GitHub.

## What this project taught me
I learned how PBKDF2 and AES-256-GCM work together to protect files using a password. The hardest part was understanding key derivation, header validation, and handling incorrect passwords or modified files. Next, I would like to complete more manual tests and improve the tool's security and usability.
