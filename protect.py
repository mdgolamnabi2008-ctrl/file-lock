"""protect.py: File Lock on the command line.

    python protect.py lock data/payroll.csv                      locks it into data/payroll.csv.enc
    python protect.py unlock data/payroll.csv.enc -o copy.csv    unlocks it into copy.csv
    python protect.py info data/payroll.csv.enc                  shows the header, without a password

It asks for the password without showing it. -p FILE reads it from the first line of a file instead, as the
practice commands do with data/passphrase.txt. Never type a password into the command itself: it would stay
in your terminal's history. This file is done: your work is in filecrypt.py.
"""
from __future__ import annotations

import argparse
import getpass
import sys
import time
from pathlib import Path

from filecrypt import (DecryptError, HEADER_SIZE, ITERATIONS, KEY_SIZE, NONCE_SIZE, TAG_SIZE, human_size,
                       lock_file, read_header, unlock_file)

MIN_PASSWORD = 8


def get_password(args, confirm: bool) -> str:
    if args.password_file:
        lines = Path(args.password_file).read_text(encoding='utf-8').splitlines()
        password = lines[0] if lines else ''
    else:
        password = getpass.getpass('Password: ')
        if confirm and getpass.getpass('Again:    ') != password:
            raise ValueError('the two passwords are different')
    if confirm and len(password) < MIN_PASSWORD:
        raise ValueError(f'use a password of at least {MIN_PASSWORD} characters; four or more words are best')
    return password


def lock(args) -> int:
    src = Path(args.file)
    dest = args.dest = Path(args.out) if args.out else src.with_name(src.name + '.enc')
    password = get_password(args, confirm=True)
    start = time.perf_counter()
    done = lock_file(src, dest, password, args.rounds, args.force)
    seconds = time.perf_counter() - start
    print(f'Locked {src.as_posix()} ({human_size(done["size"])}) into {dest.as_posix()} '
          f'({human_size(done["locked_size"])})')
    print(f'  Key       PBKDF2-HMAC-SHA256, {args.rounds:,} rounds, a new random salt ({seconds:.2f} s)')
    print(f'  Cipher    AES-{KEY_SIZE * 8}-GCM, a new random nonce, a {TAG_SIZE}-byte tag')
    print(f'  SHA-256   {done["sha256"]}')
    print('The original is still there: delete it once the locked copy opens.')
    return 0


def unlock(args) -> int:
    src = Path(args.file)
    dest = args.dest = Path(args.out) if args.out else (src.with_suffix('') if src.suffix == '.enc' else
                                                        src.with_name(src.name + '.unlocked'))
    password = get_password(args, confirm=False)
    done = unlock_file(src, dest, password, args.force)
    print(f'Unlocked {src.as_posix()} into {dest.as_posix()} ({human_size(done["size"])})')
    print('  Tag       matched: the password is right and nothing was changed')
    print(f'  SHA-256   {done["sha256"]}')
    return 0


def info(args) -> int:
    src = Path(args.file)
    with open(src, 'rb') as f:                     # the header is all it needs: no password, no unlocking
        h = read_header(f.read(HEADER_SIZE + TAG_SIZE))
    print(f'{src.as_posix()}: a File Lock file, format {h.version}')
    print(f'  Key       PBKDF2-HMAC-SHA256, {h.iterations:,} rounds')
    print(f'  Salt      {h.salt.hex()} ({len(h.salt)} bytes)')
    print(f'  Nonce     {h.nonce.hex()} ({NONCE_SIZE} bytes)')
    print(f'  Data      {src.stat().st_size - HEADER_SIZE - TAG_SIZE:,} locked bytes and a {TAG_SIZE}-byte tag')
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Lock a file with a password, and unlock it again.')
    commands = parser.add_subparsers(dest='command', required=True)
    for name, about in [('lock', 'lock a file into FILE.enc'), ('unlock', 'unlock a .enc file'),
                        ('info', 'show the header of a .enc file')]:
        cmd = commands.add_parser(name, help=about)
        cmd.add_argument('file')
        if name != 'info':
            cmd.add_argument('-o', '--out', help='where to save (next to the file if not given)')
            cmd.add_argument('-p', '--password-file', help='read the password from the first line of this file')
            cmd.add_argument('--force', action='store_true', help='replace the output file if it exists')
        if name == 'lock':
            cmd.add_argument('--rounds', type=int, default=ITERATIONS, help=f'PBKDF2 rounds (default {ITERATIONS:,})')
    args = parser.parse_args(argv)
    verb = {'lock': 'lock', 'unlock': 'unlock', 'info': 'read the header'}[args.command]
    try:
        return {'lock': lock, 'unlock': unlock, 'info': info}[args.command](args)
    except DecryptError as err:
        print(f'Cannot unlock: {str(err).rstrip(".")}.')
    except FileExistsError:
        print(f'Not saved: {args.dest.as_posix()} already exists.')
        print('Choose another name with -o, or add --force to replace it.')
    except FileNotFoundError as err:
        print(f'Cannot {verb}: there is no file at {Path(err.filename or args.file).as_posix()}')
    except OSError as err:                          # such as a file that another program has open
        where = Path(err.filename2 or err.filename or args.file).as_posix()
        print(f'Cannot {verb}: {(err.strerror or str(err)).rstrip(".")} ({where}).')
    except ValueError as err:
        print(f'Cannot {verb}: {str(err).rstrip(".")}.')
    return 1


if __name__ == '__main__':
    sys.exit(main())
