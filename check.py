"""check.py: checks your code the way a reviewer would.

    python check.py

Each line says PASS or FAIL, and a FAIL line says what came back instead. It loads your files fresh every
time, so run it after each TODO. Checks that write files work in a temporary copy of the practice data,
so your own files stay as they are. You do not need to change this file.
"""
from __future__ import annotations

import builtins
import contextlib
import getpass
import importlib
import io
import os
import re
import shutil
import sys
import tempfile
import threading
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True          # no __pycache__ folders from the checks
OUT = sys.stdout                         # the terminal: your code's own prints are hidden during a check
LIMIT = 30                               # seconds one check may take
CHECKS: list[tuple[str, object]] = []
results: list[bool] = []


def no_typing(*args, **kwargs):
    raise EOFError('check.py cannot type into input() or getpass(): call them only inside main()')


builtins.input = no_typing
getpass.getpass = no_typing


class Skip(Exception):
    pass


class TooSlow(Exception):
    """A check ran past LIMIT (not Python's TimeoutError, which your own code may raise)."""


def check(name: str):
    """Register a check. Checks run in the order they are written."""
    def register(fn):
        CHECKS.append((name, fn))
        return fn
    return register


def expect(condition, message: str):
    if not condition:
        raise AssertionError(message)


def needs(value, what: str):
    if value is None:
        raise Skip(f'skipped: {what} did not work, so this cannot be tested yet')
    return value


def load(name: str):
    """Import one of your files fresh, so every check sees your latest code."""
    for loaded in [m for m in sys.modules if m == name or m.startswith(name + '.')]:
        del sys.modules[loaded]
    importlib.invalidate_caches()
    return importlib.import_module(name)


def workdir() -> Path:
    """A fresh temporary folder with a copy of data/, for checks that write files."""
    folder = Path(tempfile.mkdtemp(prefix='check-'))
    if (HERE / 'data').is_dir():
        shutil.copytree(HERE / 'data', folder / 'data')
    return folder


def short(value, size: int = 70) -> str:
    text = repr(value)
    return text if len(text) <= size else text[:size - 3] + '...'


def not_installed(err: BaseException) -> bool:
    """True when err is a missing package that requirements.txt lists (so pip install is the fix)."""
    path = HERE / 'requirements.txt'
    if not isinstance(err, ModuleNotFoundError) or not err.name or not path.exists():
        return False
    listed = {re.split(r'[<>=!~;\[\s]', line.strip(), maxsplit=1)[0].lower().replace('-', '_')
              for line in path.read_text(encoding='utf-8').splitlines() if line.strip() and line[0] != '#'}
    return err.name.split('.')[0].lower() in listed


def explain(err: BaseException) -> str:
    if isinstance(err, NotImplementedError):
        return f'not written yet: {err}' if str(err) else 'not written yet'
    if isinstance(err, (AssertionError, Skip, TooSlow)):
        return str(err)
    if not_installed(err):
        return f'{err}: turn on .venv, then run pip install -r requirements.txt'
    if isinstance(err, SyntaxError) and err.filename:
        return f'SyntaxError: {err.msg} ({Path(err.filename).name}, line {err.lineno})'
    frames = [f for f in traceback.extract_tb(err.__traceback__)
              if Path(f.filename).resolve().parent == HERE and Path(f.filename).name != 'check.py']
    where = f' ({Path(frames[-1].filename).name}, line {frames[-1].lineno})' if frames else ''
    return f'{type(err).__name__}: {err}{where}'


def run_one(fn) -> BaseException | None:
    """Run one check with a time limit."""
    outcome: list[BaseException | None] = []

    def target():
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                fn()
            outcome.append(None)
        except BaseException as err:  # noqa: BLE001  (a check reports every kind of error)
            outcome.append(err)

    worker = threading.Thread(target=target, daemon=True)
    worker.start()
    worker.join(LIMIT)
    if worker.is_alive():
        return TooSlow(f'still running after {LIMIT} seconds: look for a loop that never ends')
    return outcome[0]


def say(text: str = ''):
    OUT.write(text + '\n')


# ---------------------------------------------------------------- the checks for this task
# The checks for Task 4: File Lock. They lock and unlock data in memory, and files in a temporary folder, so
# your own files stay as they are. Making a key is slow on purpose: these checks use 100,000 rounds to save time.
import contextlib
import hashlib
import io
import secrets

DATA = HERE / 'data'
FAST = 100_000                     # the fewest rounds derive_key() accepts
PASSWORD = 'correct horse battery'
NAMASTE = ''.join(map(chr, [0x928, 0x92E, 0x938, 0x94D, 0x924, 0x947]))   # Hindi, in Devanagari letters


def f():
    return load('filecrypt')


def passphrase():
    return (DATA / 'passphrase.txt').read_text(encoding='utf-8').splitlines()[0]


def flip(data, i):
    """data with one bit of byte i changed."""
    changed = bytearray(data)
    changed[i] ^= 0x01
    return bytes(changed)


def header(version=1, kdf=1, rounds=600_000, salt=bytes(16), nonce=bytes(12)):
    """A header built here, by hand, from the table at the top of filecrypt.py."""
    return b'FLCK' + bytes([version, kdf]) + rounds.to_bytes(4, 'big') + salt + nonce


@check('The practice files are there, and the header adds up to 38 bytes (done for you)')
def _():
    m = f()
    for name in ['payroll.csv', 'passphrase.txt', 'plan.txt.enc', 'plan-changed.txt.enc', 'plan.txt.sha256']:
        expect((DATA / name).is_file(), f'data/{name} is missing')
    expect(m.HEADER_SIZE == 38 and m.KEY_SIZE == 32 and m.TAG_SIZE == 16, 'the sizes at the top of filecrypt.py changed')
    expect((DATA / 'plan.txt.enc').read_bytes()[:4] == m.MAGIC, 'data/plan.txt.enc should start with FLCK')


@check('sha256_hex(), human_size() and read_limited() (done for you)')
def _():
    m = f()
    expect(m.sha256_hex(b'abc') == 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
           'sha256_hex() changed')
    expect(m.human_size(512) == '512 bytes' and m.human_size(2150) == '2.1 KB' and
           m.human_size(5 * 1024 * 1024) == '5.0 MB', 'human_size() changed')
    try:
        m.read_limited(DATA / 'payroll.csv', limit=100)
    except ValueError:
        pass
    else:
        raise AssertionError('read_limited() should refuse a file bigger than its limit')


@check('derive_key(): PBKDF2-HMAC-SHA256 of the password, a 32-byte key')
def _():
    m = f()
    salt = bytes(range(16))
    got = m.derive_key(PASSWORD, salt, FAST)
    expect(isinstance(got, bytes) and len(got) == 32, f'expected 32 bytes, got {short(got)}')
    expect(got == hashlib.pbkdf2_hmac('sha256', PASSWORD.encode(), salt, FAST, 32),
           'the key is not PBKDF2-HMAC-SHA256 of the password with this salt and these rounds')
    expect(m.derive_key(PASSWORD, salt, FAST) == got, 'the same password, salt and rounds should give the same key')


@check('derive_key(): another salt or rounds make another key; bad input is a ValueError')
def _():
    m = f()
    salt = bytes(range(16))
    key = m.derive_key(PASSWORD, salt, FAST)
    expect(m.derive_key(PASSWORD, bytes(range(1, 17)), FAST) != key, 'another salt should give another key')
    expect(m.derive_key(PASSWORD, salt, FAST + 1) != key, 'other rounds should give another key')
    expect(m.derive_key('caf' + chr(0xE9), salt, FAST) == m.derive_key('cafe' + chr(0x301), salt, FAST),
           'an accented letter typed as one character, or as a letter plus an accent, should give the same key: '
           "normalise the password with unicodedata.normalize('NFC', ...)")
    for args, why in [(('', salt, FAST), 'an empty password'), (('pw123456', salt[:8], FAST), 'an 8-byte salt'),
                      (('pw123456', salt, 1_000), '1,000 rounds'), (('pw123456', salt, 50_000_000), '50,000,000 rounds')]:
        try:
            m.derive_key(*args)
        except ValueError:
            continue
        raise AssertionError(f'derive_key() should raise ValueError for {why}, before it makes any key')


@check('make_header(): FLCK, the version, the key method, the rounds, the salt and the nonce')
def _():
    m = f()
    salt, nonce = bytes(range(16)), bytes(range(100, 112))
    got = m.make_header(salt, nonce, 600_000)
    want = header(salt=salt, nonce=nonce)
    expect(isinstance(got, bytes) and len(got) == 38, f'the header should be 38 bytes, got {short(got)}')
    expect(got[:6] == want[:6], f'the first 6 bytes should be FLCK, 1 and 1, got {short(got[:6])}')
    expect(got[6:10] == want[6:10], f'600,000 rounds should be the 4 bytes {want[6:10].hex(" ")} (big-endian), '
                                    f'got {got[6:10].hex(" ")}')
    expect(got == want, 'after the rounds should come the 16-byte salt, then the 12-byte nonce')
    try:
        m.make_header(salt[:15], nonce)
    except ValueError:
        pass
    else:
        raise AssertionError('make_header() should raise ValueError for a 15-byte salt')


@check('read_header(): reads every field of a header')
def _():
    m = f()
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    h = m.read_header(header(rounds=750_000, salt=salt, nonce=nonce) + bytes(40))
    got = (h.version, h.kdf, h.iterations, h.salt, h.nonce)
    expect(got == (1, 1, 750_000, salt, nonce),
           f'expected format 1, key method 1, 750,000 rounds and the same salt and nonce, got {short(got, 90)}')
    h = m.read_header((DATA / 'plan.txt.enc').read_bytes())
    expect(h.iterations == 600_000, f'data/plan.txt.enc was locked with 600,000 rounds, got {short(h.iterations)}')


@check('read_header(): refuses other files, cut-short files, other formats and odd rounds')
def _():
    m = f()
    tail = bytes(20)
    for data, why in [(b'%PDF-1.7' + bytes(60), 'a PDF file'), (b'', 'an empty file'),
                      (header() + bytes(7), 'a file cut short, with no room for the tag'),
                      (header(version=2) + tail, 'format 2'), (header(kdf=9) + tail, 'key method 9'),
                      (header(rounds=10) + tail, '10 rounds'), (header(rounds=2**32 - 1) + tail, '4,294,967,295 rounds')]:
        try:
            m.read_header(data)
        except ValueError:
            continue
        raise AssertionError(f'read_header() should raise ValueError for {why}')


@check('encrypt_bytes(): header, locked data and tag, with a new salt and nonce each time')
def _():
    m = f()
    plain = b'October salaries, made up for the checks. ' * 4
    one, two = m.encrypt_bytes(plain, PASSWORD, FAST), m.encrypt_bytes(plain, PASSWORD, FAST)
    expect(isinstance(one, bytes) and len(one) == 38 + len(plain) + 16,
           f'expected 38 + {len(plain)} + 16 bytes, got {len(one) if isinstance(one, bytes) else short(one)}')
    expect(one[:4] == b'FLCK' and int.from_bytes(one[6:10], 'big') == FAST,
           'the result should start with the header, with the rounds it was given')
    expect(one[10:26] != two[10:26] and one[26:38] != two[26:38],
           'locking the same data twice should use a new random salt and nonce each time')
    expect(b'October salaries' not in one, 'the original text can still be read in the locked bytes')
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = hashlib.pbkdf2_hmac('sha256', PASSWORD.encode(), one[10:26], FAST, 32)
    try:
        back = AESGCM(key).decrypt(one[26:38], one[38:], one[:38])
    except Exception:
        raise AssertionError('another program that follows the format could not unlock it: use the key from '
                             'derive_key(), the nonce in the header, and the header as the third argument') from None
    expect(back == plain, 'another program unlocked it, but got other data back')


@check('encrypt_bytes() then decrypt_bytes() gives back exactly the original, text or not')
def _():
    m = f()
    for plain, what in [(b'', 'empty data'), (f'{NAMASTE} and {chr(0x20B9)}2,000'.encode(), 'text in two scripts'),
                        (bytes(range(256)) * 4, 'every byte value'), (secrets.token_bytes(1024 * 1024), '1 MB of random bytes')]:
        got = m.decrypt_bytes(m.encrypt_bytes(plain, PASSWORD, FAST), PASSWORD)
        expect(got == plain, f'{what}: decrypt_bytes() did not give back the original')


@check('decrypt_bytes(): unlocks data/plan.txt.enc, and the SHA-256 matches plan.txt.sha256')
def _():
    m = f()
    got = m.decrypt_bytes((DATA / 'plan.txt.enc').read_bytes(), passphrase())
    want = (DATA / 'plan.txt.sha256').read_text(encoding='ascii').split()[0]
    expect(hashlib.sha256(got).hexdigest() == want, 'the unlocked plan does not match the SHA-256 in data/plan.txt.sha256')


@check('decrypt_bytes(): a wrong password raises DecryptError, not InvalidTag')
def _():
    m = f()
    locked = m.encrypt_bytes(b'made-up secret', PASSWORD, FAST)
    try:
        m.decrypt_bytes(locked, PASSWORD[:-1] + 'Y')
    except m.DecryptError as err:
        expect(str(err), 'the DecryptError should have a message that says what went wrong')
    except Exception as err:  # noqa: BLE001  (any other error is the wrong one)
        raise AssertionError(f'expected DecryptError, got {type(err).__name__}: {short(str(err))}') from None
    else:
        raise AssertionError('a wrong password unlocked the data')


@check('decrypt_bytes(): one changed bit in the salt, nonce, data or tag is caught')
def _():
    m = f()
    locked = m.encrypt_bytes(b'Pay Rs 5,000 to the account ending 0001 (made up)', PASSWORD, FAST)
    for i, where in [(10, 'the salt'), (26, 'the nonce'), (38, 'the first locked byte'),
                     (len(locked) - 17, 'the last locked byte'), (len(locked) - 1, 'the tag')]:
        try:
            m.decrypt_bytes(flip(locked, i), PASSWORD)
        except m.DecryptError:
            continue
        raise AssertionError(f'a changed bit in {where} (byte {i}) was not caught as a DecryptError')
    try:
        m.decrypt_bytes((DATA / 'plan-changed.txt.enc').read_bytes(), passphrase())
    except m.DecryptError:
        pass
    else:
        raise AssertionError('data/plan-changed.txt.enc has one changed bit, so it should not unlock')


@check('write_atomic(): saves the file, and replaces one that exists only when told to')
def _():
    m = f()
    folder = workdir()
    path = folder / 'out.bin'
    m.write_atomic(path, b'first')
    expect(path.read_bytes() == b'first', 'the file should hold the data')
    try:
        m.write_atomic(path, b'second')
    except FileExistsError:
        pass
    else:
        raise AssertionError('write_atomic() replaced a file that exists: it should raise FileExistsError')
    expect(path.read_bytes() == b'first', 'the file that exists should be left as it was')
    m.write_atomic(path, b'third', overwrite=True)
    expect(path.read_bytes() == b'third', 'with overwrite=True the file should be replaced')
    expect(not (folder / 'out.bin.part').exists(), 'the .part file should be gone once the file is saved')


@check('write_atomic(): when writing fails, nothing is left behind')
def _():
    m = f()
    folder = workdir()
    try:
        m.write_atomic(folder / 'out.bin', 'text, not bytes')
    except TypeError:
        pass
    else:
        raise AssertionError('writing text to a file opened for bytes should fail with TypeError')
    left = sorted(p.name for p in folder.iterdir() if p.name != 'data')
    expect(left == [], f'after the failed write these were left behind: {short(left)}')


@check('protect.py locks a file, unlocks it into a copy, and the SHA-256 matches')
def _():
    protect = load('protect')
    folder = workdir()
    src, pw = folder / 'data' / 'payroll.csv', folder / 'data' / 'passphrase.txt'
    original = src.read_bytes()
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        locked = protect.main(['lock', str(src), '-p', str(pw), '--rounds', str(FAST)])
        copied = protect.main(['unlock', f'{src}.enc', '-o', str(folder / 'copy.csv'), '-p', str(pw)])
        again = protect.main(['unlock', f'{src}.enc', '-p', str(pw)])
    text = out.getvalue()
    expect(locked == 0 and (folder / 'data' / 'payroll.csv.enc').exists(), f'locking failed: {short(text[-150:], 150)}')
    expect(src.read_bytes() == original, 'locking should leave the original as it was')
    expect(copied == 0 and (folder / 'copy.csv').read_bytes() == original,
           f'the unlocked copy should be the same as the original: {short(text[-150:], 150)}')
    expect(text.count(hashlib.sha256(original).hexdigest()) == 2,
           'the same SHA-256 should show after locking and after unlocking')
    expect(again == 1 and 'already exists' in text,
           'unlocking onto data/payroll.csv, which still exists, should refuse without --force')


@check('protect.py says clearly when it cannot unlock, and info needs no password')
def _():
    protect = load('protect')
    folder = workdir()
    wrong = folder / 'wrong.txt'
    wrong.write_text('not the practice passphrase\n', encoding='utf-8')
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        bad_password = protect.main(['unlock', str(folder / 'data' / 'plan.txt.enc'), '-p', str(wrong)])
        changed = protect.main(['unlock', str(folder / 'data' / 'plan-changed.txt.enc'), '-p',
                                str(folder / 'data' / 'passphrase.txt')])
        shown = protect.main(['info', str(folder / 'data' / 'plan.txt.enc')])
    lines = out.getvalue().splitlines()
    expect(bad_password == 1 and changed == 1, 'a wrong password and a changed file should both end with code 1')
    expect(sum(line.startswith('Cannot unlock:') for line in lines) == 2,
           f'expected two lines that start "Cannot unlock:", got {short(lines[:3], 150)}')
    expect(not (folder / 'data' / 'plan.txt').exists() and not (folder / 'data' / 'plan-changed.txt').exists(),
           'nothing should be saved when the tag does not match')
    expect(shown == 0 and any('600,000 rounds' in line for line in lines),
           'info should show the 600,000 rounds without asking for a password')

# ---------------------------------------------------------------- run them
if __name__ == '__main__':
    say('Checking your code\n')
    for name, fn in CHECKS:
        err = run_one(fn)
        results.append(err is None)
        say(f'  {"PASS" if err is None else "FAIL"}  {name}')
        if err is not None:
            say(f'        {explain(err)}')
    passed = sum(results)
    say(f'\n{passed} of {len(results)} checks passed.')
    if passed == len(results):
        say('Your code does everything the checker tests. Now work through the test plan in the guide.')
    OUT.flush()
    os._exit(0 if passed == len(results) else 1)
