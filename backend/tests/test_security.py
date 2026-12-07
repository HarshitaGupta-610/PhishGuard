"""Password hashing and throttling helpers (no database or web framework involved)."""
from app.security import DUMMY_HASH, Throttle, hash_password, hash_token, new_token, verify_password


def test_hash_is_salted_verifiable_and_not_plaintext():
    a, b = hash_password("correct horse battery"), hash_password("correct horse battery")
    assert a != b and a.startswith("scrypt$") and "correct horse" not in a
    assert verify_password("correct horse battery", a) and verify_password("correct horse battery", b)
    assert not verify_password("correct horse batterY", a)
    assert not verify_password("", a)


def test_malformed_hashes_never_verify():
    for bad in ("", "x", "scrypt$1$2$3", "md5$1$2$3$4$5", "scrypt$a$b$c$d$e", "scrypt$16384$8$1$!!$!!"):
        assert verify_password("anything", bad) is False
    assert verify_password("anything", DUMMY_HASH) is False


def test_unicode_passwords_work():
    h = hash_password("pässwörd-密码-🔒")
    assert verify_password("pässwörd-密码-🔒", h) and not verify_password("passwort", h)


def test_tokens_are_random_and_only_their_hash_is_stored():
    t1, t2 = new_token(), new_token()
    assert t1 != t2 and len(t1) >= 40
    assert hash_token(t1) != t1 and hash_token(t1) == hash_token(t1) and len(hash_token(t1)) == 64


def test_throttle_blocks_after_limit_and_resets():
    t = Throttle(limit=3, window_seconds=60)
    assert not t.blocked("k")
    for _ in range(3):
        t.add("k")
    assert t.blocked("k") and not t.blocked("other")
    t.reset("k")
    assert not t.blocked("k")


def test_throttle_window_expires():
    t = Throttle(limit=1, window_seconds=0.05)
    t.add("k")
    assert t.blocked("k")
    import time
    time.sleep(0.08)
    assert not t.blocked("k")
