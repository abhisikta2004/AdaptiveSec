from security.crypto import CryptoError, decrypt_aes_gcm, encrypt_aes_gcm, generate_key


def test_aes_gcm_round_trip_and_unique_nonces():
    key = generate_key(256)
    aad = b"file-1"
    nonce_a, cipher_a = encrypt_aes_gcm(key, b"alpha", aad)
    nonce_b, cipher_b = encrypt_aes_gcm(key, b"alpha", aad)
    assert nonce_a != nonce_b
    assert cipher_a != cipher_b
    assert decrypt_aes_gcm(key, nonce_a, cipher_a, aad) == b"alpha"


def test_tampered_ciphertext_fails_authentication():
    key = generate_key(128)
    nonce, ciphertext = encrypt_aes_gcm(key, b"sensitive", b"aad")
    mutated = bytearray(ciphertext)
    mutated[0] ^= 0x01
    try:
        decrypt_aes_gcm(key, nonce, bytes(mutated), b"aad")
        raise AssertionError("tampered ciphertext was accepted")
    except CryptoError as exc:
        assert "authentication tag" in str(exc)


def test_wrong_associated_data_fails():
    key = generate_key(256)
    nonce, ciphertext = encrypt_aes_gcm(key, b"sensitive", b"correct")
    try:
        decrypt_aes_gcm(key, nonce, ciphertext, b"wrong")
        raise AssertionError("wrong AAD was accepted")
    except CryptoError:
        pass
