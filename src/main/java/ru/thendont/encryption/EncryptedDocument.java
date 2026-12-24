package ru.thendont.encryption;

public record EncryptedDocument(byte[] nonce, byte[] ciphertext) { }