package ru.thendont.encryption;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.security.GeneralSecurityException;
import java.security.Provider;
import java.security.SecureRandom;
import java.util.Arrays;

public class EncryptionServiceImpl implements EncryptionService {

    public static final int NONCE_LENGTH = 12;

    public static final int TAG_BITS = 128;

    private static final SecureRandom RANDOM = new SecureRandom();

    private volatile Provider lastProvider;

    @Override
    public EncryptedDocument encrypt(byte[] data, SecretKey key) throws GeneralSecurityException {
        byte[] nonce = new byte[NONCE_LENGTH];
        RANDOM.nextBytes(nonce);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, nonce));
        lastProvider = cipher.getProvider();

        byte[] ciphertextWithTag = cipher.doFinal(data);
        return new EncryptedDocument(nonce, ciphertextWithTag);
    }

    @Override
    public byte[] decrypt(EncryptedDocument doc, SecretKey key) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, doc.nonce()));
        lastProvider = cipher.getProvider();
        return cipher.doFinal(doc.ciphertext());
    }

    public static byte[] toFileBytes(EncryptedDocument doc) {
        byte[] out = new byte[doc.nonce().length + doc.ciphertext().length];
        System.arraycopy(doc.nonce(), 0, out, 0, doc.nonce().length);
        System.arraycopy(doc.ciphertext(), 0, out, doc.nonce().length, doc.ciphertext().length);
        return out;
    }

    public static EncryptedDocument fromFileBytes(byte[] raw) {
        if (raw.length < NONCE_LENGTH + 16)
            throw new IllegalArgumentException("Файл слишком короткий");

        return new EncryptedDocument(Arrays.copyOfRange(raw, 0, NONCE_LENGTH), Arrays.copyOfRange(raw, NONCE_LENGTH, raw.length));
    }

    public Provider lastProvider() {
        return lastProvider;
    }
}