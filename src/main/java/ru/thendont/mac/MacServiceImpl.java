package ru.thendont.mac;

import javax.crypto.Mac;
import javax.crypto.SecretKey;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.Provider;

public class MacServiceImpl implements MacService {

    private volatile Provider lastProvider;

    @Override
    public byte[] compute(byte[] data, SecretKey key) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key);
        lastProvider = mac.getProvider();
        return mac.doFinal(data);
    }

    @Override
    public boolean verify(byte[] data, byte[] tag, SecretKey key) throws GeneralSecurityException {
        byte[] computed = compute(data, key);
        return MessageDigest.isEqual(computed, tag);
    }

    public Provider lastProvider() {
        return lastProvider;
    }
}